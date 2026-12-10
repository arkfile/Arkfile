package sysbackup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// RecipientFormatVersion is the schema version of recipient.json.
	RecipientFormatVersion = 1
	// ArchiveMagic identifies an encrypted Arkfile system backup archive.
	ArchiveMagic = "ARKSYSBK"
	// ArchiveFormatVersion is the wire format version of .arksysbackup files.
	ArchiveFormatVersion uint16 = 1
	// SuiteHybridMLKEM1024P384 identifies ML-KEM-1024 + ECDH P-384 + chunked AES-256-GCM.
	SuiteHybridMLKEM1024P384 uint16 = 1
	// SuiteNameHybridMLKEM1024P384 is the human-readable suite string in recipient.json.
	SuiteNameHybridMLKEM1024P384 = "mlkem1024-p384-aes256gcm"

	// DefaultChunkPlaintextSize is the streaming plaintext chunk size (4 MiB).
	DefaultChunkPlaintextSize uint32 = 4 * 1024 * 1024
	// MinChunkPlaintextSize is the smallest permitted chunk size when reading an archive.
	MinChunkPlaintextSize uint32 = 1024
	// MaxChunkPlaintextSize caps memory allocation when reading an untrusted archive header (64 MiB).
	MaxChunkPlaintextSize uint32 = 64 * 1024 * 1024

	// DefaultArgonMemoryKiB is the default Argon2id memory parameter (256 MiB).
	DefaultArgonMemoryKiB uint32 = 262144
	// DefaultArgonTime is the default Argon2id iteration count.
	DefaultArgonTime uint32 = 4
	// DefaultArgonParallelism is the default Argon2id thread/lane count.
	DefaultArgonParallelism uint8 = 4

	minArgonMemoryKiB uint32 = 8192        // 8 MiB floor (permits fast unit tests while rejecting degenerate params)
	maxArgonMemoryKiB uint32 = 4 * 1048576 // 4 GiB ceiling (prevents malicious headers from OOMing recovery hosts)
	minArgonTime      uint32 = 1
	maxArgonTime      uint32 = 64
	minArgonThreads   uint8  = 1
	maxArgonThreads   uint8  = 64

	// KDFSaltSize is the random public salt length in bytes.
	KDFSaltSize = 32
	// FingerprintSize is the full SHA-256 recipient fingerprint length in bytes.
	FingerprintSize = 32
	// p384PublicKeySize is the uncompressed SEC1 P-384 public key length (0x04 || X || Y).
	p384PublicKeySize = 97
	// p384PrivateKeySize is the P-384 private scalar length in bytes.
	p384PrivateKeySize = 48
	// aesGCMTagSize is the standard 16-byte AES-GCM authentication tag length.
	aesGCMTagSize = 16

	chunkFlagMore  byte = 0x00
	chunkFlagFinal byte = 0x01
)

var (
	// ErrWrongPassphrase indicates the derived recipient fingerprint did not match the archive header.
	ErrWrongPassphrase = errors.New("incorrect backup passphrase (derived key fingerprint does not match archive)")
	// ErrCorruptArchive indicates header/framing corruption, authentication failure, or truncation.
	ErrCorruptArchive = errors.New("corrupt or tampered backup archive")
)

// KDFParams defines the Argon2id parameters stored in recipient.json and every archive header.
type KDFParams struct {
	MemoryKiB   uint32 `json:"memory_kib"`
	TimeCost    uint32 `json:"time_cost"`
	Parallelism uint8  `json:"parallelism"`
}

// DefaultKDFParams returns the production Argon2id profile for system backup keys.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		MemoryKiB:   DefaultArgonMemoryKiB,
		TimeCost:    DefaultArgonTime,
		Parallelism: DefaultArgonParallelism,
	}
}

// Validate checks that KDFParams fall within safe operational bounds.
func (p KDFParams) Validate() error {
	if p.MemoryKiB < minArgonMemoryKiB || p.MemoryKiB > maxArgonMemoryKiB {
		return fmt.Errorf("invalid Argon2id memory_kib %d (must be between %d and %d)", p.MemoryKiB, minArgonMemoryKiB, maxArgonMemoryKiB)
	}
	if p.TimeCost < minArgonTime || p.TimeCost > maxArgonTime {
		return fmt.Errorf("invalid Argon2id time_cost %d (must be between %d and %d)", p.TimeCost, minArgonTime, maxArgonTime)
	}
	if p.Parallelism < minArgonThreads || p.Parallelism > maxArgonThreads {
		return fmt.Errorf("invalid Argon2id parallelism %d (must be between %d and %d)", p.Parallelism, minArgonThreads, maxArgonThreads)
	}
	return nil
}

// RecipientConfig is the public-only JSON file installed at /etc/arkfile-backup/recipient.json.
type RecipientConfig struct {
	Version              int       `json:"version"`
	Suite                string    `json:"suite"`
	SuiteID              uint16    `json:"suite_id"`
	CreatedAtUTC         string    `json:"created_at_utc"`
	KDF                  KDFParams `json:"kdf"`
	KDFSaltHex           string    `json:"kdf_salt_hex"`
	MLKEM1024PublicKey   string    `json:"mlkem1024_public_key_b64"`
	P384PublicKey        string    `json:"p384_public_key_b64"`
	FingerprintHex       string    `json:"fingerprint_sha256"`
	ShortFingerprint     string    `json:"short_fingerprint"`
}

// PrivateRecipient holds deterministically derived decapsulation keys in memory during keygen, verify, or decrypt.
type PrivateRecipient struct {
	Public     RecipientConfig
	dkPQ       *mlkem.DecapsulationKey1024
	skEC       *ecdh.PrivateKey
	mlkemSeed  []byte
	p384Scalar []byte
}

// Zero wipes sensitive key material held in slices.
func (pr *PrivateRecipient) Zero() {
	if pr == nil {
		return
	}
	ZeroBytes(pr.mlkemSeed)
	ZeroBytes(pr.p384Scalar)
	pr.dkPQ = nil
	pr.skEC = nil
}

// ZeroBytes overwrites b with zeros in place.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// FormatShortFingerprint formats the first 4 bytes of a 32-byte SHA-256 fingerprint as "XXXX-XXXX".
func FormatShortFingerprint(fp []byte) string {
	upper := strings.ToUpper(hex.EncodeToString(fp[:4]))
	return upper[:4] + "-" + upper[4:8]
}

func computeRecipientFingerprint(suiteID uint16, kdf KDFParams, salt, ekPQ, pkEC []byte) [FingerprintSize]byte {
	h := sha256.New()
	h.Write([]byte("arkfile-sysbackup-fingerprint-v1\x00"))
	var buf [11]byte
	binary.BigEndian.PutUint16(buf[0:2], suiteID)
	binary.BigEndian.PutUint32(buf[2:6], kdf.MemoryKiB)
	binary.BigEndian.PutUint32(buf[6:10], kdf.TimeCost)
	buf[10] = kdf.Parallelism
	h.Write(buf[:])
	h.Write(salt)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(ekPQ)))
	h.Write(lenBuf[:])
	h.Write(ekPQ)
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkEC)))
	h.Write(lenBuf[:])
	h.Write(pkEC)
	var out [FingerprintSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deriveDomainArgonSalt(publicSalt []byte) []byte {
	h := sha256.New()
	h.Write([]byte("arkfile-sysbackup-kdf-v1\x00"))
	h.Write(publicSalt)
	return h.Sum(nil)
}

func expandHKDF(prk []byte, info string, length int) ([]byte, error) {
	r := hkdf.Expand(sha256.New, prk, []byte(info))
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GenerateRecipient generates a fresh random 32-byte salt and derives the hybrid ML-KEM-1024 + P-384 keypair.
func GenerateRecipient(passphrase []byte, kdf KDFParams) (*PrivateRecipient, error) {
	salt := make([]byte, KDFSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate KDF salt: %w", err)
	}
	return DeriveRecipientFromSalt(passphrase, salt, kdf)
}

// DeriveRecipientFromSalt deterministically derives the hybrid ML-KEM-1024 + P-384 keypair from passphrase and salt.
func DeriveRecipientFromSalt(passphrase, salt []byte, kdf KDFParams) (*PrivateRecipient, error) {
	if err := ValidateDecryptionPassphrase(passphrase); err != nil {
		return nil, err
	}
	if len(salt) != KDFSaltSize {
		return nil, fmt.Errorf("KDF salt must be %d bytes, got %d", KDFSaltSize, len(salt))
	}
	if err := kdf.Validate(); err != nil {
		return nil, err
	}

	argonSalt := deriveDomainArgonSalt(salt)
	masterSeed := argon2.IDKey(passphrase, argonSalt, kdf.TimeCost, kdf.MemoryKiB, kdf.Parallelism, 64)
	defer ZeroBytes(masterSeed)

	prk := hkdf.Extract(sha256.New, masterSeed, salt)
	defer ZeroBytes(prk)

	mlkemSeed, err := expandHKDF(prk, "arkfile-sysbackup-mlkem1024-v1", mlkem.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to expand ML-KEM-1024 seed: %w", err)
	}
	dkPQ, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	if err != nil {
		ZeroBytes(mlkemSeed)
		return nil, fmt.Errorf("failed to construct ML-KEM-1024 key: %w", err)
	}
	ekPQBytes := dkPQ.EncapsulationKey().Bytes()

	var skEC *ecdh.PrivateKey
	var p384Scalar []byte
	for ctr := 0; ctr < 256; ctr++ {
		info := append([]byte("arkfile-sysbackup-p384-v1"), byte(ctr))
		r := hkdf.Expand(sha256.New, prk, info)
		cand := make([]byte, p384PrivateKeySize)
		if _, rerr := io.ReadFull(r, cand); rerr != nil {
			ZeroBytes(mlkemSeed)
			return nil, fmt.Errorf("failed to expand P-384 scalar: %w", rerr)
		}
		key, kerr := ecdh.P384().NewPrivateKey(cand)
		if kerr == nil {
			skEC = key
			p384Scalar = cand
			break
		}
		ZeroBytes(cand)
	}
	if skEC == nil {
		ZeroBytes(mlkemSeed)
		return nil, errors.New("failed to derive valid P-384 private scalar")
	}
	pkECBytes := skEC.PublicKey().Bytes()

	fp := computeRecipientFingerprint(SuiteHybridMLKEM1024P384, kdf, salt, ekPQBytes, pkECBytes)

	pub := RecipientConfig{
		Version:            RecipientFormatVersion,
		Suite:              SuiteNameHybridMLKEM1024P384,
		SuiteID:            SuiteHybridMLKEM1024P384,
		CreatedAtUTC:       time.Now().UTC().Format(time.RFC3339),
		KDF:                kdf,
		KDFSaltHex:         hex.EncodeToString(salt),
		MLKEM1024PublicKey: base64.StdEncoding.EncodeToString(ekPQBytes),
		P384PublicKey:      base64.StdEncoding.EncodeToString(pkECBytes),
		FingerprintHex:     hex.EncodeToString(fp[:]),
		ShortFingerprint:   FormatShortFingerprint(fp[:]),
	}

	return &PrivateRecipient{
		Public:     pub,
		dkPQ:       dkPQ,
		skEC:       skEC,
		mlkemSeed:  mlkemSeed,
		p384Scalar: p384Scalar,
	}, nil
}

// ParseAndValidate parses and cryptographically validates a RecipientConfig, returning its parsed public keys, salt, and fingerprint.
func (rc *RecipientConfig) ParseAndValidate() (*mlkem.EncapsulationKey1024, *ecdh.PublicKey, []byte, [FingerprintSize]byte, error) {
	var zeroFP [FingerprintSize]byte
	if rc == nil {
		return nil, nil, nil, zeroFP, errors.New("recipient config is nil")
	}
	if rc.Version != RecipientFormatVersion {
		return nil, nil, nil, zeroFP, fmt.Errorf("unsupported recipient config version %d (expected %d)", rc.Version, RecipientFormatVersion)
	}
	if rc.SuiteID != SuiteHybridMLKEM1024P384 || rc.Suite != SuiteNameHybridMLKEM1024P384 {
		return nil, nil, nil, zeroFP, fmt.Errorf("unsupported recipient suite %q (id=%d)", rc.Suite, rc.SuiteID)
	}
	if err := rc.KDF.Validate(); err != nil {
		return nil, nil, nil, zeroFP, err
	}
	salt, err := hex.DecodeString(rc.KDFSaltHex)
	if err != nil || len(salt) != KDFSaltSize {
		return nil, nil, nil, zeroFP, fmt.Errorf("invalid recipient kdf_salt_hex (expected %d bytes)", KDFSaltSize)
	}
	ekPQBytes, err := base64.StdEncoding.DecodeString(rc.MLKEM1024PublicKey)
	if err != nil {
		return nil, nil, nil, zeroFP, fmt.Errorf("invalid mlkem1024_public_key_b64: %w", err)
	}
	ekPQ, err := mlkem.NewEncapsulationKey1024(ekPQBytes)
	if err != nil {
		return nil, nil, nil, zeroFP, fmt.Errorf("invalid ML-KEM-1024 public key: %w", err)
	}
	pkECBytes, err := base64.StdEncoding.DecodeString(rc.P384PublicKey)
	if err != nil {
		return nil, nil, nil, zeroFP, fmt.Errorf("invalid p384_public_key_b64: %w", err)
	}
	pkEC, err := ecdh.P384().NewPublicKey(pkECBytes)
	if err != nil {
		return nil, nil, nil, zeroFP, fmt.Errorf("invalid P-384 public key: %w", err)
	}

	expectedFP := computeRecipientFingerprint(rc.SuiteID, rc.KDF, salt, ekPQBytes, pkECBytes)
	storedFP, err := hex.DecodeString(rc.FingerprintHex)
	if err != nil || len(storedFP) != FingerprintSize {
		return nil, nil, nil, zeroFP, errors.New("invalid recipient fingerprint_sha256")
	}
	if subtle.ConstantTimeCompare(expectedFP[:], storedFP) != 1 {
		return nil, nil, nil, zeroFP, errors.New("recipient config integrity check failed: fingerprint_sha256 does not match public keys and KDF parameters")
	}
	expectedShort := FormatShortFingerprint(expectedFP[:])
	if rc.ShortFingerprint != "" && rc.ShortFingerprint != expectedShort {
		return nil, nil, nil, zeroFP, fmt.Errorf("recipient short_fingerprint %q does not match %q", rc.ShortFingerprint, expectedShort)
	}
	return ekPQ, pkEC, salt, expectedFP, nil
}

// LoadRecipientFile reads and validates a recipient.json file from disk.
func LoadRecipientFile(path string) (*RecipientConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read recipient file %s: %w", path, err)
	}
	var cfg RecipientConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse recipient file %s: %w", path, err)
	}
	if _, _, _, _, err := cfg.ParseAndValidate(); err != nil {
		return nil, fmt.Errorf("invalid recipient file %s: %w", path, err)
	}
	return &cfg, nil
}

// WriteRecipientFile atomically writes a validated RecipientConfig to path with mode perm.
func WriteRecipientFile(path string, cfg *RecipientConfig, perm os.FileMode) error {
	if _, _, _, _, err := cfg.ParseAndValidate(); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", dir, err)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%x", filepath.Base(path), rnd[:]))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("failed to create temp recipient file: %w", err)
	}
	if _, err := f.Write(encoded); err != nil {
		f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// RunCeremonySelfTest verifies that passphrase re-derives the exact fingerprint of cfg and completes a full hybrid encrypt+decrypt round-trip.
func RunCeremonySelfTest(passphrase []byte, cfg *RecipientConfig) error {
	_, _, salt, expectedFP, err := cfg.ParseAndValidate()
	if err != nil {
		return err
	}
	derived, err := DeriveRecipientFromSalt(passphrase, salt, cfg.KDF)
	if err != nil {
		return err
	}
	defer derived.Zero()

	derivedFP, _ := hex.DecodeString(derived.Public.FingerprintHex)
	if subtle.ConstantTimeCompare(derivedFP, expectedFP[:]) != 1 {
		return ErrWrongPassphrase
	}

	probe := make([]byte, 96)
	if _, err := io.ReadFull(rand.Reader, probe); err != nil {
		return err
	}
	var ctBuf bytes.Buffer
	if err := EncryptStream(bytes.NewReader(probe), &ctBuf, cfg, 1024); err != nil {
		return fmt.Errorf("self-test encryption failed: %w", err)
	}
	var ptBuf bytes.Buffer
	if _, err := DecryptStream(bytes.NewReader(ctBuf.Bytes()), &ptBuf, passphrase); err != nil {
		return fmt.Errorf("self-test decryption failed: %w", err)
	}
	if !bytes.Equal(probe, ptBuf.Bytes()) {
		return errors.New("self-test round-trip plaintext mismatch")
	}
	return nil
}

// ArchiveHeaderInfo summarizes the unencrypted, AAD-authenticated binary header of a .arksysbackup file.
type ArchiveHeaderInfo struct {
	FormatVersion      uint16    `json:"format_version"`
	SuiteID            uint16    `json:"suite_id"`
	Suite              string    `json:"suite"`
	ChunkPlaintextSize uint32    `json:"chunk_plaintext_size"`
	KDF                KDFParams `json:"kdf"`
	KDFSaltHex         string    `json:"kdf_salt_hex"`
	FingerprintHex     string    `json:"fingerprint_sha256"`
	ShortFingerprint   string    `json:"short_fingerprint"`
	HeaderSHA256Hex    string    `json:"header_sha256"`
}

type parsedArchiveHeader struct {
	info       ArchiveHeaderInfo
	kdfSalt    []byte
	fp         [FingerprintSize]byte
	ctPQ       []byte
	ephPKBytes []byte
	ephPK      *ecdh.PublicKey
	headerHash [32]byte
}

func writeArchiveHeader(w io.Writer, chunkSize uint32, kdf KDFParams, salt []byte, fp [FingerprintSize]byte, ctPQ, ephPK []byte) ([32]byte, error) {
	var zeroHash [32]byte
	var buf bytes.Buffer
	buf.Grow(8 + 2 + 2 + 4 + 4 + 4 + 1 + KDFSaltSize + FingerprintSize + 2 + len(ctPQ) + 2 + len(ephPK))

	buf.WriteString(ArchiveMagic)
	var u16 [2]byte
	var u32 [4]byte
	binary.BigEndian.PutUint16(u16[:], ArchiveFormatVersion)
	buf.Write(u16[:])
	binary.BigEndian.PutUint16(u16[:], SuiteHybridMLKEM1024P384)
	buf.Write(u16[:])
	binary.BigEndian.PutUint32(u32[:], chunkSize)
	buf.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], kdf.MemoryKiB)
	buf.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], kdf.TimeCost)
	buf.Write(u32[:])
	buf.WriteByte(kdf.Parallelism)
	buf.Write(salt)
	buf.Write(fp[:])

	binary.BigEndian.PutUint16(u16[:], uint16(len(ctPQ)))
	buf.Write(u16[:])
	buf.Write(ctPQ)

	binary.BigEndian.PutUint16(u16[:], uint16(len(ephPK)))
	buf.Write(u16[:])
	buf.Write(ephPK)

	headerBytes := buf.Bytes()
	headerHash := sha256.Sum256(headerBytes)
	if _, err := w.Write(headerBytes); err != nil {
		return zeroHash, err
	}
	return headerHash, nil
}

func readArchiveHeader(r io.Reader) (*parsedArchiveHeader, error) {
	hasher := sha256.New()
	tr := io.TeeReader(r, hasher)

	var fixed [8 + 2 + 2 + 4 + 4 + 4 + 1 + KDFSaltSize + FingerprintSize]byte
	if _, err := io.ReadFull(tr, fixed[:]); err != nil {
		return nil, fmt.Errorf("%w: failed to read archive header: %v", ErrCorruptArchive, err)
	}
	if string(fixed[0:8]) != ArchiveMagic {
		return nil, fmt.Errorf("%w: invalid archive magic", ErrCorruptArchive)
	}
	version := binary.BigEndian.Uint16(fixed[8:10])
	if version != ArchiveFormatVersion {
		return nil, fmt.Errorf("unsupported backup archive format version %d (expected %d)", version, ArchiveFormatVersion)
	}
	suiteID := binary.BigEndian.Uint16(fixed[10:12])
	if suiteID != SuiteHybridMLKEM1024P384 {
		return nil, fmt.Errorf("unsupported backup archive suite id %d", suiteID)
	}
	chunkSize := binary.BigEndian.Uint32(fixed[12:16])
	if chunkSize < MinChunkPlaintextSize || chunkSize > MaxChunkPlaintextSize {
		return nil, fmt.Errorf("%w: invalid chunk size %d", ErrCorruptArchive, chunkSize)
	}
	kdf := KDFParams{
		MemoryKiB:   binary.BigEndian.Uint32(fixed[16:20]),
		TimeCost:    binary.BigEndian.Uint32(fixed[20:24]),
		Parallelism: fixed[24],
	}
	if err := kdf.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptArchive, err)
	}
	salt := make([]byte, KDFSaltSize)
	copy(salt, fixed[25:25+KDFSaltSize])
	var fp [FingerprintSize]byte
	copy(fp[:], fixed[25+KDFSaltSize:25+KDFSaltSize+FingerprintSize])

	var u16 [2]byte
	if _, err := io.ReadFull(tr, u16[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated ML-KEM ciphertext length: %v", ErrCorruptArchive, err)
	}
	ctPQLen := int(binary.BigEndian.Uint16(u16[:]))
	if ctPQLen != mlkem.CiphertextSize1024 {
		return nil, fmt.Errorf("%w: invalid ML-KEM-1024 ciphertext size %d (expected %d)", ErrCorruptArchive, ctPQLen, mlkem.CiphertextSize1024)
	}
	ctPQ := make([]byte, ctPQLen)
	if _, err := io.ReadFull(tr, ctPQ); err != nil {
		return nil, fmt.Errorf("%w: truncated ML-KEM-1024 ciphertext: %v", ErrCorruptArchive, err)
	}

	if _, err := io.ReadFull(tr, u16[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated P-384 ephemeral key length: %v", ErrCorruptArchive, err)
	}
	ephPKLen := int(binary.BigEndian.Uint16(u16[:]))
	if ephPKLen != p384PublicKeySize {
		return nil, fmt.Errorf("%w: invalid P-384 ephemeral key size %d (expected %d)", ErrCorruptArchive, ephPKLen, p384PublicKeySize)
	}
	ephPKBytes := make([]byte, ephPKLen)
	if _, err := io.ReadFull(tr, ephPKBytes); err != nil {
		return nil, fmt.Errorf("%w: truncated P-384 ephemeral key: %v", ErrCorruptArchive, err)
	}
	ephPK, err := ecdh.P384().NewPublicKey(ephPKBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid P-384 ephemeral public key: %v", ErrCorruptArchive, err)
	}

	var headerHash [32]byte
	copy(headerHash[:], hasher.Sum(nil))

	return &parsedArchiveHeader{
		info: ArchiveHeaderInfo{
			FormatVersion:      version,
			SuiteID:            suiteID,
			Suite:              SuiteNameHybridMLKEM1024P384,
			ChunkPlaintextSize: chunkSize,
			KDF:                kdf,
			KDFSaltHex:         hex.EncodeToString(salt),
			FingerprintHex:     hex.EncodeToString(fp[:]),
			ShortFingerprint:   FormatShortFingerprint(fp[:]),
			HeaderSHA256Hex:    hex.EncodeToString(headerHash[:]),
		},
		kdfSalt:    salt,
		fp:         fp,
		ctPQ:       ctPQ,
		ephPKBytes: ephPKBytes,
		ephPK:      ephPK,
		headerHash: headerHash,
	}, nil
}

// InspectArchiveHeader reads and validates the public metadata header of an encrypted .arksysbackup file without needing a passphrase.
func InspectArchiveHeader(r io.Reader) (*ArchiveHeaderInfo, error) {
	parsed, err := readArchiveHeader(r)
	if err != nil {
		return nil, err
	}
	info := parsed.info
	return &info, nil
}

func combineHybridPayloadKeys(ssPQ, ssEC, ctPQ, ephPK, ekPQ, pkEC []byte, headerHash [32]byte) ([]byte, []byte, error) {
	ikm := make([]byte, 0, len(ssPQ)+len(ssEC)+len(ctPQ)+len(ephPK)+len(ekPQ)+len(pkEC))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssEC...)
	ikm = append(ikm, ctPQ...)
	ikm = append(ikm, ephPK...)
	ikm = append(ikm, ekPQ...)
	ikm = append(ikm, pkEC...)
	defer ZeroBytes(ikm)

	prk := hkdf.Extract(sha256.New, ikm, headerHash[:])
	defer ZeroBytes(prk)

	payloadKey, err := expandHKDF(prk, "arkfile-sysbackup-payload-key-v1", 32)
	if err != nil {
		return nil, nil, err
	}
	noncePrefix, err := expandHKDF(prk, "arkfile-sysbackup-nonce-prefix-v1", 4)
	if err != nil {
		ZeroBytes(payloadKey)
		return nil, nil, err
	}
	return payloadKey, noncePrefix, nil
}

func buildChunkNonceAndAAD(noncePrefix []byte, headerHash [32]byte, chunkIndex uint64, flag byte) ([12]byte, [41]byte) {
	var nonce [12]byte
	copy(nonce[0:4], noncePrefix[0:4])
	binary.BigEndian.PutUint64(nonce[4:12], chunkIndex)

	var aad [41]byte
	copy(aad[0:32], headerHash[:])
	binary.BigEndian.PutUint64(aad[32:40], chunkIndex)
	aad[40] = flag
	return nonce, aad
}

// EncryptStream encrypts plaintext into ciphertext using only the public keys in cfg.
func EncryptStream(plaintext io.Reader, ciphertext io.Writer, cfg *RecipientConfig, chunkSize uint32) error {
	if chunkSize == 0 {
		chunkSize = DefaultChunkPlaintextSize
	}
	if chunkSize < MinChunkPlaintextSize || chunkSize > MaxChunkPlaintextSize {
		return fmt.Errorf("invalid chunk size %d", chunkSize)
	}

	ekPQ, pkEC, salt, fp, err := cfg.ParseAndValidate()
	if err != nil {
		return err
	}

	ssPQ, ctPQ := ekPQ.Encapsulate()
	defer ZeroBytes(ssPQ)

	ephSK, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate ephemeral P-384 key: %w", err)
	}
	ephPKBytes := ephSK.PublicKey().Bytes()
	ssEC, err := ephSK.ECDH(pkEC)
	if err != nil {
		return fmt.Errorf("failed to compute P-384 ECDH shared secret: %w", err)
	}
	defer ZeroBytes(ssEC)

	headerHash, err := writeArchiveHeader(ciphertext, chunkSize, cfg.KDF, salt, fp, ctPQ, ephPKBytes)
	if err != nil {
		return fmt.Errorf("failed to write archive header: %w", err)
	}

	payloadKey, noncePrefix, err := combineHybridPayloadKeys(ssPQ, ssEC, ctPQ, ephPKBytes, ekPQ.Bytes(), pkEC.Bytes(), headerHash)
	if err != nil {
		return fmt.Errorf("failed to derive payload key: %w", err)
	}
	defer ZeroBytes(payloadKey)
	defer ZeroBytes(noncePrefix)

	block, err := aes.NewCipher(payloadKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	curBuf := make([]byte, int(chunkSize))
	var lookahead [1]byte
	hasLookahead := false
	var chunkIndex uint64
	sealBuf := make([]byte, 0, int(chunkSize)+aesGCMTagSize)
	var frameHdr [5]byte

	for {
		offset := 0
		if hasLookahead {
			curBuf[0] = lookahead[0]
			offset = 1
			hasLookahead = false
		}
		n, readErr := readUpToChunk(plaintext, curBuf[offset:])
		total := offset + n
		if readErr != nil && readErr != io.EOF {
			return fmt.Errorf("failed reading plaintext stream: %w", readErr)
		}

		isFinal := readErr == io.EOF
		if !isFinal {
			ln, lerr := io.ReadFull(plaintext, lookahead[:])
			if lerr == io.EOF || (lerr == io.ErrUnexpectedEOF && ln == 0) {
				isFinal = true
			} else if lerr != nil {
				return fmt.Errorf("failed reading plaintext stream lookahead: %w", lerr)
			} else {
				hasLookahead = true
			}
		}

		flag := chunkFlagMore
		if isFinal {
			flag = chunkFlagFinal
		}
		if chunkIndex == ^uint64(0) {
			return errors.New("archive chunk index overflow")
		}

		nonce, aad := buildChunkNonceAndAAD(noncePrefix, headerHash, chunkIndex, flag)
		sealed := gcm.Seal(sealBuf[:0], nonce[:], curBuf[:total], aad[:])

		frameHdr[0] = flag
		binary.BigEndian.PutUint32(frameHdr[1:5], uint32(len(sealed)))
		if _, err := ciphertext.Write(frameHdr[:]); err != nil {
			return fmt.Errorf("failed writing encrypted chunk header: %w", err)
		}
		if _, err := ciphertext.Write(sealed); err != nil {
			return fmt.Errorf("failed writing encrypted chunk body: %w", err)
		}

		chunkIndex++
		if isFinal {
			break
		}
	}

	ZeroBytes(curBuf)
	return nil
}

func readUpToChunk(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// DecryptStream authenticates and decrypts a .arksysbackup stream into plaintext using passphrase.
func DecryptStream(ciphertext io.Reader, plaintext io.Writer, passphrase []byte) (*ArchiveHeaderInfo, error) {
	if err := ValidateDecryptionPassphrase(passphrase); err != nil {
		return nil, err
	}

	hdr, err := readArchiveHeader(ciphertext)
	if err != nil {
		return nil, err
	}

	priv, err := DeriveRecipientFromSalt(passphrase, hdr.kdfSalt, hdr.info.KDF)
	if err != nil {
		return nil, err
	}
	defer priv.Zero()

	derivedFP, _ := hex.DecodeString(priv.Public.FingerprintHex)
	if subtle.ConstantTimeCompare(derivedFP, hdr.fp[:]) != 1 {
		return nil, ErrWrongPassphrase
	}

	ssPQ, err := priv.dkPQ.Decapsulate(hdr.ctPQ)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-1024 decapsulation failed: %v", ErrCorruptArchive, err)
	}
	defer ZeroBytes(ssPQ)

	ssEC, err := priv.skEC.ECDH(hdr.ephPK)
	if err != nil {
		return nil, fmt.Errorf("%w: P-384 ECDH failed: %v", ErrCorruptArchive, err)
	}
	defer ZeroBytes(ssEC)

	ekPQBytes := priv.dkPQ.EncapsulationKey().Bytes()
	pkECBytes := priv.skEC.PublicKey().Bytes()

	payloadKey, noncePrefix, err := combineHybridPayloadKeys(ssPQ, ssEC, hdr.ctPQ, hdr.ephPKBytes, ekPQBytes, pkECBytes, hdr.headerHash)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(payloadKey)
	defer ZeroBytes(noncePrefix)

	block, err := aes.NewCipher(payloadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	maxCipherChunk := int(hdr.info.ChunkPlaintextSize) + aesGCMTagSize
	ctBuf := make([]byte, maxCipherChunk)
	ptBuf := make([]byte, 0, int(hdr.info.ChunkPlaintextSize))
	defer ZeroBytes(ctBuf)

	var frameHdr [5]byte
	var chunkIndex uint64

	for {
		_, err := io.ReadFull(ciphertext, frameHdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: archive truncated before final authenticated chunk", ErrCorruptArchive)
			}
			return nil, fmt.Errorf("%w: failed reading chunk header: %v", ErrCorruptArchive, err)
		}

		flag := frameHdr[0]
		if flag != chunkFlagMore && flag != chunkFlagFinal {
			return nil, fmt.Errorf("%w: invalid chunk flag 0x%02x at chunk %d", ErrCorruptArchive, flag, chunkIndex)
		}

		ctLen := int(binary.BigEndian.Uint32(frameHdr[1:5]))
		if ctLen < aesGCMTagSize || ctLen > maxCipherChunk {
			return nil, fmt.Errorf("%w: invalid ciphertext chunk length %d at chunk %d", ErrCorruptArchive, ctLen, chunkIndex)
		}
		if flag == chunkFlagMore && ctLen == aesGCMTagSize {
			return nil, fmt.Errorf("%w: empty non-final chunk at index %d", ErrCorruptArchive, chunkIndex)
		}

		if _, err := io.ReadFull(ciphertext, ctBuf[:ctLen]); err != nil {
			return nil, fmt.Errorf("%w: truncated chunk %d body: %v", ErrCorruptArchive, chunkIndex, err)
		}

		nonce, aad := buildChunkNonceAndAAD(noncePrefix, hdr.headerHash, chunkIndex, flag)
		opened, err := gcm.Open(ptBuf[:0], nonce[:], ctBuf[:ctLen], aad[:])
		if err != nil {
			return nil, fmt.Errorf("%w: AES-GCM authentication failed at chunk %d: %v", ErrCorruptArchive, chunkIndex, err)
		}

		if len(opened) > 0 {
			if _, err := plaintext.Write(opened); err != nil {
				ZeroBytes(opened)
				return nil, fmt.Errorf("failed writing decrypted output: %w", err)
			}
			ZeroBytes(opened)
		}

		chunkIndex++
		if flag == chunkFlagFinal {
			var extra [1]byte
			n, tailErr := ciphertext.Read(extra[:])
			if n > 0 || (tailErr != nil && tailErr != io.EOF) {
				return nil, fmt.Errorf("%w: unexpected trailing data after final chunk", ErrCorruptArchive)
			}
			info := hdr.info
			return &info, nil
		}
	}
}
