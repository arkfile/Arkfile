package sysbackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fastTestKDF() KDFParams {
	return KDFParams{
		MemoryKiB:   8192,
		TimeCost:    1,
		Parallelism: 1,
	}
}

func syntheticSQLiteBytes(extraPayload string) []byte {
	buf := make([]byte, 4096)
	copy(buf[0:16], []byte(SQLiteHeaderMagic))
	copy(buf[100:], []byte(extraPayload))
	return buf
}

func TestEFFWordlistAndDiceLookup(t *testing.T) {
	w1, err := WordForDiceRoll("11111")
	if err != nil || w1 != "abacus" {
		t.Fatalf("expected 11111 -> abacus, got %q (err=%v)", w1, err)
	}
	wLast, err := WordForDiceRoll("66666")
	if err != nil || wLast != "zoom" {
		t.Fatalf("expected 66666 -> zoom, got %q (err=%v)", wLast, err)
	}
	if _, err := WordForDiceRoll("12347"); err == nil {
		t.Fatal("expected digit 7 in dice roll to fail")
	}
	if _, err := WordForDiceRoll("1234"); err == nil {
		t.Fatal("expected 4-digit roll to fail")
	}

	rolls := []string{"11111", "11112", "11113", "11114", "11115", "11116", "11121", "11122", "11123", "11124", "11125", "66666"}
	joined, words, err := WordsForDiceRolls(rolls)
	if err != nil {
		t.Fatalf("WordsForDiceRolls failed: %v", err)
	}
	if len(words) != 12 || !strings.HasPrefix(joined, "abacus ") || !strings.HasSuffix(joined, " zoom") {
		t.Fatalf("unexpected joined diceware passphrase: %q", joined)
	}

	// Fewer than 12 rolls must fail.
	if _, _, err := WordsForDiceRolls(rolls[:11]); err == nil {
		t.Fatal("expected <12 dice rolls to fail")
	}

	// More than 20 rolls must fail.
	tooManyRolls := make([]string, 21)
	for i := range tooManyRolls {
		tooManyRolls[i] = rolls[i%len(rolls)]
	}
	if _, _, err := WordsForDiceRolls(tooManyRolls); err == nil {
		t.Fatal("expected >20 dice rolls to fail")
	}

	// Natural repeated words within 12 rolls are permitted when >=8 distinct words remain (here 10 distinct).
	naturalRepeatRolls := []string{"11111", "11111", "11113", "11113", "11115", "11116", "11121", "11122", "11123", "11124", "11125", "66666"}
	if _, _, err := WordsForDiceRolls(naturalRepeatRolls); err != nil {
		t.Fatalf("expected 12 rolls with >=8 distinct words to pass, got: %v", err)
	}

	// Excessive duplicates leaving <8 distinct words across 12 rolls must fail (here 7 distinct).
	tooManyDupRolls := []string{"11111", "11111", "11111", "11111", "11111", "11111", "11112", "11113", "11114", "11115", "11116", "66666"}
	if _, _, err := WordsForDiceRolls(tooManyDupRolls); err == nil {
		t.Fatal("expected duplicate rolls yielding <8 distinct words to fail")
	}
}

func TestPassphraseValidationPolicy(t *testing.T) {
	effPass := "abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion abrasive abreast"
	kind, err := ValidateCreationPassphrase([]byte(effPass), PassphrasePolicyOptions{})
	if err != nil || kind != PassphraseKindDiceware {
		t.Fatalf("expected EFF 12-word space passphrase to pass as diceware, got kind=%q err=%v", kind, err)
	}

	effHyphen := strings.ReplaceAll(effPass, " ", "-")
	kind, err = ValidateCreationPassphrase([]byte(effHyphen), PassphrasePolicyOptions{})
	if err != nil || kind != PassphraseKindDiceware {
		t.Fatalf("expected EFF 12-word hyphen passphrase to pass as diceware, got kind=%q err=%v", kind, err)
	}

	// Fewer than 12 EFF words must fail.
	elevenWordEFF := "abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion abrasive"
	if _, err := ValidateCreationPassphrase([]byte(elevenWordEFF), PassphrasePolicyOptions{}); err == nil {
		t.Fatal("expected 11-word EFF passphrase to fail creation policy")
	}

	// 12 EFF words with natural repeats but >=8 distinct words (here 10 distinct) must pass.
	naturalRepeatPass := "abacus abacus abdominal abdominal abiding ability ablaze able abnormal abrasion abrasive abreast"
	kind, err = ValidateCreationPassphrase([]byte(naturalRepeatPass), PassphrasePolicyOptions{})
	if err != nil || kind != PassphraseKindDiceware {
		t.Fatalf("expected 12-word EFF passphrase with 10 distinct words to pass, got kind=%q err=%v", kind, err)
	}

	// Non-EFF ordinary English 12-word sentence must be rejected unless AllowCustomWordlist is true.
	nonEFFSentence := "correct horse battery staple purple monkey dishwasher xylophone velvet lantern harbor meadow"
	_, err = ValidateCreationPassphrase([]byte(nonEFFSentence), PassphrasePolicyOptions{})
	if !errors.Is(err, ErrCustomWordlistRequired) {
		t.Fatalf("expected ErrCustomWordlistRequired for non-EFF word list, got: %v", err)
	}
	kind, err = ValidateCreationPassphrase([]byte(nonEFFSentence), PassphrasePolicyOptions{AllowCustomWordlist: true})
	if err != nil || kind != PassphraseKindDiceware {
		t.Fatalf("expected AllowCustomWordlist to permit non-EFF 12-word diceware, got kind=%q err=%v", kind, err)
	}

	// Duplicate words leaving <8 distinct across 12 words must fail.
	dupPass := "abacus abacus abacus abacus abacus abacus abdomen abdominal abide abiding ability ablaze"
	if _, err := ValidateCreationPassphrase([]byte(dupPass), PassphrasePolicyOptions{}); err == nil {
		t.Fatal("expected duplicate words (<8 distinct across 12 words) to fail")
	}

	// Valid 32+ char 4-class random password with >=16 distinct chars.
	strongRandom := "K9#mP2$vL7@xQ4!nR8&wZ3*tB6%yF1^c"
	kind, err = ValidateCreationPassphrase([]byte(strongRandom), PassphrasePolicyOptions{})
	if err != nil || kind != PassphraseKindRandom {
		t.Fatalf("expected 32-char 4-class random password to pass, got kind=%q err=%v", kind, err)
	}

	// Too short (<32 chars) random password must fail.
	if _, err := ValidateCreationPassphrase([]byte("K9#mP2$vL7@xQ4!nR8&wZ3*tB6%yF1^"), PassphrasePolicyOptions{}); err == nil {
		t.Fatal("expected 31-char random password to fail")
	}

	// Missing symbols must fail.
	if _, err := ValidateCreationPassphrase([]byte("K9amP2bvL7cxQ4dnR8ewZ3ftB6gyF1hc"), PassphrasePolicyOptions{}); err == nil {
		t.Fatal("expected password missing symbols to fail")
	}

	// Repeated run of 5 identical chars must fail.
	if _, err := ValidateCreationPassphrase([]byte("K9#mP2$vL7@xQ4!nR8&wZ3*tB6%AAAAA"), PassphrasePolicyOptions{}); err == nil {
		t.Fatal("expected 5 identical consecutive characters to fail")
	}

	// Decryption validator never enforces creation strength rules.
	if err := ValidateDecryptionPassphrase([]byte("legacy-short")); err != nil {
		t.Fatalf("ValidateDecryptionPassphrase should accept legacy non-empty passphrases, got: %v", err)
	}
}

func TestHybridCryptoDeterministicAndTamperResistance(t *testing.T) {
	pw := []byte("abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion abrasive abreast")
	kdf := fastTestKDF()

	priv1, err := GenerateRecipient(pw, kdf)
	if err != nil {
		t.Fatalf("GenerateRecipient failed: %v", err)
	}
	defer priv1.Zero()

	salt, err := hex.DecodeString(priv1.Public.KDFSaltHex)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := DeriveRecipientFromSalt(pw, salt, kdf)
	if err != nil {
		t.Fatalf("DeriveRecipientFromSalt failed: %v", err)
	}
	defer priv2.Zero()

	if priv1.Public.FingerprintHex != priv2.Public.FingerprintHex ||
		priv1.Public.MLKEM1024PublicKey != priv2.Public.MLKEM1024PublicKey ||
		priv1.Public.P384PublicKey != priv2.Public.P384PublicKey {
		t.Fatal("deterministic key derivation mismatch")
	}

	tmpDir := t.TempDir()
	recPath := filepath.Join(tmpDir, "recipient.json")
	if err := WriteRecipientFile(recPath, &priv1.Public, 0600); err != nil {
		t.Fatalf("WriteRecipientFile failed: %v", err)
	}
	loaded, err := LoadRecipientFile(recPath)
	if err != nil {
		t.Fatalf("LoadRecipientFile failed: %v", err)
	}

	// Tampered fingerprint in recipient.json must fail validation.
	tamperedCfg := *loaded
	tamperedCfg.FingerprintHex = strings.Repeat("0", 64)
	if _, _, _, _, err := tamperedCfg.ParseAndValidate(); err == nil {
		t.Fatal("expected tampered recipient fingerprint to fail validation")
	}

	if err := RunCeremonySelfTest(pw, loaded); err != nil {
		t.Fatalf("RunCeremonySelfTest failed: %v", err)
	}
	if err := RunCeremonySelfTest([]byte("wrong passphrase"), loaded); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("expected ErrWrongPassphrase on self-test mismatch, got: %v", err)
	}

	// Test 0-byte, exact chunk boundary (1024 B), and multi-chunk (3500 B) streams.
	for _, size := range []int{0, 1024, 2048, 3500} {
		plain := bytes.Repeat([]byte("ArkfileHybridPQTest!"), (size/20)+1)[:size]
		var cipherBuf bytes.Buffer
		if err := EncryptStream(bytes.NewReader(plain), &cipherBuf, loaded, 1024); err != nil {
			t.Fatalf("EncryptStream(size=%d) failed: %v", size, err)
		}

		hdrInfo, err := InspectArchiveHeader(bytes.NewReader(cipherBuf.Bytes()))
		if err != nil {
			t.Fatalf("InspectArchiveHeader failed: %v", err)
		}
		if hdrInfo.ShortFingerprint != loaded.ShortFingerprint {
			t.Fatalf("header short fingerprint %s != %s", hdrInfo.ShortFingerprint, loaded.ShortFingerprint)
		}

		var outBuf bytes.Buffer
		if _, err := DecryptStream(bytes.NewReader(cipherBuf.Bytes()), &outBuf, pw); err != nil {
			t.Fatalf("DecryptStream(size=%d) failed: %v", size, err)
		}
		if !bytes.Equal(plain, outBuf.Bytes()) {
			t.Fatalf("decrypted plaintext mismatch for size=%d", size)
		}
	}

	// Tamper & attack checks on a 2500-byte 3-chunk ciphertext (chunkSize=1024).
	samplePlain := bytes.Repeat([]byte("SecretBackupPayload-"), 125)
	var validCT bytes.Buffer
	if err := EncryptStream(bytes.NewReader(samplePlain), &validCT, loaded, 1024); err != nil {
		t.Fatal(err)
	}
	ctBytes := validCT.Bytes()

	// 1. Wrong passphrase rejected before streaming.
	if _, err := DecryptStream(bytes.NewReader(ctBytes), io.Discard, []byte("wrong-passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("expected ErrWrongPassphrase, got: %v", err)
	}

	// 2. Flip bit in KEM ciphertext inside header (offset 100 is inside ML-KEM-1024 ciphertext).
	mutKEM := append([]byte(nil), ctBytes...)
	mutKEM[100] ^= 0x01
	if _, err := DecryptStream(bytes.NewReader(mutKEM), io.Discard, pw); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on KEM tamper, got: %v", err)
	}

	// 3. Flip bit in encrypted chunk body near the end.
	mutBody := append([]byte(nil), ctBytes...)
	mutBody[len(mutBody)-10] ^= 0x80
	if _, err := DecryptStream(bytes.NewReader(mutBody), io.Discard, pw); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on chunk body tamper, got: %v", err)
	}

	// 4. Truncate archive after first chunk (before final chunk flag 0x01).
	truncLen := len(ctBytes) - 500
	if _, err := DecryptStream(bytes.NewReader(ctBytes[:truncLen]), io.Discard, pw); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on truncated archive, got: %v", err)
	}

	// 5. Append trailing byte after final chunk.
	withTrailing := append(append([]byte(nil), ctBytes...), 0x42)
	if _, err := DecryptStream(bytes.NewReader(withTrailing), io.Discard, pw); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("expected ErrCorruptArchive on trailing garbage, got: %v", err)
	}
}

func TestArchiveBundleRoundTripAndPathWhitelist(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "opt-arkfile")
	backupCfgDir := filepath.Join(tmp, "etc-arkfile-backup")

	mustWrite := func(rel string, content []byte, mode os.FileMode) {
		full := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, content, mode); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("etc/secrets.env", []byte("ARKFILE_DOMAIN=vault.example.test\nARKFILE_MASTER_KEY="+strings.Repeat("ab", 32)+"\n"), 0640)
	mustWrite("etc/keys/user-secret-master.bin", bytes.Repeat([]byte{0x33}, 32), 0400)
	mustWrite("etc/rqlite-auth.json", []byte(`[{"username":"u","password":"p"}]`), 0640)
	mustWrite("etc/keys/tls/ca/ca.crt", []byte("FAKE-CA-CERT"), 0644)

	sqlitePath := filepath.Join(tmp, "rqlite.sqlite")
	if err := os.WriteFile(sqlitePath, syntheticSQLiteBytes("table-data"), 0600); err != nil {
		t.Fatal(err)
	}

	hostCfg := HostPathsConfig{
		BaseDir:            baseDir,
		BackupConfigDir:    backupCfgDir,
		CaddyEnvPath:       filepath.Join(tmp, "missing-caddy-env"),
		CaddyfilePath:      filepath.Join(tmp, "missing-Caddyfile"),
		IncludeInternalTLS: true,
	}
	files, err := CollectHostFiles(hostCfg)
	if err != nil {
		t.Fatalf("CollectHostFiles failed: %v", err)
	}
	if len(files) != 4 {
		t.Fatalf("expected 4 collected files, got %d", len(files))
	}

	pw := []byte("abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion abrasive abreast")
	priv, err := GenerateRecipient(pw, fastTestKDF())
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Zero()

	var archiveBuf bytes.Buffer
	builtManifest, err := CreateEncryptedArchive(&archiveBuf, BundleInput{
		SQLitePath:       sqlitePath,
		Files:            files,
		ArkfileDomain:    "vault.example.test",
		DeployedVersion:  "v1.26.8",
		BinaryVersion:    "v1.26.8",
		RqliteRaftIndex:  42,
		RecipientShortFP: priv.Public.ShortFingerprint,
		RowCounts:        TableRowCounts{Users: 3, FileMetadata: 9, SystemKeys: 5},
	}, &priv.Public, 2048)
	if err != nil {
		t.Fatalf("CreateEncryptedArchive failed: %v", err)
	}
	if builtManifest.RqliteRaftIndex != 42 || len(builtManifest.Files) != 4 {
		t.Fatalf("unexpected manifest: %+v", builtManifest)
	}

	// Verify without writing plaintext to disk.
	verifiedManifest, _, err := VerifyEncryptedArchive(bytes.NewReader(archiveBuf.Bytes()), pw)
	if err != nil {
		t.Fatalf("VerifyEncryptedArchive failed: %v", err)
	}
	if verifiedManifest.SQLiteSHA256Hex != builtManifest.SQLiteSHA256Hex {
		t.Fatal("verified manifest sqlite SHA-256 mismatch")
	}

	// Decrypt and extract to staging dir, then run VerifyExtractedBundleDir.
	extractDir := filepath.Join(tmp, "extracted")
	_, _, err = DecryptAndExtractArchive(bytes.NewReader(archiveBuf.Bytes()), pw, extractDir)
	if err != nil {
		t.Fatalf("DecryptAndExtractArchive failed: %v", err)
	}
	if _, err := VerifyExtractedBundleDir(extractDir); err != nil {
		t.Fatalf("VerifyExtractedBundleDir failed: %v", err)
	}

	// Tampering with an extracted file must fail VerifyExtractedBundleDir.
	extractedSecrets := filepath.Join(extractDir, "files", "opt", "arkfile", "etc", "secrets.env")
	if err := os.WriteFile(extractedSecrets, []byte("TAMPERED"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyExtractedBundleDir(extractDir); err == nil {
		t.Fatal("expected tampered extracted file to fail VerifyExtractedBundleDir")
	}

	// Craft a malicious tar.gz containing a path-traversal entry and ensure unpackAndVerifyTarGz rejects it.
	var badTarGz bytes.Buffer
	gzw := gzip.NewWriter(&badTarGz)
	tw := tar.NewWriter(gzw)
	mBytes, _ := json.Marshal(builtManifest)
	_ = writeTarBytes(tw, "manifest.json", mBytes, 0600, time.Now())
	_ = tw.WriteHeader(&tar.Header{Name: "files/../../etc/shadow", Typeflag: tar.TypeReg, Size: 4, Mode: 0600})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	_ = gzw.Close()

	var encEvil bytes.Buffer
	if err := EncryptStream(bytes.NewReader(badTarGz.Bytes()), &encEvil, &priv.Public, 1024); err != nil {
		t.Fatal(err)
	}
	evilOut := filepath.Join(tmp, "evil-out")
	if _, _, err := DecryptAndExtractArchive(bytes.NewReader(encEvil.Bytes()), pw, evilOut); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("expected path traversal tar entry to fail with ErrCorruptArchive, got: %v", err)
	}
}

func TestPreflightAtomicWriteAndCountRetention(t *testing.T) {
	origStatfs := StatfsFunc
	defer func() { StatfsFunc = origStatfs }()

	stageDir := t.TempDir()
	backupDir := t.TempDir()

	// 1. Insufficient staging tmpfs space (<2x 64 MiB floor) fails.
	StatfsFunc = func(p string) (FilesystemSpace, error) {
		if p == stageDir {
			return FilesystemSpace{TotalBytes: 200 << 20, AvailableBytes: 100 << 20}, nil
		}
		return FilesystemSpace{TotalBytes: 10 << 30, AvailableBytes: 5 << 30}, nil
	}
	if err := PreflightDiskSpace(stageDir, backupDir, 64<<20, 512, 10); err == nil {
		t.Fatal("expected preflight failure when staging tmpfs has <2x estimated bytes")
	}

	// 2. Insufficient destination MiB reserve fails.
	StatfsFunc = func(p string) (FilesystemSpace, error) {
		if p == stageDir {
			return FilesystemSpace{TotalBytes: 1 << 30, AvailableBytes: 512 << 20}, nil
		}
		return FilesystemSpace{TotalBytes: 2 << 30, AvailableBytes: 550 << 20}, nil
	}
	if err := PreflightDiskSpace(stageDir, backupDir, 64<<20, 512, 10); err == nil {
		t.Fatal("expected preflight failure when remaining destination space < 512 MiB")
	}

	// 3. Sufficient space passes.
	StatfsFunc = func(_ string) (FilesystemSpace, error) {
		return FilesystemSpace{TotalBytes: 20 << 30, AvailableBytes: 10 << 30}, nil
	}
	if err := PreflightDiskSpace(stageDir, backupDir, 64<<20, 512, 10); err != nil {
		t.Fatalf("expected preflight to pass, got: %v", err)
	}

	// 4. Write 4 timestamped archives atomically and verify PruneOldArchives(keep=3) removes only the oldest.
	baseTS := time.Date(2026, 12, 10, 3, 30, 0, 0, time.UTC)
	var names []string
	for i := 0; i < 4; i++ {
		fn := FormatArchiveFilename("arkfile.net", baseTS.Add(time.Duration(i)*7*24*time.Hour))
		names = append(names, fn)
		payload := []byte(fmt.Sprintf("encrypted-archive-%d", i))
		res, err := WriteArchiveAtomic(backupDir, fn, -1, func(w io.Writer) error {
			_, werr := w.Write(payload)
			return werr
		})
		if err != nil {
			t.Fatalf("WriteArchiveAtomic(%d) failed: %v", i, err)
		}
		expectedSum := sha256.Sum256(payload)
		if res.SHA256Hex != hex.EncodeToString(expectedSum[:]) {
			t.Fatalf("unexpected SHA-256 sidecar digest: %s", res.SHA256Hex)
		}
	}

	pruned, err := PruneOldArchives(backupDir, 3)
	if err != nil {
		t.Fatalf("PruneOldArchives failed: %v", err)
	}
	if len(pruned) != 1 || pruned[0] != names[0] {
		t.Fatalf("expected oldest archive %s to be pruned, got: %v", names[0], pruned)
	}

	remaining, err := ListLocalArchives(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 3 || remaining[0].Filename != names[3] || remaining[2].Filename != names[1] {
		t.Fatalf("unexpected remaining archives: %+v", remaining)
	}
	if _, err := os.Stat(filepath.Join(backupDir, names[0]+".sha256")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected pruned archive's .sha256 sidecar to be removed as well")
	}
}

func TestRqliteSnapshotTrailerAndBootFallback(t *testing.T) {
	streamErrMode := false
	bootRejectMode := false
	var loadedBytes []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "dbuser" || p != "dbpass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"store":{"ready":true,"raft":{"applied_index":"184"}}}`))
		case "/db/backup":
			w.Header().Set("Trailer", rqliteStreamErrorTrailer)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(syntheticSQLiteBytes("snapshot-ok"))
			if streamErrMode {
				w.Header().Set(rqliteStreamErrorTrailer, "simulated disk read error")
			}
		case "/boot":
			if bootRejectMode {
				http.Error(w, "node already booted", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(r.Body)
			loadedBytes = b
			w.WriteHeader(http.StatusOK)
		case "/db/load":
			b, _ := io.ReadAll(r.Body)
			loadedBytes = b
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[{}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ep := RqliteEndpoint{
		BaseURL:  srv.URL,
		Username: "dbuser",
		Password: "dbpass",
	}

	ctx := context.Background()
	st, err := ep.FetchStatus(ctx)
	if err != nil || !st.Ready || st.RaftIndex != 184 {
		t.Fatalf("FetchStatus unexpected: %+v err=%v", st, err)
	}

	tmp := t.TempDir()
	okSnap := filepath.Join(tmp, "ok.sqlite")
	if _, err := ep.DownloadConsistentSnapshot(ctx, okSnap); err != nil {
		t.Fatalf("DownloadConsistentSnapshot failed: %v", err)
	}

	// Mid-stream trailer error must reject and delete the partial file.
	streamErrMode = true
	badSnap := filepath.Join(tmp, "bad.sqlite")
	if _, err := ep.DownloadConsistentSnapshot(ctx, badSnap); err == nil {
		t.Fatal("expected X-Rqlite-Stream-Error trailer to fail DownloadConsistentSnapshot")
	}
	if _, err := os.Stat(badSnap); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected failed snapshot file to be removed")
	}

	// Restore via /boot, then verify fallback to /db/load when /boot returns 400.
	if err := ep.RestoreSQLiteSnapshot(ctx, okSnap, true); err != nil {
		t.Fatalf("RestoreSQLiteSnapshot(/boot) failed: %v", err)
	}
	if len(loadedBytes) != 4096 {
		t.Fatalf("expected 4096 bytes uploaded to /boot, got %d", len(loadedBytes))
	}

	loadedBytes = nil
	bootRejectMode = true
	if err := ep.RestoreSQLiteSnapshot(ctx, okSnap, true); err != nil {
		t.Fatalf("RestoreSQLiteSnapshot fallback to /db/load failed: %v", err)
	}
	if len(loadedBytes) != 4096 {
		t.Fatalf("expected 4096 bytes uploaded to /db/load fallback, got %d", len(loadedBytes))
	}
}
