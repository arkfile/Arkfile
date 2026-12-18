package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	arkcrypto "github.com/arkfile/Arkfile/crypto"
	"github.com/golang-jwt/jwt/v5"
)

// Two-tier, versioned JWT signing keys.
//
// The temp-tier key signs short-lived tokens issued by OPAQUE finalize that
// carry aud=arkfile-mfa and requires_mfa=true. Those tokens are only valid
// at /api/mfa/{setup,verify,auth}, validated by MFAJWTMiddleware against
// the temp verification key(s).
//
// The full-tier key signs full-access tokens issued after a successful MFA
// step (or via /api/refresh on an existing full session). Those tokens carry
// aud=arkfile-api and requires_mfa=false and are validated by JWTMiddleware
// against the full verification key(s).
//
// Two separate keys make audience confusion structurally impossible:
// presenting a temp token to JWTMiddleware fails signature verification
// before any claim is inspected, and vice versa. The audience claim is
// enforced as defense in depth in ParseTokenFunc.
//
// Each tier is versioned. Tokens are always signed with the active version,
// but every version still present in system_keys is accepted for
// verification. Fresh deployments and rotations generate 64-byte HS512
// (HMAC-SHA512) secrets, while legacy 32-byte Ed25519 seeds remain loadable
// in the verification set during a migration overlap until retired. The active
// version is recorded as a metadata row in system_keys.
const (
	jwtKeyType      = "jwt"
	jwtHS512KeySize = 64

	jwtTempKeyIDPrefix = "jwt_signing_key_temp_v"
	jwtFullKeyIDPrefix = "jwt_signing_key_full_v"

	jwtTempActiveVersionKeyID = "jwt_signing_active_version_temp"
	jwtFullActiveVersionKeyID = "jwt_signing_active_version_full"
)

// JWTVerificationKey pairs a verification key with the JWT signing algorithm
// that produced its signatures.
type JWTVerificationKey struct {
	Method jwt.SigningMethod
	Key    any
}

type jwtSigningKey struct {
	method  jwt.SigningMethod
	signKey any
	verKey  any
}

// jwtKeyRing holds the active signing key plus every verification key still
// accepted during a rotation overlap window. verifyKeys is ordered with the
// active key first for a fast common-case match.
type jwtKeyRing struct {
	activeVersion int
	signing       jwtSigningKey
	verifyKeys    []JWTVerificationKey
}

var (
	jwtKeysMu   sync.RWMutex
	jwtTempRing *jwtKeyRing
	jwtFullRing *jwtKeyRing
)

func generateJWTHS512KeyBytes() ([]byte, error) {
	secret := make([]byte, jwtHS512KeySize)
	if _, err := io.ReadFull(rand.Reader, secret); err != nil {
		return nil, fmt.Errorf("failed to generate HS512 JWT signing secret: %w", err)
	}
	return secret, nil
}

func parseJWTKeyMaterial(raw []byte) (jwtSigningKey, error) {
	switch len(raw) {
	case jwtHS512KeySize:
		secret := slices.Clone(raw)
		return jwtSigningKey{
			method:  jwt.SigningMethodHS512,
			signKey: secret,
			verKey:  secret,
		}, nil
	case ed25519.SeedSize:
		priv := ed25519.NewKeyFromSeed(raw)
		return jwtSigningKey{
			method:  jwt.SigningMethodEdDSA,
			signKey: priv,
			verKey:  priv.Public(),
		}, nil
	default:
		return jwtSigningKey{}, fmt.Errorf("unsupported JWT signing key length %d (expected %d for HS512 or %d for legacy Ed25519)", len(raw), jwtHS512KeySize, ed25519.SeedSize)
	}
}

func cloneJWTKeyValue(k any) any {
	switch v := k.(type) {
	case []byte:
		return slices.Clone(v)
	case ed25519.PrivateKey:
		return ed25519.PrivateKey(slices.Clone(v))
	case ed25519.PublicKey:
		return ed25519.PublicKey(slices.Clone(v))
	default:
		return k
	}
}

// InspectJWTKeyMaterial validates decrypted system_keys bytes for a JWT signing
// key and returns its JWT algorithm name ("HS512" or legacy "EdDSA").
func InspectJWTKeyMaterial(raw []byte) (string, error) {
	key, err := parseJWTKeyMaterial(raw)
	if err != nil {
		return "", err
	}
	return key.method.Alg(), nil
}

func signWithJWTKey(payload []byte, key any) ([]byte, error) {
	switch k := key.(type) {
	case []byte:
		if len(k) != jwtHS512KeySize {
			return nil, fmt.Errorf("invalid HS512 key length %d", len(k))
		}
		mac := hmac.New(sha512.New, k)
		mac.Write(payload)
		return mac.Sum(nil), nil
	case ed25519.PrivateKey:
		return ed25519.Sign(k, payload), nil
	default:
		return nil, fmt.Errorf("unsupported JWT signing key type %T", key)
	}
}

func verifyWithJWTKey(payload, sig []byte, key any) bool {
	switch k := key.(type) {
	case []byte:
		if len(k) != jwtHS512KeySize {
			return false
		}
		mac := hmac.New(sha512.New, k)
		mac.Write(payload)
		return hmac.Equal(mac.Sum(nil), sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, payload, sig)
	default:
		return false
	}
}

// LoadJWTTempKeys ensures the temp-tier key ring is loaded from system_keys.
func LoadJWTTempKeys() error {
	return ensureRingLoaded(&jwtTempRing, jwtTempKeyIDPrefix, jwtTempActiveVersionKeyID)
}

// LoadJWTFullKeys ensures the full-tier key ring is loaded from system_keys.
func LoadJWTFullKeys() error {
	return ensureRingLoaded(&jwtFullRing, jwtFullKeyIDPrefix, jwtFullActiveVersionKeyID)
}

// LoadJWTKeys initializes both tiers. Kept for callers that just need to
// ensure the JWT subsystem is ready at startup.
func LoadJWTKeys() error {
	if err := LoadJWTTempKeys(); err != nil {
		return err
	}
	return LoadJWTFullKeys()
}

// ReloadJWTKeys reloads both tiers from system_keys, picking up any rotation
// (new active version, newly added or retired versions) without a restart.
func ReloadJWTKeys() error {
	tempRing, err := loadJWTRing(jwtTempKeyIDPrefix, jwtTempActiveVersionKeyID)
	if err != nil {
		return err
	}
	fullRing, err := loadJWTRing(jwtFullKeyIDPrefix, jwtFullActiveVersionKeyID)
	if err != nil {
		return err
	}

	jwtKeysMu.Lock()
	jwtTempRing = tempRing
	jwtFullRing = fullRing
	jwtKeysMu.Unlock()
	return nil
}

func ensureRingLoaded(ring **jwtKeyRing, keyIDPrefix, activeVersionKeyID string) error {
	jwtKeysMu.RLock()
	loaded := *ring != nil
	jwtKeysMu.RUnlock()
	if loaded {
		return nil
	}

	loadedRing, err := loadJWTRing(keyIDPrefix, activeVersionKeyID)
	if err != nil {
		return err
	}

	jwtKeysMu.Lock()
	if *ring == nil {
		*ring = loadedRing
	}
	jwtKeysMu.Unlock()
	return nil
}

// loadJWTRing reads all versions for a tier from system_keys, determines the
// active version from the metadata row (falling back to the highest present
// version), and builds the signing key and verification set.
func loadJWTRing(keyIDPrefix, activeVersionKeyID string) (*jwtKeyRing, error) {
	km, err := arkcrypto.GetKeyManager()
	if err != nil {
		return nil, fmt.Errorf("failed to get KeyManager: %w", err)
	}

	versions, err := listJWTVersions(km, keyIDPrefix)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		// Fresh deployment: bootstrap version 1 as a 64-byte HS512 secret.
		if _, err := km.GetOrGenerateKey(keyIDPrefix+"1", jwtKeyType, jwtHS512KeySize); err != nil {
			return nil, fmt.Errorf("failed to bootstrap JWT key %s1: %w", keyIDPrefix, err)
		}
		versions = []int{1}
	}

	activeVersion := versions[len(versions)-1]
	if raw, err := km.GetKey(activeVersionKeyID, jwtKeyType); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && containsInt(versions, n) {
			activeVersion = n
		}
	}

	verifyByVersion := make(map[int]JWTVerificationKey, len(versions))
	ring := &jwtKeyRing{activeVersion: activeVersion}
	for _, v := range versions {
		raw, err := km.GetKey(keyIDPrefix+strconv.Itoa(v), jwtKeyType)
		if err != nil {
			return nil, fmt.Errorf("failed to load JWT key %s%d: %w", keyIDPrefix, v, err)
		}
		parsed, err := parseJWTKeyMaterial(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid JWT key for %s%d: %w", keyIDPrefix, v, err)
		}
		verifyByVersion[v] = JWTVerificationKey{
			Method: parsed.method,
			Key:    parsed.verKey,
		}
		if v == activeVersion {
			ring.signing = parsed
		}
	}
	if ring.signing.signKey == nil {
		return nil, fmt.Errorf("active JWT version %d not found for %s", activeVersion, keyIDPrefix)
	}

	// Active key first, then the remaining versions in ascending order.
	ring.verifyKeys = append(ring.verifyKeys, JWTVerificationKey{
		Method: ring.signing.method,
		Key:    ring.signing.verKey,
	})
	for _, v := range versions {
		if v == activeVersion {
			continue
		}
		ring.verifyKeys = append(ring.verifyKeys, verifyByVersion[v])
	}
	return ring, nil
}

func listJWTVersions(km *arkcrypto.KeyManager, keyIDPrefix string) ([]int, error) {
	ids, err := km.ListKeyIDs(keyIDPrefix)
	if err != nil {
		return nil, err
	}
	var versions []int
	for _, id := range ids {
		suffix := strings.TrimPrefix(id, keyIDPrefix)
		if n, err := strconv.Atoi(suffix); err == nil {
			versions = append(versions, n)
		}
	}
	sort.Ints(versions)
	return versions, nil
}

func containsInt(xs []int, target int) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

// GetJWTTempPrivateKey returns the active signing key for temp tokens.
func GetJWTTempPrivateKey() any {
	if err := LoadJWTTempKeys(); err != nil {
		panic(fmt.Sprintf("JWT temp signing key not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return cloneJWTKeyValue(jwtTempRing.signing.signKey)
}

// GetJWTTempSigningMethod returns the active JWT signing method for temp tokens.
func GetJWTTempSigningMethod() jwt.SigningMethod {
	if err := LoadJWTTempKeys(); err != nil {
		panic(fmt.Sprintf("JWT temp signing method not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return jwtTempRing.signing.method
}

// GetJWTTempPublicKey returns the active verification key for temp tokens.
func GetJWTTempPublicKey() any {
	if err := LoadJWTTempKeys(); err != nil {
		panic(fmt.Sprintf("JWT temp verification key not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return cloneJWTKeyValue(jwtTempRing.signing.verKey)
}

// GetJWTFullPrivateKey returns the active signing key for full tokens.
func GetJWTFullPrivateKey() any {
	if err := LoadJWTFullKeys(); err != nil {
		panic(fmt.Sprintf("JWT full signing key not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return cloneJWTKeyValue(jwtFullRing.signing.signKey)
}

// GetJWTFullSigningMethod returns the active JWT signing method for full tokens.
func GetJWTFullSigningMethod() jwt.SigningMethod {
	if err := LoadJWTFullKeys(); err != nil {
		panic(fmt.Sprintf("JWT full signing method not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return jwtFullRing.signing.method
}

// GetJWTFullPublicKey returns the active verification key for full tokens.
func GetJWTFullPublicKey() any {
	if err := LoadJWTFullKeys(); err != nil {
		panic(fmt.Sprintf("JWT full verification key not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return cloneJWTKeyValue(jwtFullRing.signing.verKey)
}

// GetJWTTempVerificationKeys returns every temp-tier verification key currently
// accepted, active version first.
func GetJWTTempVerificationKeys() []JWTVerificationKey {
	if err := LoadJWTTempKeys(); err != nil {
		panic(fmt.Sprintf("JWT temp verification keys not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	out := make([]JWTVerificationKey, len(jwtTempRing.verifyKeys))
	for i, k := range jwtTempRing.verifyKeys {
		out[i] = JWTVerificationKey{
			Method: k.Method,
			Key:    cloneJWTKeyValue(k.Key),
		}
	}
	return out
}

// GetJWTFullVerificationKeys returns every full-tier verification key currently
// accepted, active version first.
func GetJWTFullVerificationKeys() []JWTVerificationKey {
	if err := LoadJWTFullKeys(); err != nil {
		panic(fmt.Sprintf("JWT full verification keys not available: %v", err))
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	out := make([]JWTVerificationKey, len(jwtFullRing.verifyKeys))
	for i, k := range jwtFullRing.verifyKeys {
		out[i] = JWTVerificationKey{
			Method: k.Method,
			Key:    cloneJWTKeyValue(k.Key),
		}
	}
	return out
}

// ActiveJWTKeyIDs returns the system_keys key ids of the active temp and full
// signing versions. Useful for health monitoring that must follow rotation.
func ActiveJWTKeyIDs() (tempKeyID, fullKeyID string, err error) {
	tempVersion, fullVersion, err := ActiveJWTKeyVersions()
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("%s%d", jwtTempKeyIDPrefix, tempVersion),
		fmt.Sprintf("%s%d", jwtFullKeyIDPrefix, fullVersion), nil
}

// ActiveJWTKeyVersions reports the active signing version of each tier.
func ActiveJWTKeyVersions() (tempVersion, fullVersion int, err error) {
	if err := LoadJWTKeys(); err != nil {
		return 0, 0, err
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return jwtTempRing.activeVersion, jwtFullRing.activeVersion, nil
}

// ActiveJWTKeyAlgorithms reports the active JWT algorithm name of each tier.
func ActiveJWTKeyAlgorithms() (tempAlg, fullAlg string, err error) {
	if err := LoadJWTKeys(); err != nil {
		return "", "", err
	}
	jwtKeysMu.RLock()
	defer jwtKeysMu.RUnlock()
	return jwtTempRing.signing.method.Alg(), jwtFullRing.signing.method.Alg(), nil
}

// ResetKeysForTest clears the loaded key rings for testing purposes.
// DO NOT USE IN PRODUCTION.
func ResetKeysForTest() {
	jwtKeysMu.Lock()
	jwtTempRing = nil
	jwtFullRing = nil
	jwtKeysMu.Unlock()
}
