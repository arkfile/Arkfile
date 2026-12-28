package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

const (
	cryptoConformanceV2SHA256      = "ac975c0f4b8b90eb0a9c294b6709a568868a08c6f099a18d61ed5246cd2fea1e"
	argon2ConformanceVectorsSHA256 = "bf5c9f35607d2b85f9463b9e272b89e4c30b836f4f2495379c6bc2f69d9d2cce"
)

func TestCryptoFixtureBytesPinned(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"testdata/crypto-conformance-v2.json", cryptoConformanceV2SHA256},
		{"testdata/argon2-conformance-vectors.json", argon2ConformanceVectorsSHA256},
	}
	for _, tc := range cases {
		body, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		got := hex.EncodeToString(sum[:])
		if got != tc.want {
			t.Fatalf("%s SHA-256 = %s, want %s", tc.path, got, tc.want)
		}
	}
}
