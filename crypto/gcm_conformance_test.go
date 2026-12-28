package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestAESGCMSharedFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/crypto-conformance-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		FileID string `json:"file_id"`
		AESGCM struct {
			Key        string `json:"key_hex"`
			Nonce      string `json:"nonce_hex"`
			Plaintext  string `json:"plaintext_hex"`
			AAD        string `json:"aad_hex"`
			Ciphertext string `json:"ciphertext_and_tag_hex"`
		} `json:"aes_gcm"`
		FileChunk struct {
			ChunkIndex        int64  `json:"chunk_index"`
			TotalChunks       int64  `json:"total_chunks"`
			FEKHex            string `json:"fek_hex"`
			NonceHex          string `json:"nonce_hex"`
			PlaintextHex      string `json:"plaintext_hex"`
			AADHex            string `json:"aad_hex"`
			EncryptedChunkHex string `json:"encrypted_chunk_hex"`
		} `json:"file_chunk"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		out, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	key := decode(fixture.AESGCM.Key)
	nonce := decode(fixture.AESGCM.Nonce)
	plaintext := decode(fixture.AESGCM.Plaintext)
	aad := decode(fixture.AESGCM.AAD)
	expected := decode(fixture.AESGCM.Ciphertext)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if got := gcm.Seal(nil, nonce, plaintext, aad); hex.EncodeToString(got) != hex.EncodeToString(expected) {
		t.Fatal("AES-GCM ciphertext does not match shared fixture")
	}
	decrypted, err := gcm.Open(nil, nonce, expected, aad)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(decrypted) != fixture.AESGCM.Plaintext {
		t.Fatal("AES-GCM plaintext does not match shared fixture")
	}

	// Verify pinned file-chunk ciphertext through the production DecryptGCMWithAAD and BuildChunkAAD helpers.
	chunkFEK := decode(fixture.FileChunk.FEKHex)
	chunkAAD := BuildChunkAAD(fixture.FileID, fixture.FileChunk.ChunkIndex, fixture.FileChunk.TotalChunks)
	if hex.EncodeToString(chunkAAD) != fixture.FileChunk.AADHex {
		t.Fatal("file chunk AAD does not match shared fixture")
	}
	encryptedChunk := decode(fixture.FileChunk.EncryptedChunkHex)
	chunkPlain, err := DecryptGCMWithAAD(encryptedChunk, chunkFEK, chunkAAD)
	if err != nil {
		t.Fatalf("DecryptGCMWithAAD on shared file chunk: %v", err)
	}
	if hex.EncodeToString(chunkPlain) != fixture.FileChunk.PlaintextHex {
		t.Fatal("file chunk plaintext does not match shared fixture")
	}
	if _, err := DecryptGCMWithAAD(encryptedChunk, chunkFEK, BuildChunkAAD(fixture.FileID, fixture.FileChunk.ChunkIndex+1, fixture.FileChunk.TotalChunks)); err == nil {
		t.Fatal("file chunk decrypted with wrong chunk index")
	}
}
