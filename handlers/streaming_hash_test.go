package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUploadHashTrackerAcceptsOrderedChunks(t *testing.T) {
	const sessionID = "hash-ordered"
	t.Cleanup(func() { discardUploadHashes(sessionID) })

	noteUploadChunkHashed(sessionID, 0, []byte("aaa"), []byte("aaa"))
	noteUploadChunkHashed(sessionID, 1, []byte("bb"), []byte("bbPAD"))

	enc, blob, ok := usableUploadHashes(sessionID, 2, 5, 8)
	require.True(t, ok)
	sum := sha256.Sum256([]byte("aaabb"))
	require.Equal(t, hex.EncodeToString(sum[:]), enc)
	sum = sha256.Sum256([]byte("aaabbPAD"))
	require.Equal(t, hex.EncodeToString(sum[:]), blob)
}

func TestUploadHashTrackerRejectsGap(t *testing.T) {
	const sessionID = "hash-gap"
	t.Cleanup(func() { discardUploadHashes(sessionID) })

	noteUploadChunkHashed(sessionID, 1, []byte("bb"), []byte("bb"))
	noteUploadChunkHashed(sessionID, 0, []byte("aa"), []byte("aa"))
	_, _, ok := usableUploadHashes(sessionID, 2, 4, 4)
	require.False(t, ok)
}

func TestHashStoredObjectSplitsPadding(t *testing.T) {
	body := []byte("ciphertext-bytes")
	padding := []byte("pad")
	enc, blob, err := hashStoredObject(bytes.NewReader(append(body, padding...)), int64(len(body)), int64(len(body)+len(padding)))
	require.NoError(t, err)
	sum := sha256.Sum256(body)
	require.Equal(t, hex.EncodeToString(sum[:]), enc)
	sum = sha256.Sum256(append(body, padding...))
	require.Equal(t, hex.EncodeToString(sum[:]), blob)
}
