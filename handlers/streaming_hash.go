package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"sync"

	"github.com/arkfile/Arkfile/storage"
)

// uploadHashTracker is the in-memory running hash for one upload session.
// Chunks are folded in only while they arrive in order. A gap, a restart, or
// two chunks in flight invalidates the tracker so completion recomputes the
// hashes from the stored object instead of hashing the wrong byte order.
type uploadHashTracker struct {
	mu        sync.Mutex
	encHash   hash.Hash
	blobHash  hash.Hash
	nextChunk int
	encBytes  int64
	blobBytes int64
	valid     bool
}

var (
	uploadHashTrackers = map[string]*uploadHashTracker{}
	hashStateMutex     sync.Mutex
)

func newUploadHashTracker() *uploadHashTracker {
	return &uploadHashTracker{
		valid:    true,
		encHash:  sha256.New(),
		blobHash: sha256.New(),
	}
}

// noteUploadChunkHashed folds one stored chunk into the session hashes when
// it is the next chunk in order. encrypted is the ciphertext chunk. stored is
// the bytes written to object storage, including padding on the final chunk.
func noteUploadChunkHashed(sessionID string, chunkNumber int, encrypted, stored []byte) {
	hashStateMutex.Lock()
	tr := uploadHashTrackers[sessionID]
	if tr == nil {
		tr = newUploadHashTracker()
		uploadHashTrackers[sessionID] = tr
	}
	hashStateMutex.Unlock()

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !tr.valid || chunkNumber != tr.nextChunk {
		tr.valid = false
		return
	}
	_, _ = tr.encHash.Write(encrypted)
	_, _ = tr.blobHash.Write(stored)
	tr.encBytes += int64(len(encrypted))
	tr.blobBytes += int64(len(stored))
	tr.nextChunk++
}

// usableUploadHashes returns the in-memory hashes when every chunk was folded
// in order and the byte counts match the session. The hashes are copies, so
// the tracker can be discarded afterwards.
func usableUploadHashes(sessionID string, totalChunks int, totalSize, paddedSize int64) (encHex, blobHex string, ok bool) {
	hashStateMutex.Lock()
	tr := uploadHashTrackers[sessionID]
	hashStateMutex.Unlock()
	if tr == nil {
		return "", "", false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !tr.valid || tr.nextChunk != totalChunks || tr.encBytes != totalSize || tr.blobBytes != paddedSize {
		return "", "", false
	}
	return hex.EncodeToString(tr.encHash.Sum(nil)), hex.EncodeToString(tr.blobHash.Sum(nil)), true
}

func discardUploadHashes(sessionID string) {
	hashStateMutex.Lock()
	delete(uploadHashTrackers, sessionID)
	hashStateMutex.Unlock()
}

// hashStoredObject hashes the first totalSize bytes as the encrypted stream
// and the full paddedSize bytes as the stored blob. The reader must yield the
// assembled object in chunk order.
func hashStoredObject(r io.Reader, totalSize, paddedSize int64) (string, string, error) {
	if totalSize < 0 || paddedSize < totalSize {
		return "", "", fmt.Errorf("invalid stored object length")
	}
	enc := sha256.New()
	blob := sha256.New()
	buf := make([]byte, 1024*1024)
	var read int64
	for read < paddedSize {
		want := paddedSize - read
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, err := io.ReadFull(r, buf[:want])
		if err != nil {
			return "", "", fmt.Errorf("read stored object: %w", err)
		}
		chunk := buf[:n]
		if read < totalSize {
			encEnd := totalSize - read
			if encEnd > int64(n) {
				encEnd = int64(n)
			}
			if _, err := enc.Write(chunk[:encEnd]); err != nil {
				return "", "", err
			}
		}
		if _, err := blob.Write(chunk); err != nil {
			return "", "", err
		}
		read += int64(n)
	}
	return hex.EncodeToString(enc.Sum(nil)), hex.EncodeToString(blob.Sum(nil)), nil
}

// recomputeStoredUploadHashes streams the assembled object and returns the
// encrypted-stream and stored-blob SHA-256 hex digests.
func recomputeStoredUploadHashes(ctx context.Context, storageID string, totalSize, paddedSize int64) (string, string, error) {
	if storage.Registry == nil {
		return "", "", fmt.Errorf("storage unavailable")
	}
	obj, _, err := storage.Registry.GetObjectWithFallback(ctx, storageID, storage.GetObjectOptions{})
	if err != nil {
		return "", "", err
	}
	defer obj.Close()
	return hashStoredObject(io.LimitReader(obj, paddedSize), totalSize, paddedSize)
}
