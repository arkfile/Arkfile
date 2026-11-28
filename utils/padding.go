package utils

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
)

const (
	// MinPaddingBlockBytes is the minimum block-alignment unit (64 KiB).
	MinPaddingBlockBytes int64 = 64 * 1024

	// MaxPaddingBlockBytes is the maximum block-alignment unit (8 MiB).
	// Keeping the alignment block <= 8 MiB ensures that block rounding plus
	// up to 10% random jitter (~819 KiB) stays strictly within MaxPaddingBytes (16 MiB).
	MaxPaddingBlockBytes int64 = 8 * 1024 * 1024

	// MaxPaddingBytes is the hard ceiling on total appended padding (16 MiB).
	// Matches one plaintext chunk and bounds server memory during final-part upload.
	MaxPaddingBytes int64 = 16 * 1024 * 1024
)

// PaddingBlockSize returns the power-of-two block alignment step for a given
// pre-padding encrypted stream size. Selecting the largest power of two <=
// originalSize/32 clamped to [64 KiB, 8 MiB] ensures nearby files coalesce onto
// the same fixed block boundary before jitter and keeps every tier transition
// aligned on an exact multiple of both adjacent block sizes.
func PaddingBlockSize(originalSize int64) int64 {
	target := originalSize / 32
	if target <= MinPaddingBlockBytes {
		return MinPaddingBlockBytes
	}
	if target >= MaxPaddingBlockBytes {
		return MaxPaddingBlockBytes
	}
	block := MinPaddingBlockBytes
	for block*2 <= target {
		block *= 2
	}
	return block
}

// CalculatePaddedSize returns the padded size for a given pre-padding encrypted
// stream size using power-of-two block alignment plus cryptographically random
// jitter (0 to 10% of the block size), bounded by MaxPaddingBytes (16 MiB).
func CalculatePaddedSize(originalSize int64) (int64, error) {
	if originalSize < 0 {
		return 0, fmt.Errorf("original size cannot be negative: %d", originalSize)
	}
	if originalSize > math.MaxInt64-MaxPaddingBytes {
		return 0, fmt.Errorf("original size exceeds padding bounds: %d", originalSize)
	}

	blockSize := PaddingBlockSize(originalSize)

	maxJitter := blockSize / 10
	if maxJitter <= 0 {
		maxJitter = 1
	}
	jitter, err := rand.Int(rand.Reader, big.NewInt(maxJitter))
	if err != nil {
		return 0, fmt.Errorf("failed to generate random padding jitter: %w", err)
	}

	aligned := ((originalSize + blockSize - 1) / blockSize) * blockSize
	padded := aligned + jitter.Int64()
	if padded-originalSize > MaxPaddingBytes {
		return 0, fmt.Errorf("calculated padding %d exceeds maximum allowed %d", padded-originalSize, MaxPaddingBytes)
	}
	return padded, nil
}
