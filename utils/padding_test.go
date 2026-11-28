package utils

import (
	"fmt"
	"math"
	"testing"
)

func TestCalculatePaddedSize(t *testing.T) {
	const (
		kiB = int64(1024)
		miB = 1024 * kiB
		giB = 1024 * miB
	)

	tests := []struct {
		name         string
		originalSize int64
		minExpected  int64
		maxExpected  int64
	}{
		{
			name:         "Zero size",
			originalSize: 0,
			minExpected:  0,
			maxExpected:  MinPaddingBlockBytes/10 - 1,
		},
		{
			name:         "Empty encrypted chunk (28 bytes)",
			originalSize: 28,
			minExpected:  64 * kiB,
			maxExpected:  64*kiB + (64*kiB)/10 - 1,
		},
		{
			name:         "Small file (< 1 MiB)",
			originalSize: 1024,
			minExpected:  64 * kiB,
			maxExpected:  64*kiB + (64*kiB)/10 - 1,
		},
		{
			name:         "Small file on exact 64 KiB boundary",
			originalSize: 64 * kiB,
			minExpected:  64 * kiB,
			maxExpected:  64*kiB + (64*kiB)/10 - 1,
		},
		{
			name:         "Medium file (50 MiB, 1 MiB block)",
			originalSize: 50 * miB,
			minExpected:  50 * miB,
			maxExpected:  50*miB + miB/10 - 1,
		},
		{
			name:         "Sub-ceiling transition (800 MiB + 1 byte, 8 MiB block)",
			originalSize: 800*miB + 1,
			minExpected:  808 * miB,
			maxExpected:  808*miB + (8*miB)/10 - 1,
		},
		{
			name:         "Canonical mobile large file (6 GiB + encryption overhead)",
			originalSize: 6*giB + 384*28,
			minExpected:  6*giB + 8*miB,
			maxExpected:  6*giB + 8*miB + (8*miB)/10 - 1,
		},
		{
			name:         "Large browser upload (22 GiB + encryption overhead)",
			originalSize: 22*giB + 1408*28,
			minExpected:  22*giB + 8*miB,
			maxExpected:  22*giB + 8*miB + (8*miB)/10 - 1,
		},
		{
			name:         "Very large archive (100 GiB + 1 byte)",
			originalSize: 100*giB + 1,
			minExpected:  100*giB + 8*miB,
			maxExpected:  100*giB + 8*miB + (8*miB)/10 - 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 50; i++ {
				padded, err := CalculatePaddedSize(tt.originalSize)
				if err != nil {
					t.Fatalf("CalculatePaddedSize(%d) failed: %v", tt.originalSize, err)
				}
				if padded < tt.minExpected {
					t.Fatalf("padded size %d < minExpected %d", padded, tt.minExpected)
				}
				if padded > tt.maxExpected {
					t.Fatalf("padded size %d > maxExpected %d", padded, tt.maxExpected)
				}
				if padded < tt.originalSize {
					t.Fatalf("padded size %d < original size %d", padded, tt.originalSize)
				}
				if padded-tt.originalSize > MaxPaddingBytes {
					t.Fatalf("padding %d exceeds MaxPaddingBytes (%d)", padded-tt.originalSize, MaxPaddingBytes)
				}
			}
		})
	}
}

func TestCalculatePaddedSizeBoundsRejection(t *testing.T) {
	if _, err := CalculatePaddedSize(-1); err == nil {
		t.Fatal("expected error for negative size")
	}
	if _, err := CalculatePaddedSize(math.MaxInt64); err == nil {
		t.Fatal("expected error for near-overflow int64 size")
	}
}

func TestPaddingBlockAlignmentCoalescesNearbySizes(t *testing.T) {
	const miB = int64(1024 * 1024)
	// Two nearby files inside the same 1 MiB bucket (between 50 MiB and 51 MiB)
	// must share the exact same block size and pre-jitter alignment boundary (51 MiB).
	sizeA := 50*miB + 17
	sizeB := 50*miB + 800*1024

	blockA := PaddingBlockSize(sizeA)
	blockB := PaddingBlockSize(sizeB)
	if blockA != miB || blockB != miB {
		t.Fatalf("expected 1 MiB block size for both, got %d and %d", blockA, blockB)
	}

	alignA := ((sizeA + blockA - 1) / blockA) * blockA
	alignB := ((sizeB + blockB - 1) / blockB) * blockB
	if alignA != 51*miB || alignB != 51*miB {
		t.Fatalf("expected shared 51 MiB alignment boundary, got %d and %d", alignA, alignB)
	}
}

func TestPaddingRandomization(t *testing.T) {
	originalSize := int64(1024 * 1024) // 1 MiB
	results := make(map[int64]bool)

	for i := 0; i < 10; i++ {
		padded, err := CalculatePaddedSize(originalSize)
		if err != nil {
			t.Fatalf("CalculatePaddedSize failed: %v", err)
		}
		results[padded] = true
	}

	if len(results) < 2 {
		t.Error("Expected different padded sizes due to randomization, but got consistent results")
	}
}

func BenchmarkCalculatePaddedSize(b *testing.B) {
	const (
		kiB = int64(1024)
		miB = 1024 * kiB
		giB = 1024 * miB
	)
	sizes := []int64{
		kiB,
		miB,
		50 * miB,
		6 * giB,
		22 * giB,
	}

	for _, size := range sizes {
		b.Run(formatSize(size), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := CalculatePaddedSize(size); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func formatSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%dB", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%d%ciB", bytes/div, "KMGTPE"[exp])
}
