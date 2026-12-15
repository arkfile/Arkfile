package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyFileCommandMatchAndMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	// SHA-256 of "abc"
	const sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if err := handleVerifyFileCommand([]string{"--file", path, "--sha256", sum}); err != nil {
		t.Fatal(err)
	}
	if err := handleVerifyFileCommand([]string{"--file", path, "--sha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}); err == nil {
		t.Fatal("expected mismatch")
	}
	if err := handleVerifyFileCommand([]string{"--file", path, "--sha256", "abcd"}); err == nil {
		t.Fatal("expected invalid digest")
	}
}
