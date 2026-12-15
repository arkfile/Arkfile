package main

import (
	"flag"
	"fmt"
	"strings"
)

// handleVerifyFileCommand streams SHA-256 of a local file and compares it to
// an expected digest. It does not contact the server and does not use a password.
func handleVerifyFileCommand(args []string) error {
	fs := flag.NewFlagSet("verify-file", flag.ExitOnError)
	filePath := fs.String("file", "", "Path of the local file to hash")
	expected := fs.String("sha256", "", "Expected SHA-256 digest as 64 hex characters")
	fs.Usage = func() {
		fmt.Print("Usage: arkfile-client verify-file --file PATH --sha256 HEX\n\nStream SHA-256 of a local file and compare it to the expected digest. No password and no server.\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *filePath == "" || *expected == "" {
		return fmt.Errorf("--file and --sha256 are required")
	}
	want := strings.ToLower(strings.TrimSpace(*expected))
	if !isLowerHexSHA256(want) {
		return fmt.Errorf("--sha256 must be 64 hex characters")
	}
	got, err := computeStreamingSHA256(*filePath)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("[FAIL] SHA-256 mismatch\n  Expected: %s\n  Got:      %s", want, got)
	}
	fmt.Printf("[OK] SHA-256 verified: %s\n", got)
	return nil
}
