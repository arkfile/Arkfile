package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/arkfile/Arkfile/crypto"
)

func TestBundleInteropWithKotlin(t *testing.T) {
	dir := os.Getenv("ARKFILE_BUNDLE_INTEROP_DIR")
	if dir == "" {
		t.Skip("ARKFILE_BUNDLE_INTEROP_DIR is not set")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	salt, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	account, err := crypto.DeriveAccountPasswordKey([]byte("ArkfileVectorPassword-2026!"), salt)
	if err != nil {
		t.Fatal(err)
	}
	spec := testBundleSpec{
		Dir:         dir,
		Name:        "go.arkbackup",
		FileID:      "00112233-4455-6677-8899-aabbccddeeff",
		Owner:       "Vector.User-2026",
		AccountKey:  account,
		AccountSalt: salt,
		Plaintext:   []byte("arkfile-go-bundle-interop"),
		Filename:    "interop.bin",
	}
	writeTestBundle(t, spec)

	kotlinBundle := filepath.Join(dir, "kotlin.arkbackup")
	if _, err := os.Stat(kotlinBundle); err != nil {
		return
	}
	validated, err := validateBundleFile(kotlinBundle)
	if err != nil {
		t.Fatalf("validate Kotlin bundle: %v", err)
	}
	if !accountKeyUnlocks(validated, account) {
		t.Fatal("fixture Account Key did not unlock the Kotlin bundle")
	}
	fek, _, err := unwrapFEK(validated.Meta.EncryptedFEK, account, validated.Meta.FileID)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	f, err := os.Open(kotlinBundle)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(validated.BlobOffset, 0); err != nil {
		t.Fatal(err)
	}
	if err := decryptBundleStream(context.Background(), f, validated.Meta, fek, &out); err != nil {
		t.Fatalf("decrypt Kotlin bundle: %v", err)
	}
	if out.String() != "arkfile-kotlin-bundle-interop" {
		t.Fatalf("Kotlin bundle plaintext = %q", out.String())
	}
}
