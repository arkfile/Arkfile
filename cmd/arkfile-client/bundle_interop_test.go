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
	customSalt, err := hex.DecodeString("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	if err != nil {
		t.Fatal(err)
	}
	customKey, err := crypto.DeriveCustomPasswordKey([]byte("ArkfileCustomInterop-2026!"), customSalt)
	if err != nil {
		t.Fatal(err)
	}

	writeTestBundle(t, testBundleSpec{
		Dir:         dir,
		Name:        "go.arkbackup",
		FileID:      "00112233-4455-6677-8899-aabbccddeeff",
		Owner:       "Vector.User-2026",
		AccountKey:  account,
		AccountSalt: salt,
		Plaintext:   []byte("arkfile-go-bundle-interop"),
		Filename:    "interop.bin",
	})

	writeTestBundle(t, testBundleSpec{
		Dir:          dir,
		Name:         "go-custom-multi.arkbackup",
		FileID:       "11223344-5566-4777-8888-99aabbccddee",
		Owner:        "Vector.User-2026",
		AccountKey:   account,
		AccountSalt:  salt,
		PasswordType: "custom",
		CustomKey:    customKey,
		CustomSalt:   customSalt,
		Plaintext:    []byte("arkfile-go-multi-chunk-custom-padded-interop-payload"),
		Filename:     "custom-multi.bin",
		Tags:         "kotlin,interop-v2",
		Hint:         "vector-custom-hint",
		ChunkSize:    16,
		PaddingBytes: 64,
	})

	kotlinBundle := filepath.Join(dir, "kotlin.arkbackup")
	if _, err := os.Stat(kotlinBundle); err != nil {
		return
	}
	verifyKotlinBundle := func(path string, kek []byte, wantPlain, wantTags, wantHint string) {
		t.Helper()
		validated, err := validateBundleFile(path)
		if err != nil {
			t.Fatalf("validate Kotlin bundle %s: %v", path, err)
		}
		if !accountKeyUnlocks(validated, account) {
			t.Fatalf("fixture Account Key did not unlock %s", path)
		}
		fek, _, err := unwrapFEK(validated.Meta.EncryptedFEK, kek, validated.Meta.FileID)
		if err != nil {
			t.Fatalf("unwrapFEK %s: %v", path, err)
		}
		var out bytes.Buffer
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Seek(validated.BlobOffset, 0); err != nil {
			t.Fatal(err)
		}
		if err := decryptBundleStream(context.Background(), f, validated.Meta, fek, &out); err != nil {
			t.Fatalf("decrypt Kotlin bundle %s: %v", path, err)
		}
		if out.String() != wantPlain {
			t.Fatalf("Kotlin bundle %s plaintext = %q, want %q", path, out.String(), wantPlain)
		}
		if wantTags != "" {
			gotTags, err := decryptMetadataField(validated.Meta.EncryptedTags, validated.Meta.TagsNonce, account, validated.Meta.FileID, crypto.AADFieldTags, validated.Meta.OwnerUsername)
			if err != nil || gotTags != wantTags {
				t.Fatalf("Kotlin bundle %s tags = (%q, %v), want %q", path, gotTags, err, wantTags)
			}
		}
		if wantHint != "" {
			gotHint, err := decryptMetadataField(validated.Meta.EncryptedPasswordHint, validated.Meta.PasswordHintNonce, account, validated.Meta.FileID, crypto.AADFieldPasswordHint, validated.Meta.OwnerUsername)
			if err != nil || gotHint != wantHint {
				t.Fatalf("Kotlin bundle %s hint = (%q, %v), want %q", path, gotHint, err, wantHint)
			}
		}
	}

	verifyKotlinBundle(kotlinBundle, account, "arkfile-kotlin-bundle-interop", "", "")
	verifyKotlinBundle(
		filepath.Join(dir, "kotlin-custom-multi.arkbackup"),
		customKey,
		"arkfile-kotlin-multi-chunk-custom-padded-interop-payload",
		"kotlin,interop-v2",
		"vector-custom-hint",
	)
}
