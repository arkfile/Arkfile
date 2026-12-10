package sqlitecheck

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"github.com/arkfile/Arkfile/crypto"
)

func TestVerifySnapshotAndKeysDetectsTornKeyRotation(t *testing.T) {
	tmp := t.TempDir()
	sqlitePath := filepath.Join(tmp, "snapshot.sqlite")

	db, err := sql.Open("sqlite3", sqlitePath)
	if err != nil {
		t.Fatal(err)
	}

	schema := `
	CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL);
	CREATE TABLE file_metadata (id INTEGER PRIMARY KEY, file_id TEXT UNIQUE NOT NULL);
	CREATE TABLE file_storage_locations (id INTEGER PRIMARY KEY, file_id TEXT NOT NULL);
	CREATE TABLE file_share_keys (id INTEGER PRIMARY KEY, share_id TEXT NOT NULL);
	CREATE TABLE storage_providers (provider_id TEXT PRIMARY KEY);
	CREATE TABLE system_keys (
		key_id TEXT PRIMARY KEY,
		key_type TEXT NOT NULL,
		encrypted_data BLOB NOT NULL,
		nonce BLOB NOT NULL
	);
	CREATE TABLE user_mfa_credentials (
		credential_id TEXT PRIMARY KEY,
		username TEXT NOT NULL,
		method_type TEXT NOT NULL,
		credential_data BLOB NOT NULL
	);
	CREATE TABLE user_contact_info (
		username TEXT PRIMARY KEY,
		encrypted_data BLOB NOT NULL,
		nonce TEXT NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		t.Fatal(err)
	}

	if _, err := db.Exec(`INSERT INTO users (username) VALUES ('alice_vault_user')`); err != nil {
		db.Close()
		t.Fatal(err)
	}

	envMaster := bytes.Repeat([]byte{0x4a}, 32)
	userMaster := bytes.Repeat([]byte{0x7b}, 32)

	encSys, nonceSys, err := crypto.EncryptSystemKeyWithMaster(envMaster, []byte("jwt-secret-bytes-1234567890123456"), "jwt")
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO system_keys (key_id, key_type, encrypted_data, nonce) VALUES (?, ?, ?, ?)`,
		"jwt_signing_key_full_v1", "jwt", hex.EncodeToString(encSys), hex.EncodeToString(nonceSys)); err != nil {
		db.Close()
		t.Fatal(err)
	}

	mfaKey, err := crypto.DeriveMFAUserKeyFromMaster(userMaster, "alice_vault_user")
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	mfaCT, err := crypto.EncryptGCM([]byte("JBSWY3DPEHPK3PXP"), mfaKey)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_mfa_credentials (credential_id, username, method_type, credential_data) VALUES ('c1', 'alice_vault_user', 'totp', ?)`, mfaCT); err != nil {
		db.Close()
		t.Fatal(err)
	}

	contactKey, err := crypto.DeriveUserSecretSubkeyFromMaster(userMaster, []byte("contact_info"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	contactCombined, err := crypto.EncryptGCM([]byte(`{"signal":"@alice.01"}`), contactKey)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	nonceB64 := base64.StdEncoding.EncodeToString(contactCombined[:12])
	ctB64 := base64.StdEncoding.EncodeToString(contactCombined[12:])
	if _, err := db.Exec(`INSERT INTO user_contact_info (username, encrypted_data, nonce) VALUES ('alice_vault_user', ?, ?)`, ctB64, nonceB64); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	secretsPath := filepath.Join(tmp, "secrets.env")
	if err := os.WriteFile(secretsPath, []byte("ARKFILE_MASTER_KEY="+hex.EncodeToString(envMaster)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	userMasterPath := filepath.Join(tmp, "user-secret-master.bin")
	if err := os.WriteFile(userMasterPath, userMaster, 0400); err != nil {
		t.Fatal(err)
	}

	report, err := VerifySnapshotAndKeys(sqlitePath, secretsPath, userMasterPath, true)
	if err != nil {
		t.Fatalf("VerifySnapshotAndKeys should pass with matching keys, got: %v", err)
	}
	if report.SystemKeysVerified != 1 || !report.MFASampleVerified || !report.ContactVerified || report.RowCounts.Users != 1 {
		t.Fatalf("unexpected consistency report: %+v", report)
	}

	// Mismatched ARKFILE_MASTER_KEY (simulating torn envelope rotation) must fail closed.
	wrongEnvSecrets := filepath.Join(tmp, "wrong-secrets.env")
	if err := os.WriteFile(wrongEnvSecrets, []byte("ARKFILE_MASTER_KEY="+hex.EncodeToString(bytes.Repeat([]byte{0x99}, 32))+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySnapshotAndKeys(sqlitePath, wrongEnvSecrets, userMasterPath, false); err == nil {
		t.Fatal("expected mismatched ARKFILE_MASTER_KEY to fail consistency check")
	}

	// Mismatched user-secret-master.bin (simulating torn user-secret rotation) must fail closed.
	wrongUserMaster := filepath.Join(tmp, "wrong-user-master.bin")
	if err := os.WriteFile(wrongUserMaster, bytes.Repeat([]byte{0x11}, 32), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySnapshotAndKeys(sqlitePath, secretsPath, wrongUserMaster, false); err == nil {
		t.Fatal("expected mismatched user-secret-master.bin to fail consistency check")
	}
}
