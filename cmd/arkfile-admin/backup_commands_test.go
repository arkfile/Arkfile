package main

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/sysbackup"
)

func TestAdminBackupEndToEndCommandsAndRestore(t *testing.T) {
	origStatfs := sysbackup.StatfsFunc
	sysbackup.StatfsFunc = func(_ string) (sysbackup.FilesystemSpace, error) {
		return sysbackup.FilesystemSpace{
			TotalBytes:     40 * 1024 * 1024 * 1024,
			AvailableBytes: 20 * 1024 * 1024 * 1024,
		}, nil
	}
	defer func() { sysbackup.StatfsFunc = origStatfs }()

	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "opt-arkfile")
	backupCfgDir := filepath.Join(tmp, "etc-arkfile-backup")
	backupDir := filepath.Join(tmp, "var-backups-arkfile")
	stagingDir := filepath.Join(tmp, "run-arkfile-backup")
	stateFile := filepath.Join(tmp, "var-lib-arkfile-backup", "state.json")
	preRestoreSafetyRoot := filepath.Join(tmp, "pre-restore-safety")

	// Build a real SQLite database file that the mock rqlite server will serve on /db/backup.
	sourceSQLite := filepath.Join(tmp, "source-rqlite.sqlite")
	db, err := sql.Open("sqlite3", sourceSQLite)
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
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (username) VALUES ('admin_test_user'), ('vault_test_user')`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO file_metadata (file_id) VALUES ('f1'), ('f2'), ('f3')`); err != nil {
		db.Close()
		t.Fatal(err)
	}

	envMaster := bytes.Repeat([]byte{0x5c}, 32)
	userMaster := bytes.Repeat([]byte{0x8e}, 32)
	encKey, nonceKey, err := crypto.EncryptSystemKeyWithMaster(envMaster, []byte("opaque-private-key-material-32b!"), "opaque")
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO system_keys (key_id, key_type, encrypted_data, nonce) VALUES (?, ?, ?, ?)`,
		"opaque_server_private_key", "opaque", hex.EncodeToString(encKey), hex.EncodeToString(nonceKey)); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	sqliteBytes, err := os.ReadFile(sourceSQLite)
	if err != nil {
		t.Fatal(err)
	}

	var restoredSQLiteBytes []byte
	mockRqlite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "rquser" || p != "rqpass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("+OK\n"))
		case r.URL.Path == "/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"store":{"ready":true,"raft":{"applied_index":"77"}}}`))
		case r.URL.Path == "/db/backup":
			w.Header().Set("Trailer", "X-Rqlite-Stream-Error")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(sqliteBytes)
		case r.URL.Path == "/boot":
			b, _ := io.ReadAll(r.Body)
			restoredSQLiteBytes = b
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/db/query"):
			q := r.URL.Query().Get("q")
			if q == "" && r.Method == http.MethodPost {
				bodyBytes, _ := io.ReadAll(r.Body)
				q = string(bodyBytes)
			}
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "FROM users"):
				_, _ = w.Write([]byte(`{"results":[{"columns":["COUNT(*)"],"types":["integer"],"values":[[2]]}]}`))
			case strings.Contains(q, "FROM system_keys"):
				_, _ = w.Write([]byte(`{"results":[{"columns":["COUNT(*)"],"types":["integer"],"values":[[1]]}]}`))
			default:
				_, _ = w.Write([]byte(`{"results":[{"columns":["1"],"types":["integer"],"values":[[1]]}]}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockRqlite.Close()

	// Seed live host files under baseDir.
	if err := os.MkdirAll(filepath.Join(baseDir, "etc", "keys"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "var", "lib", "database", "data"), 0750); err != nil {
		t.Fatal(err)
	}
	secretsContent := "ARKFILE_DOMAIN=unit.arkfile.test\n" +
		"RQLITE_ADDRESS=" + mockRqlite.URL + "\n" +
		"RQLITE_USERNAME=rquser\n" +
		"RQLITE_PASSWORD=rqpass\n" +
		"ARKFILE_MASTER_KEY=" + hex.EncodeToString(envMaster) + "\n"
	secretsPath := filepath.Join(baseDir, "etc", "secrets.env")
	if err := os.WriteFile(secretsPath, []byte(secretsContent), 0640); err != nil {
		t.Fatal(err)
	}
	userMasterPath := filepath.Join(baseDir, "etc", "keys", "user-secret-master.bin")
	if err := os.WriteFile(userMasterPath, userMaster, 0400); err != nil {
		t.Fatal(err)
	}
	rqliteAuthPath := filepath.Join(baseDir, "etc", "rqlite-auth.json")
	if err := os.WriteFile(rqliteAuthPath, []byte(`[{"username":"rquser","password":"rqpass","perms":["all"]}]`), 0640); err != nil {
		t.Fatal(err)
	}

	// Step 1: Initialize recipient.json via `backup init --dice --dice-rolls` (fast KDF for unit test).
	recipientPath := filepath.Join(backupCfgDir, "recipient.json")
	diceRolls := "11111,11112,11113,11114,11115,11116,11121,11122,11123,11124,11125,66666"
	expectedPassphrase, _, err := sysbackup.WordsForDiceRolls(strings.Split(diceRolls, ","))
	if err != nil {
		t.Fatal(err)
	}

	if err := handleBackupCommand(nil, nil, []string{
		"init",
		"--recipient-file", recipientPath,
		"--dice",
		"--dice-rolls", diceRolls,
		"--kdf-memory-kib", "8192",
		"--kdf-time", "1",
		"--kdf-parallelism", "1",
	}); err != nil {
		t.Fatalf("backup init failed: %v", err)
	}

	// Step 2: Run backup 4 times back-to-back and verify count-based retention keeps newest 3.
	for i := 0; i < 4; i++ {
		if err := handleBackupCommand(nil, nil, []string{
			"run",
			"--base-dir", baseDir,
			"--backup-config-dir", backupCfgDir,
			"--backup-dir", backupDir,
			"--keep-count", "3",
			"--staging-dir", stagingDir,
			"--state-file", stateFile,
			"--caddy-env-path", filepath.Join(tmp, "absent-caddy-env"),
			"--caddyfile-path", filepath.Join(tmp, "absent-Caddyfile"),
		}); err != nil {
			t.Fatalf("backup run %d failed: %v", i+1, err)
		}
	}

	archives, err := sysbackup.ListLocalArchives(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != 3 {
		t.Fatalf("expected 3 retained archives after 4 runs, got %d", len(archives))
	}
	latestArchive := archives[0].Path

	// Ensure zero plaintext leakage in raw encrypted archive.
	rawArchiveBytes, err := os.ReadFile(latestArchive)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"SQLite format 3", hex.EncodeToString(envMaster), "rqpass", "vault_test_user"} {
		if bytes.Contains(rawArchiveBytes, []byte(canary)) {
			t.Fatalf("encrypted archive leaked plaintext canary %q", canary)
		}
	}

	// Step 3: Verify and decrypt archive via CLI helpers.
	if err := runWithStdinString(expectedPassphrase+"\n", func() error {
		return handleBackupCommand(nil, nil, []string{"verify", "--in", latestArchive, "--password-stdin"})
	}); err != nil {
		t.Fatalf("backup verify failed: %v", err)
	}

	extractedDir := filepath.Join(tmp, "recovered-bundle")
	if err := runWithStdinString(expectedPassphrase+"\n", func() error {
		return handleBackupCommand(nil, nil, []string{"decrypt", "--in", latestArchive, "--out", extractedDir, "--password-stdin"})
	}); err != nil {
		t.Fatalf("backup decrypt failed: %v", err)
	}

	// Step 4: Dry-run restore, then wipe live secrets.env and user-secret-master.bin and restore for real.
	if err := handleBackupCommand(nil, nil, []string{
		"restore",
		"--from", extractedDir,
		"--base-dir", baseDir,
		"--backup-config-dir", backupCfgDir,
		"--dry-run",
	}); err != nil {
		t.Fatalf("backup restore --dry-run failed: %v", err)
	}

	if err := os.Remove(secretsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(userMasterPath); err != nil {
		t.Fatal(err)
	}

	if err := handleBackupCommand(nil, nil, []string{
		"restore",
		"--from", extractedDir,
		"--base-dir", baseDir,
		"--backup-config-dir", backupCfgDir,
		"--caddy-env-path", filepath.Join(tmp, "absent-caddy-env"),
		"--caddyfile-path", filepath.Join(tmp, "absent-Caddyfile"),
		"--pre-restore-backup-dir", preRestoreSafetyRoot,
		"--rqlite-url", mockRqlite.URL,
		"--force-overwrite",
		"--skip-service-control",
		"--cleanup-staging",
		"--confirm",
	}); err != nil {
		t.Fatalf("backup restore --confirm failed: %v", err)
	}

	restoredSecrets, err := os.ReadFile(secretsPath)
	if err != nil || string(restoredSecrets) != secretsContent {
		t.Fatalf("restored secrets.env mismatch (err=%v)", err)
	}
	restoredMaster, err := os.ReadFile(userMasterPath)
	if err != nil || !bytes.Equal(restoredMaster, userMaster) {
		t.Fatalf("restored user-secret-master.bin mismatch (err=%v)", err)
	}
	if !bytes.Equal(restoredSQLiteBytes, sqliteBytes) {
		t.Fatal("restored SQLite payload uploaded to rqlite /boot did not match original snapshot")
	}
	if _, err := os.Stat(extractedDir); !os.IsNotExist(err) {
		t.Fatal("expected --cleanup-staging to remove extracted staging directory")
	}
}

func runWithStdinString(input string, fn func() error) error {
	origStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	_, _ = w.WriteString(input)
	_ = w.Close()
	os.Stdin = r
	defer func() {
		os.Stdin = origStdin
		_ = r.Close()
	}()
	return fn()
}
