package sqlitecheck

import (
	"bufio"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	_ "github.com/mattn/go-sqlite3"

	"github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/sysbackup"
)

// ConsistencyReport summarizes the pre-backup or pre-restore cryptographic and SQLite integrity check.
type ConsistencyReport struct {
	RowCounts          sysbackup.TableRowCounts
	SystemKeysVerified int
	MFASampleVerified  bool
	ContactVerified    bool
}

// ParseEnvFile parses KEY=VALUE lines from a secrets.env file without modifying the process environment.
func ParseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", path, err)
	}
	defer f.Close()

	out := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		if k != "" {
			out[k] = v
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// VerifySnapshotAndKeys opens sqlitePath read-only, runs PRAGMA quick_check (or PRAGMA integrity_check when fullIntegrityCheck is true),
// counts core tables, and verifies in memory that ARKFILE_MASTER_KEY in secretsEnvPath unwraps every row in system_keys and
// userSecretMasterPath unwraps sample MFA and contact rows when present.
func VerifySnapshotAndKeys(sqlitePath, secretsEnvPath, userSecretMasterPath string, fullIntegrityCheck bool) (ConsistencyReport, error) {
	var report ConsistencyReport

	if _, _, err := sysbackup.ValidateSQLiteFileHeader(sqlitePath); err != nil {
		return report, err
	}

	env, err := ParseEnvFile(secretsEnvPath)
	if err != nil {
		return report, err
	}
	masterHex := strings.TrimSpace(env["ARKFILE_MASTER_KEY"])
	if masterHex == "" {
		return report, fmt.Errorf("ARKFILE_MASTER_KEY is missing from %s", secretsEnvPath)
	}
	envelopeMaster, err := hex.DecodeString(masterHex)
	if err != nil || len(envelopeMaster) != 32 {
		return report, fmt.Errorf("ARKFILE_MASTER_KEY in %s is invalid (expected 64 hex chars / 32 bytes)", secretsEnvPath)
	}
	defer crypto.SecureClear(envelopeMaster)

	userSecretMaster, err := crypto.ReadUserSecretMasterFile(userSecretMasterPath)
	if err != nil {
		return report, fmt.Errorf("failed reading user-secret master key %s: %w", userSecretMasterPath, err)
	}
	defer crypto.SecureClear(userSecretMaster)

	dsn := "file:" + url.PathEscape(sqlitePath) + "?mode=ro&_query_only=1"
	// Note: go-sqlite3 expects raw filesystem path before '?' when slashes are present.
	dsn = fmt.Sprintf("file:%s?mode=ro&_query_only=1", sqlitePath)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return report, fmt.Errorf("failed opening SQLite snapshot %s: %w", sqlitePath, err)
	}
	defer db.Close()

	pragmaSQL := "PRAGMA quick_check"
	if fullIntegrityCheck {
		pragmaSQL = "PRAGMA integrity_check"
	}
	if err := runSQLiteCheckPragma(db, pragmaSQL); err != nil {
		return report, err
	}

	counts, err := readTableRowCounts(db)
	if err != nil {
		return report, err
	}
	report.RowCounts = counts

	sysVerified, err := verifyAllSystemKeys(db, envelopeMaster)
	if err != nil {
		return report, fmt.Errorf("envelope master key consistency check failed (secrets.env does not match system_keys in snapshot): %w", err)
	}
	report.SystemKeysVerified = sysVerified

	mfaVerified, contactVerified, err := verifyUserSecretSamples(db, userSecretMaster)
	if err != nil {
		return report, fmt.Errorf("user-secret master key consistency check failed (user-secret-master.bin does not match snapshot): %w", err)
	}
	report.MFASampleVerified = mfaVerified
	report.ContactVerified = contactVerified

	return report, nil
}

func runSQLiteCheckPragma(db *sql.DB, pragmaSQL string) error {
	rows, err := db.Query(pragmaSQL)
	if err != nil {
		return fmt.Errorf("%s failed: %w", pragmaSQL, err)
	}
	defer rows.Close()

	seenOK := false
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(line)) != "ok" {
			return fmt.Errorf("SQLite %s reported corruption: %s", pragmaSQL, line)
		}
		seenOK = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !seenOK {
		return fmt.Errorf("SQLite %s returned no rows", pragmaSQL)
	}
	return nil
}

func tableExists(db *sql.DB, name string) (bool, error) {
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&count)
	return count > 0, err
}

func countTableIfPresent(db *sql.DB, tableName string) (int64, error) {
	exists, err := tableExists(db, tableName)
	if err != nil || !exists {
		return 0, err
	}
	var n int64
	if err := db.QueryRow("SELECT COUNT(*) FROM " + tableName).Scan(&n); err != nil {
		return 0, fmt.Errorf("failed counting %s: %w", tableName, err)
	}
	return n, nil
}

func readTableRowCounts(db *sql.DB) (sysbackup.TableRowCounts, error) {
	var c sysbackup.TableRowCounts
	var err error
	if c.Users, err = countTableIfPresent(db, "users"); err != nil {
		return c, err
	}
	if c.FileMetadata, err = countTableIfPresent(db, "file_metadata"); err != nil {
		return c, err
	}
	if c.FileStorageLocations, err = countTableIfPresent(db, "file_storage_locations"); err != nil {
		return c, err
	}
	if c.FileShareKeys, err = countTableIfPresent(db, "file_share_keys"); err != nil {
		return c, err
	}
	if c.SystemKeys, err = countTableIfPresent(db, "system_keys"); err != nil {
		return c, err
	}
	if c.StorageProviders, err = countTableIfPresent(db, "storage_providers"); err != nil {
		return c, err
	}
	return c, nil
}

func verifyAllSystemKeys(db *sql.DB, master []byte) (int, error) {
	exists, err := tableExists(db, "system_keys")
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, errors.New("snapshot does not contain required table system_keys")
	}

	rows, err := db.Query(`SELECT key_id, key_type, encrypted_data, nonce FROM system_keys`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	verified := 0
	for rows.Next() {
		var keyID, keyType string
		var rawEnc, rawNonce []byte
		if err := rows.Scan(&keyID, &keyType, &rawEnc, &rawNonce); err != nil {
			return verified, err
		}
		encData, err := decodeHexOrRaw(rawEnc)
		if err != nil {
			return verified, fmt.Errorf("key_id %s encrypted_data decode error: %w", keyID, err)
		}
		nonce, err := decodeHexOrRaw(rawNonce)
		if err != nil {
			return verified, fmt.Errorf("key_id %s nonce decode error: %w", keyID, err)
		}
		pt, err := crypto.DecryptSystemKeyWithMaster(master, encData, nonce, keyType)
		if err != nil {
			return verified, fmt.Errorf("key_id %s failed decryption: %w", keyID, err)
		}
		crypto.SecureClear(pt)
		verified++
	}
	return verified, rows.Err()
}

func decodeHexOrRaw(b []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(b))
	if len(trimmed)%2 == 0 && isHexASCII(trimmed) {
		return hex.DecodeString(trimmed)
	}
	return b, nil
}

func isHexASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func verifyUserSecretSamples(db *sql.DB, userSecretMaster []byte) (bool, bool, error) {
	mfaOK := false
	if exists, err := tableExists(db, "user_mfa_credentials"); err != nil {
		return false, false, err
	} else if exists {
		var username string
		var credData []byte
		err := db.QueryRow(`SELECT username, credential_data FROM user_mfa_credentials LIMIT 1`).Scan(&username, &credData)
		if err == nil {
			key, kerr := crypto.DeriveMFAUserKeyFromMaster(userSecretMaster, username)
			if kerr != nil {
				return false, false, kerr
			}
			defer crypto.SecureZeroMFAKey(key)
			credData = maybeDecodeBase64Blob(credData)
			pt, derr := crypto.DecryptGCM(credData, key)
			if derr != nil {
				return false, false, fmt.Errorf("MFA sample decrypt failed for %s: %w", username, derr)
			}
			crypto.SecureClear(pt)
			mfaOK = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return false, false, err
		}
	}

	contactOK := false
	if exists, err := tableExists(db, "user_contact_info"); err != nil {
		return mfaOK, false, err
	} else if exists {
		var dataB64, nonceB64 string
		err := db.QueryRow(`SELECT encrypted_data, nonce FROM user_contact_info LIMIT 1`).Scan(&dataB64, &nonceB64)
		if err == nil {
			key, kerr := crypto.DeriveUserSecretSubkeyFromMaster(userSecretMaster, []byte("contact_info"))
			if kerr != nil {
				return mfaOK, false, kerr
			}
			defer crypto.SecureClear(key)
			ct, derr := base64.StdEncoding.DecodeString(dataB64)
			if derr != nil {
				return mfaOK, false, derr
			}
			nonce, derr := base64.StdEncoding.DecodeString(nonceB64)
			if derr != nil {
				return mfaOK, false, derr
			}
			combined := append(nonce, ct...)
			pt, derr := crypto.DecryptGCM(combined, key)
			if derr != nil {
				return mfaOK, false, fmt.Errorf("contact info sample decrypt failed: %w", derr)
			}
			crypto.SecureClear(pt)
			contactOK = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return mfaOK, false, err
		}
	}

	return mfaOK, contactOK, nil
}

func maybeDecodeBase64Blob(data []byte) []byte {
	if len(data) > 60 && len(data)%4 == 0 {
		for _, b := range data {
			if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=') {
				return data
			}
		}
		if decoded, err := base64.StdEncoding.DecodeString(string(data)); err == nil {
			return decoded
		}
	}
	return data
}
