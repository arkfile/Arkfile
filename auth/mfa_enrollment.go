package auth

import (
	"database/sql"
	"fmt"

	"github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/database"
)

// ShouldIssueBackupCodes reports whether a setup flow should generate and persist new backup codes.
func ShouldIssueBackupCodes(db *sql.DB, username string) (bool, error) {
	count, err := CountCompletedMethods(db, username)
	if err != nil {
		return false, err
	}
	return count == 0, nil
}

func storeBackupCodes(db *sql.DB, username string, codes []string, replaceExisting bool) error {
	stmts, err := buildStoreBackupCodesStmts(username, codes, replaceExisting)
	if err != nil {
		return err
	}
	_, err = database.ExecBatch(db, stmts...)
	return err
}

func buildStoreBackupCodesStmts(username string, codes []string, replaceExisting bool) ([]database.Stmt, error) {
	stmts := make([]database.Stmt, 0, len(codes)+1)
	if replaceExisting {
		stmts = append(stmts, database.NewStmt(`DELETE FROM user_mfa_backup_codes WHERE username = ?`, username))
	}
	for i, code := range codes {
		salt := deriveBackupCodeSalt(username, i)
		hash, err := deriveBackupCodeHash(code, salt)
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, database.NewStmt(
			`INSERT INTO user_mfa_backup_codes (username, code_index, code_hash) VALUES (?, ?, ?)`,
			username, i, hash,
		))
	}
	return stmts, nil
}

// RegenerateBackupCodes replaces all backup codes for a user with a fresh set.
func RegenerateBackupCodes(db *sql.DB, username string) ([]string, error) {
	hasMFA, err := HasCompletedMFA(db, username)
	if err != nil {
		return nil, err
	}
	if !hasMFA {
		return nil, fmt.Errorf("MFA must be enabled before regenerating backup codes")
	}

	codes, err := generateBackupCodesResilient(BackupCodeCount)
	if err != nil {
		return nil, err
	}

	if err := storeBackupCodes(db, username, codes, true); err != nil {
		return nil, err
	}
	return codes, nil
}

// CanAddMFAMethod reports whether the user may enroll the given method type.
func CanAddMFAMethod(db *sql.DB, username, methodType string) error {
	switch methodType {
	case MFAMethodTOTP, MFAMethodWebAuthn:
	default:
		return fmt.Errorf("unsupported MFA method type")
	}

	exists, err := HasMethodRow(db, username, methodType)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%s already enrolled or pending setup", methodType)
	}

	completed, err := CountCompletedMethods(db, username)
	if err != nil {
		return err
	}
	if completed >= MaxMFAMethodsPerUser {
		return fmt.Errorf("maximum number of MFA methods reached")
	}
	return nil
}

func deriveBackupCodeHash(code string, salt []byte) ([]byte, error) {
	return crypto.DeriveArgon2IDKey(
		[]byte(code),
		salt,
		crypto.UnifiedArgonSecure.KeyLen,
		crypto.UnifiedArgonSecure.Memory,
		crypto.UnifiedArgonSecure.Time,
		crypto.UnifiedArgonSecure.Threads,
	)
}
