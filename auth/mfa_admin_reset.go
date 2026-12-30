package auth

import (
	"database/sql"
	"fmt"

	"github.com/arkfile/Arkfile/database"
)

// AdminMFAResetStats summarizes rows removed during an admin MFA reset.
type AdminMFAResetStats struct {
	CredentialsDeleted int64
	BackupCodesDeleted int64
	UsageLogsDeleted   int64
	BackupUsageDeleted int64
	LockoutDeleted     int64
	AlreadyReset       bool
}

// AdminFullResetUserMFA deletes all MFA credentials, backup codes, usage logs, and lockout state.
func AdminFullResetUserMFA(db *sql.DB, targetUsername string) (AdminMFAResetStats, error) {
	var stats AdminMFAResetStats
	if targetUsername == "" {
		return stats, fmt.Errorf("target username is required")
	}

	var credCount, backupCount, usageCount, backupUsageCount int64
	if err := db.QueryRow(`SELECT COUNT(*) FROM user_mfa_credentials WHERE username = ?`, targetUsername).Scan(&credCount); err != nil {
		return stats, fmt.Errorf("failed to count MFA credentials: %w", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM user_mfa_backup_codes WHERE username = ?`, targetUsername).Scan(&backupCount); err != nil {
		return stats, fmt.Errorf("failed to count MFA backup codes: %w", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM mfa_usage_log WHERE username = ?`, targetUsername).Scan(&usageCount); err != nil {
		return stats, fmt.Errorf("failed to count MFA usage logs: %w", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM mfa_backup_usage WHERE username = ?`, targetUsername).Scan(&backupUsageCount); err != nil {
		return stats, fmt.Errorf("failed to count MFA backup usage logs: %w", err)
	}

	if credCount == 0 && backupCount == 0 && usageCount == 0 && backupUsageCount == 0 {
		stats.AlreadyReset = true
	}

	deletions := []struct {
		query string
		dest  *int64
	}{
		{`DELETE FROM user_mfa_backup_codes WHERE username = ?`, &stats.BackupCodesDeleted},
		{`DELETE FROM mfa_usage_log WHERE username = ?`, &stats.UsageLogsDeleted},
		{`DELETE FROM mfa_backup_usage WHERE username = ?`, &stats.BackupUsageDeleted},
		{`DELETE FROM user_mfa_lockout WHERE username = ?`, &stats.LockoutDeleted},
		{`DELETE FROM user_mfa_credentials WHERE username = ?`, &stats.CredentialsDeleted},
	}

	stmts := make([]database.Stmt, len(deletions))
	for i, op := range deletions {
		stmts[i] = database.NewStmt(op.query, targetUsername)
	}

	results, err := database.ExecBatch(db, stmts...)
	if err != nil {
		return stats, fmt.Errorf("failed to delete MFA data for %s: %w", targetUsername, err)
	}
	for i, op := range deletions {
		if i < len(results) {
			*op.dest = results[i].RowsAffected
		}
	}

	return stats, nil
}

// AdminScopedResetUserMFA deletes one credential row. Backup codes remain if another completed credential exists.
func AdminScopedResetUserMFA(db *sql.DB, targetUsername, credentialID string) (AdminMFAResetStats, error) {
	var stats AdminMFAResetStats
	if targetUsername == "" || credentialID == "" {
		return stats, fmt.Errorf("target username and credential id are required")
	}

	row, err := GetCredentialByID(db, targetUsername, credentialID)
	if err != nil {
		return stats, err
	}
	_ = row

	results, err := database.ExecBatch(db,
		database.NewStmt(`DELETE FROM user_mfa_credentials WHERE username = ? AND credential_id = ?`, targetUsername, credentialID),
		database.NewStmt(`
			DELETE FROM user_mfa_backup_codes
			WHERE username = ?
			  AND NOT EXISTS (
				  SELECT 1 FROM user_mfa_credentials
				  WHERE username = ? AND enabled = 1 AND setup_completed = 1
			  )`,
			targetUsername, targetUsername,
		),
	)
	if err != nil {
		return stats, err
	}
	if len(results) >= 2 {
		stats.CredentialsDeleted = results[0].RowsAffected
		stats.BackupCodesDeleted = results[1].RowsAffected
	}
	return stats, nil
}
