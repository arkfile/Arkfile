package handlers

import (
	"database/sql"
	"fmt"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/models"
)

// revokeUserAccess sets is_approved=false and terminates all refresh tokens and
// JWTs for the target user. Used by AdminRevokeUser and by force-logout flows
// that also unapprove. Idempotent when the user is already unapproved.
func revokeUserAccess(db *sql.DB, targetUsername, adminUsername, jwtRevokeReason string) error {
	var isApproved bool
	err := db.QueryRow(`SELECT is_approved FROM users WHERE username = ?`, targetUsername).Scan(&isApproved)
	if err == sql.ErrNoRows {
		return sql.ErrNoRows
	}
	if err != nil {
		return fmt.Errorf("load user: %w", err)
	}

	if _, err := database.ExecBatch(db,
		database.NewStmt(`UPDATE users SET is_approved = 0 WHERE username = ?`, targetUsername),
		database.LogAdminActionStmt(adminUsername, "revoke_user", targetUsername, "User access revoked"),
	); err != nil {
		return fmt.Errorf("revoke user access batch: %w", err)
	}

	if err := models.RevokeAllUserTokens(db, targetUsername); err != nil {
		return fmt.Errorf("revoke refresh tokens: %w", err)
	}
	if err := auth.RevokeAllUserJWTTokens(db, targetUsername, jwtRevokeReason); err != nil {
		return fmt.Errorf("revoke JWTs: %w", err)
	}

	logging.LogSecurityEvent(
		logging.EventAdminAccess,
		nil,
		&adminUsername,
		nil,
		map[string]interface{}{
			"operation":       "user_revoke",
			"target_username": targetUsername,
			"was_approved":    isApproved,
		},
	)

	return nil
}

// terminateUserSessions revokes refresh tokens and JWTs without changing approval.
func terminateUserSessions(username, reason string) error {
	if err := models.RevokeAllUserTokens(database.DB, username); err != nil {
		return err
	}
	return auth.RevokeAllUserJWTTokens(database.DB, username, reason)
}
