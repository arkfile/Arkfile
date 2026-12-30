package models

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	arkcrypto "github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/utils"
)

// DBTX is an interface for database operations that can be handled
// by either a *sql.DB or a *sql.Tx
type DBTX interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
	Query(query string, args ...interface{}) (*sql.Rows, error)
	QueryRow(query string, args ...interface{}) *sql.Row
}

type User struct {
	ID                int64          `json:"id"`
	Username          string         `json:"username"`
	AccountKDFSalt    string         `json:"-"`
	AccountKDFProfile int            `json:"-"`
	CreatedAt         time.Time      `json:"created_at"`
	TotalStorageBytes int64          `json:"total_storage_bytes"`
	StorageLimitBytes int64          `json:"storage_limit_bytes"`
	IsApproved        bool           `json:"is_approved"`
	ApprovedBy        sql.NullString `json:"approved_by,omitempty"`
	ApprovedAt        sql.NullTime   `json:"approved_at,omitempty"`
	IsAdmin           bool           `json:"is_admin"`
}

const (
	DefaultStorageLimit int64 = 1073741824 // 1 GiB in bytes (2^30)

	// systemApprover is the recorded approved_by sentinel for accounts that
	// the system auto-approves at registration time (REQUIRE_APPROVAL=false).
	// Admin accounts created via the bootstrap path keep approved_by NULL to
	// preserve their distinct self-approval provenance.
	systemApprover = "system"
)

// validateUsername wrapper function for utils.ValidateUsername
func validateUsername(username string) error {
	return utils.ValidateUsername(username)
}

// isAdminUsername checks if a username is in the admin list
func isAdminUsername(username string) bool {
	// Block dev admin accounts in production
	if utils.IsProductionEnvironment() {
		if utils.IsDevAdminAccount(username) {
			logging.ErrorLogger.Printf("SECURITY WARNING: Blocked dev admin account '%s' in production", username)
			return false
		}
	}

	// Normal admin username check
	adminUsernames := strings.Split(getEnvOrDefault("ADMIN_USERNAMES", ""), ",")
	for _, adminUsername := range adminUsernames {
		if strings.TrimSpace(adminUsername) == username {
			return true
		}
	}
	return false
}

// CreateUserStmt validates registration inputs and builds the INSERT statement
// for users so callers can combine user creation with other writes in a single
// atomic database.ExecBatch call.
func CreateUserStmt(username, accountKDFSalt string, accountKDFProfile int, autoApprove, isAdmin bool) (database.Stmt, *User, error) {
	if err := validateUsername(username); err != nil {
		return database.Stmt{}, nil, fmt.Errorf("invalid username: %w", err)
	}
	decodedSalt, err := base64.StdEncoding.DecodeString(accountKDFSalt)
	if err != nil {
		return database.Stmt{}, nil, fmt.Errorf("invalid account KDF salt encoding")
	}
	if base64.StdEncoding.EncodeToString(decodedSalt) != accountKDFSalt {
		return database.Stmt{}, nil, fmt.Errorf("account KDF salt must use canonical base64 encoding")
	}
	if err := arkcrypto.ValidatePasswordSalt(decodedSalt); err != nil {
		return database.Stmt{}, nil, fmt.Errorf("invalid account KDF salt: %w", err)
	}
	if accountKDFProfile != int(arkcrypto.OwnerEnvelopeKDFProfile()) {
		return database.Stmt{}, nil, fmt.Errorf("unsupported account KDF profile: %d", accountKDFProfile)
	}

	approved := autoApprove || isAdmin
	folded := utils.FoldUsername(username)

	// Only system-auto-approved non-admin accounts carry the "system" sentinel
	// and a timestamp. Admin approvals leave approved_by/approved_at NULL.
	var (
		approvedByVal  interface{}
		approvedAtVal  interface{}
		approvedByStr  = sql.NullString{}
		approvedAtTime = sql.NullTime{}
	)
	if approved && !isAdmin {
		now := time.Now()
		approvedByVal = systemApprover
		approvedAtVal = now
		approvedByStr = sql.NullString{String: systemApprover, Valid: true}
		approvedAtTime = sql.NullTime{Time: now, Valid: true}
	}

	stmt := database.NewStmt(
		`INSERT INTO users (
			username, username_folded, account_kdf_salt, account_kdf_profile,
			storage_limit_bytes, is_admin, is_approved, approved_by, approved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		username, folded, accountKDFSalt, accountKDFProfile,
		DefaultStorageLimit, isAdmin, approved, approvedByVal, approvedAtVal,
	)

	user := &User{
		Username:          username,
		AccountKDFSalt:    accountKDFSalt,
		AccountKDFProfile: accountKDFProfile,
		StorageLimitBytes: DefaultStorageLimit,
		CreatedAt:         time.Now(),
		IsApproved:        approved,
		IsAdmin:           isAdmin,
		ApprovedBy:        approvedByStr,
		ApprovedAt:        approvedAtTime,
	}
	return stmt, user, nil
}

// CreateUser creates a new user in the database for OPAQUE authentication.
// When autoApprove is true (the instance default when REQUIRE_APPROVAL=false),
// the account is created already approved with approved_by set to the
// "system" sentinel so the audit trail distinguishes system auto-approval
// from explicit admin approval.
func CreateUser(dbtx DBTX, username, accountKDFSalt string, accountKDFProfile int, autoApprove bool) (*User, error) {
	stmt, user, err := CreateUserStmt(username, accountKDFSalt, accountKDFProfile, autoApprove, false)
	if err != nil {
		return nil, err
	}

	result, err := dbtx.Exec(stmt.Query, stmt.Args...)
	if err != nil {
		return nil, err
	}

	id, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}
	user.ID = id
	return user, nil
}

// UserFoldedExists checks if any user has a conflicting folded username representation
func UserFoldedExists(dbtx DBTX, foldedUsername string) (bool, error) {
	var count int
	err := dbtx.QueryRow("SELECT COUNT(*) FROM users WHERE username_folded = ? AND deleted_at IS NULL", foldedUsername).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetUserByUsername retrieves a user by username
func GetUserByUsername(dbtx DBTX, username string) (*User, error) {
	// DEBUG: Log the lookup attempt

	user := &User{}
	var createdAtStr string
	var approvedAtStr sql.NullString
	var totalStorageInterface interface{}
	var storageLimitInterface interface{}

	query := `SELECT id, username, created_at, total_storage_bytes, storage_limit_bytes,
		       is_approved, approved_by, approved_at, is_admin
		FROM users WHERE username = ? AND deleted_at IS NULL`

	err := dbtx.QueryRow(query, username).Scan(
		&user.ID, &user.Username, &createdAtStr, &totalStorageInterface, &storageLimitInterface,
		&user.IsApproved, &user.ApprovedBy, &approvedAtStr, &user.IsAdmin,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, err // Return sql.ErrNoRows directly
		}
		return nil, err
	}

	// DEBUG: Log when user is found
	// fmt.Printf("DEBUG: Found user '%s' with ID %d\n", user.Username, user.ID)

	// Parse the timestamp strings
	if createdAtStr != "" {
		if parsedTime, parseErr := time.Parse("2006-01-02 15:04:05", createdAtStr); parseErr == nil {
			user.CreatedAt = parsedTime
		} else if parsedTime, parseErr := time.Parse(time.RFC3339, createdAtStr); parseErr == nil {
			user.CreatedAt = parsedTime
		}
	}

	if approvedAtStr.Valid && approvedAtStr.String != "" {
		if parsedTime, parseErr := time.Parse("2006-01-02 15:04:05", approvedAtStr.String); parseErr == nil {
			user.ApprovedAt = sql.NullTime{Time: parsedTime, Valid: true}
		} else if parsedTime, parseErr := time.Parse(time.RFC3339, approvedAtStr.String); parseErr == nil {
			user.ApprovedAt = sql.NullTime{Time: parsedTime, Valid: true}
		}
	}

	// Handle numeric fields that might come as float64 from rqlite
	if totalStorageInterface != nil {
		switch v := totalStorageInterface.(type) {
		case int64:
			user.TotalStorageBytes = v
		case float64:
			user.TotalStorageBytes = int64(v)
		default:
			user.TotalStorageBytes = 0
		}
	}

	if storageLimitInterface != nil {
		switch v := storageLimitInterface.(type) {
		case int64:
			user.StorageLimitBytes = v
		case float64:
			user.StorageLimitBytes = int64(v)
		default:
			user.StorageLimitBytes = DefaultStorageLimit
		}
	}

	return user, nil
}

func GetAccountCryptoMetadata(dbtx DBTX, username string) (string, int, error) {
	var salt string
	var profile int
	err := dbtx.QueryRow(
		`SELECT account_kdf_salt, account_kdf_profile
		 FROM users WHERE username = ? AND deleted_at IS NULL`,
		username,
	).Scan(&salt, &profile)
	if err != nil {
		return "", 0, err
	}
	return salt, profile, nil
}

// UserExists checks if a user exists by username
func UserExists(dbtx DBTX, username string) (bool, error) {
	var count int
	err := dbtx.QueryRow("SELECT COUNT(*) FROM users WHERE username = ? AND deleted_at IS NULL", username).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// HasAdminPrivileges reports the account's is_admin flag.
func (u *User) HasAdminPrivileges() bool {
	return u.IsAdmin
}

// ApproveUser approves a user (admin only)
func (u *User) ApproveUser(dbtx DBTX, adminUsername string) error {
	admin, err := GetUserByUsername(dbtx, adminUsername)
	if err != nil || admin == nil || !admin.IsAdmin {
		return errors.New("unauthorized: admin privileges required")
	}

	now := time.Now()
	_, err = dbtx.Exec(`
		UPDATE users 
		SET is_approved = true, 
		approved_by = ?,
		    approved_at = ?
		WHERE id = ?`,
		adminUsername, now, u.ID,
	)
	if err != nil {
		return err
	}

	// Update struct fields using sql.Null* types
	u.IsApproved = true
	u.ApprovedBy = sql.NullString{String: adminUsername, Valid: true}
	u.ApprovedAt = sql.NullTime{Time: now, Valid: true}

	return nil
}

// CheckStorageAvailable checks if a file of the given size can be stored
func (u *User) CheckStorageAvailable(size int64) bool {
	return (u.TotalStorageBytes + size) <= u.StorageLimitBytes
}

// UpdateStorageUsageStmt builds a relative atomic SQL statement adjusting
// total_storage_bytes by deltaBytes (clamped at 0) so concurrent uploads and
// deletes cannot lose updates.
func UpdateStorageUsageStmt(username string, deltaBytes int64) database.Stmt {
	return database.NewStmt(
		`UPDATE users SET total_storage_bytes = MAX(0, total_storage_bytes + ?) WHERE username = ?`,
		deltaBytes, username,
	)
}

// UpdateStorageUsageReturningStmt is the RETURNING form of UpdateStorageUsageStmt
// for use with database.RequestBatch, returning (total_storage_bytes, storage_limit_bytes).
func UpdateStorageUsageReturningStmt(username string, deltaBytes int64) database.Stmt {
	return database.QueryStmt(
		`UPDATE users SET total_storage_bytes = MAX(0, total_storage_bytes + ?) WHERE username = ? RETURNING total_storage_bytes, storage_limit_bytes`,
		deltaBytes, username,
	)
}

// UpdateStorageUsage adjusts the user's total storage using relative SQL arithmetic.
func (u *User) UpdateStorageUsage(db DBTX, deltaBytes int64) error {
	_, err := db.Exec(
		`UPDATE users SET total_storage_bytes = MAX(0, total_storage_bytes + ?) WHERE id = ?`,
		deltaBytes, u.ID,
	)
	if err != nil {
		return err
	}

	newTotal := u.TotalStorageBytes + deltaBytes
	if newTotal < 0 {
		newTotal = 0
	}
	u.TotalStorageBytes = newTotal
	return nil
}

// GetStorageUsagePercent returns the user's storage usage as a percentage
func (u *User) GetStorageUsagePercent() float64 {
	if u.StorageLimitBytes == 0 {
		return 0.0
	}
	return (float64(u.TotalStorageBytes) / float64(u.StorageLimitBytes)) * 100
}

// GetPendingUsers retrieves users pending approval (admin only)
func GetPendingUsers(dbtx DBTX) ([]*User, error) {
	rows, err := dbtx.Query(`
		SELECT id, username, created_at, total_storage_bytes, storage_limit_bytes
		FROM users
		WHERE is_approved = false AND deleted_at IS NULL
		ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		user := &User{}
		var createdAtStr string                                      // Scan as string first to handle RQLite timestamp format
		var totalStorageInterface, storageLimitInterface interface{} // Handle numeric types
		err := rows.Scan(
			&user.ID, &user.Username, &createdAtStr,
			&totalStorageInterface, &storageLimitInterface,
		)
		if err != nil {
			return nil, err
		}

		// Parse timestamp string to time.Time
		if createdAtStr != "" {
			if parsedTime, parseErr := time.Parse("2006-01-02 15:04:05", createdAtStr); parseErr == nil {
				user.CreatedAt = parsedTime
			} else if parsedTime, parseErr := time.Parse(time.RFC3339, createdAtStr); parseErr == nil {
				user.CreatedAt = parsedTime
			} else {
				// Fallback to current time if parsing fails
				user.CreatedAt = time.Now()
			}
		}

		// Handle numeric fields that might come as float64 from rqlite
		if totalStorageInterface != nil {
			switch v := totalStorageInterface.(type) {
			case int64:
				user.TotalStorageBytes = v
			case float64:
				user.TotalStorageBytes = int64(v)
			default:
				user.TotalStorageBytes = 0
			}
		}

		if storageLimitInterface != nil {
			switch v := storageLimitInterface.(type) {
			case int64:
				user.StorageLimitBytes = v
			case float64:
				user.StorageLimitBytes = int64(v)
			default:
				user.StorageLimitBytes = DefaultStorageLimit
			}
		}

		users = append(users, user)
	}

	return users, rows.Err()
}

// Helper function to get environment variable with default
func getEnvOrDefault(key, defaultValue string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return defaultValue
}

// HasOPAQUEAccount checks if the user has an OPAQUE account registered
// Uses the RFC-compliant opaque_user_data table
func (u *User) HasOPAQUEAccount(db *sql.DB) (bool, error) {
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM opaque_user_data WHERE username = ?`, u.Username).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// UserRequiresReregistration reports whether the account is flagged for a
// one-time OPAQUE re-registration (set by an operator during OPAQUE credential
// rotation). Returns false for a missing or soft-deleted user.
func UserRequiresReregistration(db DBTX, username string) (bool, error) {
	var flag bool
	err := db.QueryRow(
		`SELECT requires_reregistration FROM users WHERE username = ? AND deleted_at IS NULL`,
		username,
	).Scan(&flag)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	return flag, nil
}

// SetUserRequiresReregistration sets or clears the re-registration flag for one
// account. Setting it is part of an operator-initiated OPAQUE credential
// rotation; the ceremony clears it on completion.
func SetUserRequiresReregistration(db DBTX, username string, required bool) error {
	res, err := db.Exec(
		`UPDATE users SET requires_reregistration = ? WHERE username = ? AND deleted_at IS NULL`,
		required, username,
	)
	if err != nil {
		return fmt.Errorf("failed to update re-registration flag: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("user not found: %s", username)
	}
	return nil
}

// FlagAllUsersForReregistration sets the re-registration flag on every active
// account. Used when rotating the OPAQUE server keys for the whole deployment.
// Returns the number of accounts flagged.
func FlagAllUsersForReregistration(db DBTX) (int64, error) {
	res, err := db.Exec(
		`UPDATE users SET requires_reregistration = true WHERE deleted_at IS NULL`,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to flag all users for re-registration: %w", err)
	}
	return res.RowsAffected()
}

// Delete removes the user and all associated OPAQUE data in one atomic batch.
func (u *User) Delete(db *sql.DB) error {
	_, err := database.ExecBatch(db,
		database.NewStmt(`DELETE FROM opaque_user_data WHERE username = ?`, u.Username),
		database.NewStmt(`DELETE FROM users WHERE id = ?`, u.ID),
	)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	return nil
}
