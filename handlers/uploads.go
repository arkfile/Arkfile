package handlers

import (
	"bytes"
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/billing"
	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/models"
	"github.com/arkfile/Arkfile/storage"
	"github.com/arkfile/Arkfile/utils"
)

// Global streaming hash state management
var (
	streamingHashStates  = make(map[string]*StreamingHashState) // hashes encrypted data only (pre-padding)
	storedBlobHashStates = make(map[string]*StreamingHashState) // hashes all bytes sent to S3 (including padding)
	hashStateMutex       sync.RWMutex
)

// Per-user cap on concurrent in-progress upload sessions. A buggy or hostile
// client can otherwise open arbitrary numbers of init'd-but-never-completed
// sessions, occupying storage they have not yet finalized and starving
// themselves of the ability to upload anything new. The cap is per-user, so
// it never affects unrelated users.
const maxInProgressUploadSessionsPerUser = 4

type uploadCompletionExecer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
}

func claimUploadCompletion(execer uploadCompletionExecer, sessionID string) (bool, error) {
	result, err := execer.Exec(
		`UPDATE upload_sessions
		 SET status = 'completing', updated_at = CURRENT_TIMESTAMP
		 WHERE id = ? AND status = 'in_progress'`,
		sessionID,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func releaseUploadCompletionClaim(execer uploadCompletionExecer, sessionID string) {
	if _, err := execer.Exec(
		`UPDATE upload_sessions
		 SET status = 'in_progress', updated_at = CURRENT_TIMESTAMP
		 WHERE id = ? AND status = 'completing'`,
		sessionID,
	); err != nil {
		logging.ErrorLogger.Printf("Failed to release upload completion claim for %s: %v", sessionID, err)
	}
}

// CreateUploadSession initializes a new chunked upload.
//
// The client mints the file_id as a UUID v4 before encrypting any
// metadata, since file_id is bound into AAD on every per-file AES-GCM
// operation. The server validates strict UUIDv4 syntax and enforces global
// uniqueness across both completed files (file_metadata.file_id) and
// in-progress / abandoned sessions (upload_sessions.file_id). On collision
// the server returns HTTP 409 with stable error code "file_id_conflict";
// clients retry up to 3 times with a freshly minted UUID.
func CreateUploadSession(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)

	var request struct {
		// Client-supplied UUIDv4
		FileID string `json:"file_id"`

		// Client sends encrypted metadata
		EncryptedFilename  string `json:"encrypted_filename"`
		FilenameNonce      string `json:"filename_nonce"`
		EncryptedSha256sum string `json:"encrypted_sha256sum"`
		Sha256sumNonce     string `json:"sha256sum_nonce"`
		EncryptedFek       string `json:"encrypted_fek"`

		TotalSize             int64  `json:"total_size"`
		ChunkSize             int    `json:"chunk_size"`
		EncryptedPasswordHint string `json:"encrypted_password_hint"`
		PasswordHintNonce     string `json:"password_hint_nonce"`
		EncryptedTags         string `json:"encrypted_tags"`
		TagsNonce             string `json:"tags_nonce"`
		PasswordType          string `json:"password_type"`
	}

	// Bind the JSON request body to the struct
	if err := c.Bind(&request); err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_request", "Invalid JSON request: "+err.Error())
	}

	// Strict UUIDv4 validation for the client-supplied file_id.
	// uuid.Parse accepts permissive forms (uppercase hex, URN prefix, brace
	// wrappers); we additionally require the canonical lowercase 8-4-4-4-12
	// rendering by checking parsed.String() == request.FileID. Variant must
	// be RFC4122 (variant nibble N in {8,9,a,b}) and version must be 4.
	parsedFileID, parseErr := uuid.Parse(request.FileID)
	if parseErr != nil ||
		parsedFileID.Version() != 4 ||
		parsedFileID.Variant() != uuid.RFC4122 ||
		parsedFileID.String() != request.FileID {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_file_id",
			"file_id must be a canonical lowercase UUID v4 (RFC 4122)")
	}
	fileID := request.FileID

	// Validate encrypted metadata format
	if request.EncryptedFilename == "" || request.FilenameNonce == "" {
		return JSONErrorCode(c, http.StatusBadRequest, "missing_encrypted_filename",
			"Missing encrypted filename or nonce")
	}
	if request.EncryptedSha256sum == "" || request.Sha256sumNonce == "" {
		return JSONErrorCode(c, http.StatusBadRequest, "missing_encrypted_sha256sum",
			"Missing encrypted SHA256 or nonce")
	}
	if request.EncryptedFek == "" {
		// The FEK envelope is AAD-bound to file_id + key_type and
		// is mandatory for every upload. An empty value indicates a broken
		// client; reject before allocating any storage state.
		return JSONErrorCode(c, http.StatusBadRequest, "missing_encrypted_fek",
			"Missing encrypted FEK envelope")
	}

	if request.TotalSize < int64(crypto.AesGcmOverhead())+1 {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_total_size",
			"total_size must be the encrypted stream length")
	}

	// Validate password type
	if request.PasswordType != "account" && request.PasswordType != "custom" {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_password_type",
			"Invalid password type")
	}

	// Encrypted hint fields are opaque and must both be present or both omitted.
	hasHintCipher := request.EncryptedPasswordHint != ""
	hasHintNonce := request.PasswordHintNonce != ""
	if hasHintCipher != hasHintNonce {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_password_hint",
			"encrypted_password_hint and password_hint_nonce must both be present or both omitted")
	}
	if request.PasswordType != "custom" && (hasHintCipher || hasHintNonce) {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_password_hint",
			"password hint fields are only valid for custom password files")
	}

	if err := validateOpaqueGCMPair(request.EncryptedFilename, request.FilenameNonce, "encrypted_filename", "filename_nonce", false); err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_filename", err.Error())
	}
	if err := validateOpaqueGCMPair(request.EncryptedSha256sum, request.Sha256sumNonce, "encrypted_sha256sum", "sha256sum_nonce", false); err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_sha256sum", err.Error())
	}
	if hasHintCipher || hasHintNonce {
		if err := validateOpaqueGCMPair(request.EncryptedPasswordHint, request.PasswordHintNonce, "encrypted_password_hint", "password_hint_nonce", false); err != nil {
			return JSONErrorCode(c, http.StatusBadRequest, "invalid_password_hint", err.Error())
		}
	}

	if err := validateOpaqueTagsPair(request.EncryptedTags, request.TagsNonce, false); err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_tags", err.Error())
	}

	// Check user's storage limit and approval status
	user, err := models.GetUserByUsername(database.DB, username)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get user")
	}
	encryptedFEK, err := base64.StdEncoding.DecodeString(request.EncryptedFek)
	if err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_fek",
			"Encrypted FEK envelope must be valid base64")
	}
	expectedEnvelopeSize := crypto.OwnerEnvelopeHeaderSize() + crypto.AesGcmNonceSize() + 32 + crypto.AesGcmTagSize()
	if len(encryptedFEK) != expectedEnvelopeSize {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_fek",
			"Encrypted FEK envelope has an invalid length")
	}
	envelopeHeader, err := crypto.ParseFEKEnvelopeHeader(encryptedFEK)
	if err != nil {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_fek", err.Error())
	}
	if envelopeHeader.PasswordType() != request.PasswordType {
		return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_fek",
			"Encrypted FEK key type does not match password_type")
	}
	if request.PasswordType == "account" {
		accountKDFSalt, _, metadataErr := models.GetAccountCryptoMetadata(database.DB, username)
		if metadataErr != nil {
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get account cryptographic metadata")
		}
		accountSalt, decodeErr := base64.StdEncoding.DecodeString(accountKDFSalt)
		if decodeErr != nil || !bytes.Equal(envelopeHeader.Salt, accountSalt) {
			return JSONErrorCode(c, http.StatusBadRequest, "invalid_encrypted_fek",
				"Account FEK envelope salt does not match account metadata")
		}
	}

	// Check if user is approved for file operations
	if !user.IsApproved {
		return echo.NewHTTPError(http.StatusForbidden, "Account pending approval. File uploads are restricted until your account is approved by an administrator. You can still access other features of your account.")
	}

	// Soft-block uploads once a pay-as-you-go balance reaches the configured
	// negative-balance cap. Only applies when billing is enabled; login and
	// downloads remain available so users can retrieve their data and settle up.
	cfg, err := config.LoadConfig()
	if err == nil && cfg.Billing.Enabled && cfg.Billing.PaygEnabled && billing.ShouldApplyPaygUploadCap(database.DB, username) {
		credits, creditsErr := models.GetUserCredits(database.DB, username)
		if creditsErr != nil {
			logging.ErrorLogger.Printf("Upload balance check failed: %v", creditsErr)
		} else if credits != nil && credits.BalanceUSDMicrocents <= -cfg.Billing.PaygNegativeBalanceLimitMicrocents() {
			return JSONErrorCode(c, http.StatusPaymentRequired, "payment_required",
				"Your credit balance has reached the negative balance limit. Please top up to upload new files.")
		}
	}

	subBlocked, subErr := billing.SubscriptionUploadBlocked(database.DB, username)
	if subErr != nil {
		logging.ErrorLogger.Printf("Upload subscription check failed for %s: %v", username, subErr)
	} else if subBlocked {
		return JSONErrorCode(c, http.StatusPaymentRequired, "subscription_past_due",
			"Your subscription payment is past due. Please update your payment method to upload new files.")
	}

	storageOK, storageErr := billing.CheckStorageAvailable(database.DB, username, request.TotalSize)
	if storageErr != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check storage availability")
	}
	if !storageOK {
		return echo.NewHTTPError(http.StatusForbidden, "Storage limit would be exceeded")
	}

	// Create upload session - with safe chunk size validation.
	// fileID is the client-supplied UUIDv4 validated above; sessionID is
	// the server-side identifier for this specific upload attempt.
	sessionID := uuid.New().String()
	_ = parsedFileID // parsedFileID was used purely for validation above

	// Validate and set default chunk size to prevent divide by zero
	if request.ChunkSize <= 0 {
		logging.InfoLogger.Printf("Invalid chunk_size %d received, defaulting to configured plaintext chunk size", request.ChunkSize)
		request.ChunkSize = int(crypto.PlaintextChunkSize())
	}

	// Canonical chunk count from encrypted stream length and plaintext chunk size.
	// Each stored chunk is [nonce][ciphertext][tag] with span chunk_size + AesGcmOverhead().
	// request.TotalSize is the client-declared encrypted-stream length before
	// server padding; the server stores it as size_bytes for billing/quota and
	// chunk byte-range math (intentional operational metadata -- see docs/security.md).
	totalChunks := models.CalculateChunkCount(request.TotalSize, int64(request.ChunkSize))

	// Begin transaction
	tx, err := database.DB.Begin()
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start transaction")
	}
	defer tx.Rollback()

	// Per-user concurrent in-progress upload session cap with opportunistic
	// stale-session cleanup. Both queries are scoped to the calling user, so
	// they cannot interfere with other users. The cleanup marks expired
	// in-progress sessions as 'abandoned' so they no longer count toward the
	// cap. The count is taken inside the same transaction as the subsequent
	// INSERT, so we cannot race past the cap.
	if _, err := tx.Exec(
		`UPDATE upload_sessions
		    SET status = 'abandoned', updated_at = CURRENT_TIMESTAMP
		  WHERE owner_username = ?
		    AND status = 'in_progress'
		    AND expires_at < CURRENT_TIMESTAMP`,
		username,
	); err != nil {
		logging.ErrorLogger.Printf("Failed to mark expired upload sessions as abandoned for user %s: %v", username, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to clean up stale upload sessions")
	}

	var inProgressCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM upload_sessions WHERE owner_username = ? AND status = 'in_progress'`,
		username,
	).Scan(&inProgressCount); err != nil {
		logging.ErrorLogger.Printf("Failed to count in-progress upload sessions for user %s: %v", username, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to verify upload session capacity")
	}
	if inProgressCount >= maxInProgressUploadSessionsPerUser {
		logging.InfoLogger.Printf("User %s blocked at upload session cap (%d in-progress, max %d)",
			username, inProgressCount, maxInProgressUploadSessionsPerUser)
		// Stable error code 'too_many_in_progress_uploads' lets clients switch
		// on a code rather than parsing English.
		return JSONErrorCodeData(c, http.StatusTooManyRequests,
			"too_many_in_progress_uploads",
			fmt.Sprintf("You have %d upload(s) already in progress (max %d). Cancel one or wait for it to complete or expire.", inProgressCount, maxInProgressUploadSessionsPerUser),
			map[string]interface{}{
				"in_progress_count": inProgressCount,
				"max_in_progress":   maxInProgressUploadSessionsPerUser,
			})
	}

	// global file_id uniqueness pre-check, inside the same
	// transaction as the upload_sessions INSERT below. The database UNIQUE
	// indexes on file_metadata.file_id (column-level) and
	// upload_sessions.file_id (named idx) are the race-safe authority; this
	// pre-check exists so that the common non-racing case returns a clean
	// HTTP 409 with stable code "file_id_conflict" rather than relying on
	// the driver's error-message text.
	var existsInMeta int
	if err := tx.QueryRow(
		`SELECT 1 FROM file_metadata WHERE file_id = ? LIMIT 1`,
		fileID,
	).Scan(&existsInMeta); err == nil {
		return JSONErrorCode(c, http.StatusConflict, "file_id_conflict",
			"file_id already in use; retry with a freshly minted UUIDv4")
	} else if err != sql.ErrNoRows {
		logging.ErrorLogger.Printf("Failed to check file_metadata uniqueness for file_id %s: %v", fileID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check file_id uniqueness")
	}
	var existsInSessions int
	if err := tx.QueryRow(
		`SELECT 1 FROM upload_sessions WHERE file_id = ? LIMIT 1`,
		fileID,
	).Scan(&existsInSessions); err == nil {
		return JSONErrorCode(c, http.StatusConflict, "file_id_conflict",
			"file_id already in use; retry with a freshly minted UUIDv4")
	} else if err != sql.ErrNoRows {
		logging.ErrorLogger.Printf("Failed to check upload_sessions uniqueness for file_id %s: %v", fileID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check file_id uniqueness")
	}

	// Generate storage ID and calculate padded size
	storageID := models.GenerateStorageID()
	paddedSize, err := utils.CalculatePaddedSize(request.TotalSize)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to calculate padding: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to process file")
	}
	if paddedSize < request.TotalSize || paddedSize-request.TotalSize > utils.MaxPaddingBytes {
		return JSONErrorCode(c, http.StatusBadRequest, "padding_too_large", "Padding size exceeds maximum allowed limit (16 MiB)")
	}

	// Store encrypted metadata as base64 strings directly (no binary conversion)
	// This eliminates double-encoding issues and simplifies the architecture
	// Ensure metadata is not already base64-encoded to prevent double-encoding
	encryptedFilename := request.EncryptedFilename
	filenameNonce := request.FilenameNonce
	encryptedSha256sum := request.EncryptedSha256sum
	sha256sumNonce := request.Sha256sumNonce
	encryptedFek := request.EncryptedFek

	// Note: Encrypted metadata values arrive from client already base64-encoded.
	// Do NOT re-encode them -- store as-is to prevent double-encoding.

	// Create upload session record with encrypted metadata. If the
	// UNIQUE index on upload_sessions.file_id catches a race between the
	// pre-check above and this INSERT, surface the same stable
	// file_id_conflict code so the client can retry uniformly.
	_, err = tx.Exec(
		"INSERT INTO upload_sessions (id, file_id, encrypted_filename, filename_nonce, encrypted_sha256sum, sha256sum_nonce, encrypted_fek, owner_username, total_size, chunk_size, total_chunks, encrypted_password_hint, password_hint_nonce, encrypted_tags, tags_nonce, password_type, storage_id, padded_size, status, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		sessionID, fileID, encryptedFilename, filenameNonce, encryptedSha256sum, sha256sumNonce, encryptedFek, username, request.TotalSize, request.ChunkSize, totalChunks, request.EncryptedPasswordHint, request.PasswordHintNonce, request.EncryptedTags, request.TagsNonce, request.PasswordType, storageID, paddedSize, "in_progress", time.Now().Add(24*time.Hour),
	)
	if err != nil {
		if isUniqueConstraintFileID(err) {
			return JSONErrorCode(c, http.StatusConflict, "file_id_conflict",
				"file_id already in use; retry with a freshly minted UUIDv4")
		}
		logging.ErrorLogger.Printf("Failed to insert upload_sessions row for file_id %s: %v", fileID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create upload session")
	}

	// Initialize multipart upload in storage with no identifying metadata
	metadata := map[string]string{}

	uploadID, err := storage.Registry.Primary().InitiateMultipartUpload(c.Request().Context(), storageID, metadata)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to initiate multipart upload for file_id %s (storage_id: %s) via provider: %v", fileID, storageID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to initialize storage upload")
	}

	// Update upload session with storage upload ID
	_, err = tx.Exec(
		"UPDATE upload_sessions SET storage_upload_id = ? WHERE id = ?",
		uploadID, sessionID,
	)
	if err != nil {
		// Abort the multipart upload if we can't update the database
		storage.Registry.Primary().AbortMultipartUpload(c.Request().Context(), storageID, uploadID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update upload session")
	}

	if err := tx.Commit(); err != nil {
		// Attempt to abort the storage upload if we can't commit
		if uploadID != "" {
			storage.Registry.Primary().AbortMultipartUpload(c.Request().Context(), storageID, uploadID)
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to commit transaction")
	}

	logging.InfoLogger.Printf("Upload session created: %s (file_id: %s, size: %d bytes)",
		sessionID, fileID, request.TotalSize)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"session_id":   sessionID,
		"file_id":      fileID, // Return file_id for client reference
		"chunk_size":   request.ChunkSize,
		"total_chunks": totalChunks,
		"expires_at":   time.Now().Add(24 * time.Hour),
	})
}

// CancelUpload aborts an in-progress upload session
func CancelUpload(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	sessionID := c.Param("sessionId")

	// Verify session exists and belongs to user
	var (
		ownerUsername   string
		fileID          string
		storageID       string
		storageUploadID string
		status          string
	)

	err := database.DB.QueryRow(
		"SELECT owner_username, file_id, storage_id, storage_upload_id, status FROM upload_sessions WHERE id = ?",
		sessionID,
	).Scan(&ownerUsername, &fileID, &storageID, &storageUploadID, &status)

	if err == sql.ErrNoRows {
		return echo.NewHTTPError(http.StatusNotFound, "Upload session not found")
	} else if err != nil {
		logging.ErrorLogger.Printf("Failed to get upload session details for sessionID %s: %v", sessionID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get session details")
	}

	// Verify ownership
	if ownerUsername != username {
		return echo.NewHTTPError(http.StatusForbidden, "Not authorized for this upload session")
	}

	// Only in-progress uploads can be canceled
	if status != "in_progress" {
		return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("Cannot cancel upload in %s status", status))
	}

	// Begin transaction
	tx, err := database.DB.Begin()
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start transaction")
	}
	defer tx.Rollback()

	// Mark the session as canceled
	_, err = tx.Exec(
		"UPDATE upload_sessions SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		"canceled", sessionID,
	)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update session status")
	}

	// Abort the multipart upload in storage using storage provider interface
	if storageUploadID != "" && storageID != "" {
		err = storage.Registry.Primary().AbortMultipartUpload(c.Request().Context(), storageID, storageUploadID)
		if err != nil {
			logging.ErrorLogger.Printf("Failed to abort storage upload via storage provider: %v", err)
			// Continue anyway - we still want to mark the session as canceled in the database
		}
	}

	if err := tx.Commit(); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to commit transaction")
	}

	// Clean up any in-progress hash states for this session
	hashStateMutex.Lock()
	delete(streamingHashStates, sessionID)
	delete(storedBlobHashStates, sessionID)
	hashStateMutex.Unlock()

	logging.InfoLogger.Printf("Upload canceled: %s, file_id: %s", sessionID, fileID)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message": "Upload canceled successfully",
	})
}

// GetUploadStatus returns the status of an upload session including which chunks have been uploaded
func GetUploadStatus(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	sessionID := c.Param("sessionId")

	// Verify session exists and belongs to user
	var (
		ownerUsername      string
		fileID             string
		encryptedFilename  string // Now stored as base64 strings directly
		filenameNonce      string // Now stored as base64 strings directly
		encryptedSha256sum string // Now stored as base64 strings directly
		sha256sumNonce     string // Now stored as base64 strings directly
		status             string
		totalChunks        int
		totalSizeFloat     sql.NullFloat64 // Handle scientific notation
		createdAtStr       string          // Scan as string first to handle RQLite timestamp format
		expiresAtStr       string          // Scan as string first to handle RQLite timestamp format
	)

	err := database.DB.QueryRow(
		"SELECT owner_username, file_id, encrypted_filename, filename_nonce, encrypted_sha256sum, sha256sum_nonce, status, total_chunks, total_size, created_at, expires_at FROM upload_sessions WHERE id = ?",
		sessionID,
	).Scan(&ownerUsername, &fileID, &encryptedFilename, &filenameNonce, &encryptedSha256sum, &sha256sumNonce, &status, &totalChunks, &totalSizeFloat, &createdAtStr, &expiresAtStr)

	if err == sql.ErrNoRows {
		return echo.NewHTTPError(http.StatusNotFound, "Upload session not found")
	} else if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get session details")
	}

	// Parse timestamp strings to time.Time
	var createdAt, expiresAt time.Time
	if createdAtStr != "" {
		if parsedTime, parseErr := time.Parse("2006-01-02 15:04:05", createdAtStr); parseErr == nil {
			createdAt = parsedTime
		} else if parsedTime, parseErr := time.Parse(time.RFC3339, createdAtStr); parseErr == nil {
			createdAt = parsedTime
		} else {
			// Fallback to current time if parsing fails
			createdAt = time.Now()
		}
	}

	if expiresAtStr != "" {
		if parsedTime, parseErr := time.Parse("2006-01-02 15:04:05", expiresAtStr); parseErr == nil {
			expiresAt = parsedTime
		} else if parsedTime, parseErr := time.Parse(time.RFC3339, expiresAtStr); parseErr == nil {
			expiresAt = parsedTime
		} else {
			// Fallback to future time if parsing fails
			expiresAt = time.Now().Add(24 * time.Hour)
		}
	}

	// Verify ownership
	if ownerUsername != username {
		return echo.NewHTTPError(http.StatusForbidden, "Not authorized for this upload session")
	}

	// Get uploaded chunk numbers
	rows, err := database.DB.Query(
		"SELECT chunk_number FROM upload_chunks WHERE session_id = ? ORDER BY chunk_number ASC",
		sessionID,
	)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to retrieve uploaded chunks")
	}
	defer rows.Close()

	var uploadedChunks []int
	for rows.Next() {
		var chunkNumber int
		if err := rows.Scan(&chunkNumber); err != nil {
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to scan chunk data")
		}
		uploadedChunks = append(uploadedChunks, chunkNumber)
	}

	if err = rows.Err(); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Error reading chunk data")
	}

	// Calculate upload progress percentage
	progress := float64(len(uploadedChunks)) / float64(totalChunks) * 100.0

	var totalSize int64
	if totalSizeFloat.Valid {
		totalSize = int64(totalSizeFloat.Float64)
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"session_id":          sessionID,
		"file_id":             fileID,
		"encrypted_filename":  encryptedFilename,  // Already base64 strings
		"filename_nonce":      filenameNonce,      // Already base64 strings
		"encrypted_sha256sum": encryptedSha256sum, // Already base64 strings
		"sha256sum_nonce":     sha256sumNonce,     // Already base64 strings
		"status":              status,
		"total_chunks":        totalChunks,
		"uploaded_chunks":     uploadedChunks,
		"progress":            progress,
		"total_size":          totalSize,
		"created_at":          createdAt,
		"expires_at":          expiresAt,
		"is_expired":          time.Now().After(expiresAt),
	})
}

// UploadChunk handles individual chunk uploads
func UploadChunk(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	sessionID := c.Param("sessionId")
	chunkNumberStr := c.Param("chunkNumber")

	// Parse chunk number
	chunkNumber, err := strconv.Atoi(chunkNumberStr)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid chunk number")
	}

	// Verify session exists and belongs to user.
	// Numeric columns use interface{} because rqlite may return int64 or float64.
	var (
		ownerUsername   string
		fileID          string
		storageID       string
		storageUploadID sql.NullString
		status          string
		totalChunks     int
		totalSizeRaw    interface{}
		paddedSizeRaw   interface{}
	)

	err = database.DB.QueryRow(
		"SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size FROM upload_sessions WHERE id = ?",
		sessionID,
	).Scan(&ownerUsername, &fileID, &storageID, &storageUploadID, &status, &totalChunks, &totalSizeRaw, &paddedSizeRaw)

	if err == sql.ErrNoRows {
		return echo.NewHTTPError(http.StatusNotFound, "Upload session not found")
	} else if err != nil {
		logging.ErrorLogger.Printf("UploadChunk: failed to read session %s: %v", sessionID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get session details")
	}

	// Convert total_size from interface{} to int64
	var totalSize int64
	switch v := totalSizeRaw.(type) {
	case int64:
		totalSize = v
	case float64:
		totalSize = int64(v)
	default:
		logging.ErrorLogger.Printf("UploadChunk: unexpected type %T for total_size in session %s", totalSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to read session total_size")
	}

	// Convert padded_size from interface{} to int64
	var paddedSize int64
	switch v := paddedSizeRaw.(type) {
	case int64:
		paddedSize = v
	case float64:
		paddedSize = int64(v)
	default:
		logging.ErrorLogger.Printf("UploadChunk: unexpected type %T for padded_size in session %s", paddedSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to read session padded_size")
	}

	// Reject early if padding size exceeds utils.MaxPaddingBytes
	if paddedSize > totalSize {
		if paddedSize-totalSize > utils.MaxPaddingBytes {
			return JSONErrorCode(c, http.StatusBadRequest, "padding_too_large", "Padding size exceeds maximum allowed limit (16 MiB)")
		}
	}

	// Verify ownership
	if ownerUsername != username {
		return echo.NewHTTPError(http.StatusForbidden, "Not authorized for this upload session")
	}

	// Verify session status
	if status != "in_progress" {
		return echo.NewHTTPError(http.StatusBadRequest, "Upload session is not in progress")
	}

	// Verify chunk number is valid
	if chunkNumber < 0 || chunkNumber >= totalChunks {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid chunk number")
	}

	// Get chunk hash from header (SHA-256 hex of encrypted chunk bytes)
	chunkHash := c.Request().Header.Get("X-Chunk-Hash")

	if chunkHash == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "Missing chunk hash")
	}

	// Validate chunk hash format
	if len(chunkHash) != 64 || !isHexString(chunkHash) {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid chunk hash format")
	}

	// Idempotent PUT: if this chunk number was already recorded for the
	// session, treat a matching X-Chunk-Hash as success (client retry after
	// a lost response). A different hash is a conflict and must not retry.
	var existingHash, existingETag string
	existingErr := database.DB.QueryRow(
		"SELECT chunk_hash, etag FROM upload_chunks WHERE session_id = ? AND chunk_number = ?",
		sessionID, chunkNumber,
	).Scan(&existingHash, &existingETag)
	if existingErr == nil {
		_, _ = io.Copy(io.Discard, c.Request().Body)
		if strings.EqualFold(existingHash, chunkHash) {
			logging.InfoLogger.Printf("Chunk idempotent replay: %s chunk %d/%d",
				sessionID, chunkNumber+1, totalChunks)
			return c.JSON(http.StatusOK, map[string]interface{}{
				"chunk_number": chunkNumber,
				"etag":         existingETag,
			})
		}
		return JSONErrorCode(c, http.StatusConflict, "chunk_hash_conflict",
			"Chunk already uploaded with a different hash")
	}
	if existingErr != sql.ErrNoRows {
		logging.ErrorLogger.Printf("Failed to look up existing chunk for session %s chunk %d: %v",
			sessionID, chunkNumber, existingErr)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to check existing chunk")
	}

	// Validate chunk size. every chunk is uniform
	// [nonce (12)][ciphertext][tag (16)]; the FEK
	// envelope's version/key-type bytes are not part of the chunk
	// stream. So the same min/max applies to every chunk index.
	contentLength := c.Request().ContentLength
	gcmOverhead := int64(crypto.AesGcmOverhead()) // nonce + tag
	if contentLength != -1 {
		minChunkSize := gcmOverhead + 1 // nonce + at least 1 byte ciphertext + tag
		if contentLength < minChunkSize {
			return echo.NewHTTPError(http.StatusBadRequest,
				fmt.Sprintf("Chunk %d too small: minimum %d bytes required", chunkNumber, minChunkSize))
		}
		maxChunkSize := crypto.PlaintextChunkSize() + gcmOverhead
		if contentLength > maxChunkSize {
			return echo.NewHTTPError(http.StatusBadRequest,
				fmt.Sprintf("Chunk %d too large: maximum %d bytes allowed", chunkNumber, maxChunkSize))
		}
	}

	// Part numbers are 1-based (consistent with S3 API)
	partNumber := chunkNumber + 1

	// Read the chunk data to calculate hash while streaming to storage
	maxChunkSize := crypto.PlaintextChunkSize() + gcmOverhead
	c.Request().Body = http.MaxBytesReader(c.Response().Writer, c.Request().Body, maxChunkSize)
	chunkData, err := io.ReadAll(c.Request().Body)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to read chunk data for hash calculation: %v", err)
		return echo.NewHTTPError(http.StatusBadRequest, "Failed to read chunk data")
	}
	if int64(len(chunkData)) < gcmOverhead+1 || int64(len(chunkData)) > maxChunkSize {
		return echo.NewHTTPError(http.StatusBadRequest, "Chunk size is outside the allowed range")
	}

	// Verify the client-supplied X-Chunk-Hash against the SHA-256 of the
	// received encrypted chunk bytes. This catches in-transit corruption or
	// truncation at the chunk boundary and fails fast before the part is
	// stored. Per-chunk AEAD still provides the authoritative tamper
	// protection on download; this is a transport-integrity check.
	computedChunkHash := sha256.Sum256(chunkData)
	if !strings.EqualFold(hex.EncodeToString(computedChunkHash[:]), chunkHash) {
		logging.ErrorLogger.Printf("Chunk hash mismatch for session %s, chunk %d", sessionID, chunkNumber)
		return JSONErrorCode(c, http.StatusBadRequest, "chunk_hash_mismatch",
			"Chunk hash does not match uploaded chunk bytes")
	}

	// Get or create streaming hash state for this session
	hashStateMutex.Lock()
	hashState, exists := streamingHashStates[sessionID]
	if !exists {
		hashState = NewStreamingHashState(sessionID)
		streamingHashStates[sessionID] = hashState
		logging.InfoLogger.Printf("Initialized streaming hash state for session %s", sessionID)
	}
	hashStateMutex.Unlock()

	// Add this chunk to the running hash calculation (hash only real encrypted data, not padding)
	_, err = hashState.WriteChunk(chunkData)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to update streaming hash for session %s, chunk %d: %v", sessionID, chunkNumber, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to calculate streaming hash")
	}

	// For the last chunk, append crypto-random padding bytes to obscure file size
	// in the storage backend. Padding is appended AFTER hashing so the streaming
	// hash covers only the real encrypted data. The combined (chunk + padding) is
	// uploaded as a single S3 part, avoiding the S3 5MB minimum part size issue
	// that would occur if padding were a separate part.
	uploadData := chunkData
	if chunkNumber == totalChunks-1 && paddedSize > totalSize {
		paddingSize := paddedSize - totalSize
		if paddingSize > utils.MaxPaddingBytes {
			return JSONErrorCode(c, http.StatusBadRequest, "padding_too_large", "Padding size exceeds maximum allowed limit (16 MiB)")
		}
		paddingBytes := make([]byte, paddingSize)
		if _, randErr := cryptoRand.Read(paddingBytes); randErr != nil {
			logging.ErrorLogger.Printf("Failed to generate padding bytes for session %s: %v", sessionID, randErr)
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate padding")
		}
		uploadData = append(chunkData, paddingBytes...)
		logging.InfoLogger.Printf("Last chunk %d: appended %d bytes of padding (encrypted: %d, padded total: %d)",
			chunkNumber, paddingSize, totalSize, paddedSize)
	}

	// Update stored blob hash with ALL data sent to S3 (including padding on last chunk).
	// For non-last chunks uploadData == chunkData, so both hashes see the same bytes.
	// For the last chunk, this hash additionally includes the padding bytes.
	hashStateMutex.Lock()
	blobHashState, blobExists := storedBlobHashStates[sessionID]
	if !blobExists {
		blobHashState = NewStreamingHashState(sessionID)
		storedBlobHashStates[sessionID] = blobHashState
	}
	hashStateMutex.Unlock()

	if _, err := blobHashState.WriteChunk(uploadData); err != nil {
		logging.ErrorLogger.Printf("Failed to update stored blob hash for session %s, chunk %d: %v", sessionID, chunkNumber, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to calculate stored blob hash")
	}

	// Create a seekable reader from the upload data for S3
	chunkReader := bytes.NewReader(uploadData)

	var etag string
	if storageUploadID.Valid && storageUploadID.String != "" {
		part, err := storage.Registry.Primary().UploadPart(
			c.Request().Context(),
			storageID,
			storageUploadID.String,
			partNumber,
			chunkReader,
			int64(len(uploadData)),
		)
		if err != nil {
			logging.ErrorLogger.Printf("Failed to upload chunk %d via storage provider: %v", partNumber, err)
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to upload chunk to storage")
		}
		etag = part.ETag
	} else {
		logging.ErrorLogger.Printf("Upload session %s has no storage upload ID", sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Upload session has no storage upload ID")
	}

	// Record the size of data uploaded (including padding for last chunk)
	chunkSize := int64(len(uploadData))

	// Record chunk metadata in database
	// Note: IV is no longer needed since chunks contain their own nonces
	_, err = database.DB.Exec(
		"INSERT INTO upload_chunks (session_id, chunk_number, chunk_hash, chunk_size, etag) VALUES (?, ?, ?, ?, ?)",
		sessionID, chunkNumber, chunkHash, chunkSize, etag,
	)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to record chunk metadata")
	}

	logging.InfoLogger.Printf("Chunk uploaded: %s, file_id: %s, chunk: %d/%d",
		sessionID, fileID, chunkNumber+1, totalChunks)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"chunk_number": chunkNumber,
		"etag":         etag,
	})
}

// CompleteUpload finalizes a chunked upload
func CompleteUpload(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	sessionID := c.Param("sessionId")

	logging.InfoLogger.Printf("Attempting to complete upload for sessionID: '%s'", sessionID)

	// Step 1: Get session details without a transaction first.
	// Numeric columns are scanned as interface{} to handle rqlite returning
	// int64 or float64 depending on value magnitude. Type switches convert
	// them cleanly -- no NullFloat64 workarounds.
	var (
		ownerUsername     string
		fileID            sql.NullString
		storageID         sql.NullString
		storageUploadID   sql.NullString
		status            string
		totalChunks       int
		encPasswordHint   sql.NullString
		passwordHintNonce sql.NullString
		passwordType      sql.NullString
	)

	// interface{} scans for numeric fields (rqlite may return int64 or float64)
	var totalSizeRaw interface{}
	var chunkSizeRaw interface{}
	var paddedSizeRaw interface{}

	// []byte scans for metadata fields to prevent double-encoding during JSON marshaling
	var encryptedFilenameBytes []byte
	var filenameNonceBytes []byte
	var encryptedSha256sumBytes []byte
	var sha256sumNonceBytes []byte
	var encryptedFekBytes []byte

	var encTags sql.NullString
	var tagsNonce sql.NullString
	err := database.DB.QueryRow(
		`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks,
                total_size, chunk_size, padded_size, encrypted_password_hint, password_hint_nonce,
                encrypted_tags, tags_nonce, password_type, encrypted_filename, filename_nonce,
                encrypted_sha256sum, sha256sum_nonce, encrypted_fek
         FROM upload_sessions WHERE id = ?`,
		sessionID,
	).Scan(
		&ownerUsername, &fileID, &storageID, &storageUploadID, &status, &totalChunks,
		&totalSizeRaw, &chunkSizeRaw, &paddedSizeRaw, &encPasswordHint, &passwordHintNonce,
		&encTags, &tagsNonce, &passwordType,
		&encryptedFilenameBytes, &filenameNonceBytes, &encryptedSha256sumBytes, &sha256sumNonceBytes, &encryptedFekBytes,
	)

	if err == sql.ErrNoRows {
		logging.ErrorLogger.Printf("CompleteUpload: session not found for sessionID: '%s'", sessionID)
		return echo.NewHTTPError(http.StatusNotFound, "Upload session not found")
	} else if err != nil {
		logging.ErrorLogger.Printf("CompleteUpload: failed to read session %s: %v", sessionID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get session details")
	}

	// Convert []byte to string for file_metadata table
	encryptedFilename := string(encryptedFilenameBytes)
	filenameNonce := string(filenameNonceBytes)
	encryptedSha256sum := string(encryptedSha256sumBytes)
	sha256sumNonce := string(sha256sumNonceBytes)
	encryptedFek := string(encryptedFekBytes)

	// Convert total_size with explicit type handling
	var declaredSize int64
	switch v := totalSizeRaw.(type) {
	case int64:
		declaredSize = v
	case float64:
		declaredSize = int64(v)
	default:
		logging.ErrorLogger.Printf("CompleteUpload: unexpected type %T for total_size in session %s", totalSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Failed to read total_size: unexpected type %T", totalSizeRaw))
	}

	// Convert chunk_size with explicit type handling
	var chunkSizeBytes int64
	switch v := chunkSizeRaw.(type) {
	case int64:
		chunkSizeBytes = v
	case float64:
		chunkSizeBytes = int64(v)
	default:
		logging.ErrorLogger.Printf("CompleteUpload: unexpected type %T for chunk_size in session %s", chunkSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Failed to read chunk_size: unexpected type %T", chunkSizeRaw))
	}

	// Convert padded_size with explicit type handling
	var paddedSize int64
	switch v := paddedSizeRaw.(type) {
	case int64:
		paddedSize = v
	case float64:
		paddedSize = int64(v)
	case nil:
		// padded_size should always be set; fail if missing
		logging.ErrorLogger.Printf("CompleteUpload: padded_size is NULL for session %s", sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Missing padded_size in upload session")
	default:
		logging.ErrorLogger.Printf("CompleteUpload: unexpected type %T for padded_size in session %s", paddedSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Failed to read padded_size: unexpected type %T", paddedSizeRaw))
	}

	logging.InfoLogger.Printf("CompleteUpload: session %s read OK. Status: '%s', declared size: %d, padded size: %d", sessionID, status, declaredSize, paddedSize)

	// Step 3: Perform validation checks on the retrieved data.
	if ownerUsername != username {
		return echo.NewHTTPError(http.StatusForbidden, "Not authorized for this upload session")
	}
	if status == "completed" && fileID.Valid {
		if handled, replayErr := replayCompletedUpload(c, username, fileID.String); handled {
			return replayErr
		}
	}
	if status != "in_progress" {
		return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("Upload session is %s, not in progress", status))
	}

	// Verify all chunks were uploaded.
	var uploadedChunks int
	err = database.DB.QueryRow("SELECT COUNT(*) FROM upload_chunks WHERE session_id = ?", sessionID).Scan(&uploadedChunks)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to count uploaded chunks")
	}
	if uploadedChunks != totalChunks {
		return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("Not all chunks uploaded (%d/%d)", uploadedChunks, totalChunks))
	}

	// Get all chunk parts for completing the multipart upload.
	rows, err := database.DB.Query("SELECT chunk_number, etag FROM upload_chunks WHERE session_id = ? ORDER BY chunk_number ASC", sessionID)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to retrieve chunk metadata")
	}
	defer rows.Close()

	var parts []storage.CompletePart
	for rows.Next() {
		var chunkNumber int
		var etag string
		if err := rows.Scan(&chunkNumber, &etag); err != nil {
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to scan chunk data")
		}
		parts = append(parts, storage.CompletePart{PartNumber: chunkNumber + 1, ETag: etag})
	}
	if err = rows.Err(); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Error reading chunk data")
	}

	claimed, err := claimUploadCompletion(database.DB, sessionID)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to claim upload completion")
	}
	if !claimed {
		return echo.NewHTTPError(http.StatusConflict, "Upload completion is already in progress")
	}
	storageCompleted := false
	defer func() {
		if !storageCompleted {
			releaseUploadCompletionClaim(database.DB, sessionID)
		}
	}()

	// Step 4: Get the streaming hashes calculated during chunk uploads
	hashStateMutex.RLock()
	hashState, hashExists := streamingHashStates[sessionID]
	blobHashState, blobHashExists := storedBlobHashStates[sessionID]
	hashStateMutex.RUnlock()

	var serverCalculatedHash string
	if hashExists {
		serverCalculatedHash = hashState.FinalizeHash()
		logging.InfoLogger.Printf("Encrypted data hash for session %s: %s", sessionID, serverCalculatedHash)
	} else {
		logging.ErrorLogger.Printf("No streaming hash state found for session %s", sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Hash calculation failed - no streaming state found")
	}

	var storedBlobHash string
	if blobHashExists {
		storedBlobHash = blobHashState.FinalizeHash()
		logging.InfoLogger.Printf("Stored blob hash for session %s: %s", sessionID, storedBlobHash)
	} else {
		logging.ErrorLogger.Printf("No stored blob hash state found for session %s", sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, "Blob hash calculation failed - no streaming state found")
	}

	// Step 5: Complete the multipart upload in storage.
	// Padding was already appended to the last chunk during UploadChunk,
	// so no separate padding part is needed here.
	err = storage.Registry.Primary().CompleteMultipartUpload(c.Request().Context(), storageID.String, storageUploadID.String, parts)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to complete storage upload via storage provider: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Failed to complete storage upload: %v", err))
	}
	storageCompleted = true

	// Step 6: Begin the final, short-lived transaction now that I/O is complete.
	tx, err := database.DB.Begin()
	if err != nil {
		logging.ErrorLogger.Printf("CRITICAL: Failed to start transaction after completing storage upload for session %s. Orphaned file may exist: %s", sessionID, storageID.String)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start database transaction")
	}
	defer tx.Rollback()

	// Complete only the state claimed by this request.
	statusResult, err := tx.Exec(
		`UPDATE upload_sessions
		 SET status = 'completed', updated_at = CURRENT_TIMESTAMP
		 WHERE id = ? AND status = 'completing'`,
		sessionID,
	)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update session status")
	}
	affected, err := statusResult.RowsAffected()
	if err != nil || affected != 1 {
		return echo.NewHTTPError(http.StatusConflict, "Upload completion state changed unexpectedly")
	}

	// Compute actual stored size from the server's own chunk records.
	// This is the authoritative byte count of what was actually received and stored.
	// Scan as interface{} because rqlite returns large sums as float64 in scientific notation.
	var actualStoredSizeRaw interface{}
	err = database.DB.QueryRow(
		"SELECT COALESCE(SUM(chunk_size), 0) FROM upload_chunks WHERE session_id = ?",
		sessionID,
	).Scan(&actualStoredSizeRaw)
	if err != nil {
		logging.ErrorLogger.Printf("CompleteUpload: failed to sum chunk sizes for session %s: %v", sessionID, err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to calculate stored size")
	}
	var actualStoredSize int64
	switch v := actualStoredSizeRaw.(type) {
	case int64:
		actualStoredSize = v
	case float64:
		actualStoredSize = int64(v)
	default:
		logging.ErrorLogger.Printf("CompleteUpload: unexpected type %T for SUM(chunk_size) in session %s", actualStoredSizeRaw, sessionID)
		return echo.NewHTTPError(http.StatusInternalServerError, fmt.Sprintf("Failed to read stored size: unexpected type %T", actualStoredSizeRaw))
	}

	// Validate: total stored bytes (including padding on last chunk) must equal padded_size.
	if actualStoredSize != paddedSize {
		logging.ErrorLogger.Printf(
			"Upload size mismatch for session %s: expected padded size %d bytes, server stored %d bytes",
			sessionID, paddedSize, actualStoredSize,
		)
		storage.Registry.Primary().RemoveObject(c.Request().Context(), storageID.String, storage.RemoveObjectOptions{})
		return echo.NewHTTPError(http.StatusBadRequest, "Upload size mismatch: stored size does not match expected padded size")
	}

	// Persist the validated init total_chunks (canonical encrypted-stream accounting).
	chunkCount := int64(totalChunks)
	if chunkCount <= 0 {
		chunkCount = models.CalculateChunkCount(declaredSize, chunkSizeBytes)
	}

	// Create the final file metadata record with chunk info for resumable downloads.
	// size_bytes = declaredSize (the encrypted ciphertext size, used for chunk byte-range calculations on download).
	// padded_size = paddedSize (the actual S3 object size, includes crypto-random padding appended to the last chunk).
	// encrypted_stream_sha256sum = hash of encrypted data only (pre-padding).
	// stored_blob_sha256sum = hash of all bytes stored in S3 (encrypted data + padding).
	_, err = tx.Exec(`
		INSERT INTO file_metadata (file_id, storage_id, owner_username, encrypted_password_hint, password_hint_nonce, encrypted_tags, tags_nonce, tags_revision, password_type, filename_nonce, encrypted_filename, sha256sum_nonce, encrypted_sha256sum, encrypted_stream_sha256sum, stored_blob_sha256sum, encrypted_fek, size_bytes, padded_size, chunk_count, chunk_size_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		fileID.String, storageID.String, username, encPasswordHint.String, passwordHintNonce.String, encTags.String, tagsNonce.String, passwordType.String, filenameNonce, encryptedFilename, sha256sumNonce, encryptedSha256sum, serverCalculatedHash, storedBlobHash, encryptedFek, declaredSize, paddedSize, chunkCount, chunkSizeBytes,
	)
	if err != nil {
		if isUniqueConstraintFileID(err) {
			// Should not happen: file_id was already reserved by the
			// upload_sessions row at init time. If we see it here, the
			// session row's file_id got out of sync with reality.
			return JSONErrorCode(c, http.StatusConflict, "file_id_conflict",
				"file_id already in use")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create file metadata")
	}

	// Record the file's storage location on the primary provider.
	if err := models.InsertFileStorageLocation(tx, fileID.String, storage.Registry.PrimaryID(), storageID.String, "active"); err != nil {
		logging.ErrorLogger.Printf("Failed to insert file_storage_location for file %s on provider %s: %v", fileID.String, storage.Registry.PrimaryID(), err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to record storage location")
	}

	// Update the primary provider's cached object count and total size.
	if err := models.IncrementStorageProviderStats(tx, storage.Registry.PrimaryID(), 1, paddedSize); err != nil {
		logging.ErrorLogger.Printf("Failed to update provider stats for %s: %v", storage.Registry.PrimaryID(), err)
		// Non-fatal: stats can be recalculated later, don't block the upload
	}

	// Update user's storage usage with the encrypted data size (not padded).
	// Padding is an infrastructure cost, not counted against user quotas.
	user, err := models.GetUserByUsername(tx, username)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to get user")
	}
	if err := user.UpdateStorageUsage(tx, declaredSize); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update storage usage")
	}

	// Commit the transaction.
	if err := tx.Commit(); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to commit transaction")
	}

	hashStateMutex.Lock()
	delete(streamingHashStates, sessionID)
	delete(storedBlobHashStates, sessionID)
	hashStateMutex.Unlock()

	logging.InfoLogger.Printf("Upload completed: %s, file_id: %s (size: %d bytes)", sessionID, fileID.String, actualStoredSize)
	database.LogUserAction(username, "uploaded", fileID.String)

	// Background replication to secondary provider (if enabled and configured).
	// The upload response is returned immediately; replication happens asynchronously.
	replicateToSecondary(fileID.String, storageID.String, paddedSize)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message":                 "File uploaded successfully",
		"file_id":                 fileID.String,
		"storage_id":              storageID.String,
		"encrypted_stream_sha256": serverCalculatedHash,
		"storage": map[string]interface{}{
			"total_bytes":     user.TotalStorageBytes,
			"limit_bytes":     user.StorageLimitBytes,
			"available_bytes": user.StorageLimitBytes - user.TotalStorageBytes,
		},
	})
}

// replayCompletedUpload answers a repeated complete for an upload that already
// finished, so a client whose first response was lost does not report failure.
// It reads the stored result and performs no storage, accounting, or
// replication work. handled is false when no stored file exists for the owner.
func replayCompletedUpload(c echo.Context, username, fileID string) (handled bool, err error) {
	var storageID string
	var streamHash sql.NullString
	queryErr := database.DB.QueryRow(
		`SELECT storage_id, encrypted_stream_sha256sum FROM file_metadata WHERE file_id = ? AND owner_username = ?`,
		fileID, username,
	).Scan(&storageID, &streamHash)
	if queryErr == sql.ErrNoRows {
		return false, nil
	}
	if queryErr != nil {
		logging.ErrorLogger.Printf("CompleteUpload replay: failed to read file %s: %v", fileID, queryErr)
		return true, echo.NewHTTPError(http.StatusInternalServerError, "Failed to read completed upload")
	}

	user, userErr := models.GetUserByUsername(database.DB, username)
	if userErr != nil {
		logging.ErrorLogger.Printf("CompleteUpload replay: failed to load user: %v", userErr)
		return true, echo.NewHTTPError(http.StatusInternalServerError, "Failed to read completed upload")
	}

	logging.InfoLogger.Printf("CompleteUpload replay for completed file_id: %s", fileID)
	return true, c.JSON(http.StatusOK, map[string]interface{}{
		"message":                 "File uploaded successfully",
		"file_id":                 fileID,
		"storage_id":              storageID,
		"encrypted_stream_sha256": streamHash.String,
		"storage": map[string]interface{}{
			"total_bytes":     user.TotalStorageBytes,
			"limit_bytes":     user.StorageLimitBytes,
			"available_bytes": user.StorageLimitBytes - user.TotalStorageBytes,
		},
	})
}

// isHexString checks if a string contains only hexadecimal characters.
func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// isUniqueConstraintFileID reports whether the given SQL error came from a
// UNIQUE constraint violation on a file_id column. rqlite / SQLite returns
// errors of the form "UNIQUE constraint failed: file_metadata.file_id" or
// "UNIQUE constraint failed: upload_sessions.file_id". We match on both
// halves to avoid catching unrelated UNIQUE violations on other columns.
func isUniqueConstraintFileID(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") && strings.Contains(msg, "file_id")
}

// DeleteFile handles file deletion across all storage providers
func DeleteFile(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	fileID := c.Param("fileId")

	// Begin transaction
	tx, err := database.DB.Begin()
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start transaction")
	}
	defer tx.Rollback()

	// Verify file ownership and get file size, padded size, and storage_id
	// Note: rqlite returns numbers as float64, so we scan into float64 and convert
	var ownerUsername string
	var storageID string
	var fileSizeF float64
	var paddedSizeF sql.NullFloat64
	err = tx.QueryRow(
		"SELECT owner_username, storage_id, size_bytes, padded_size FROM file_metadata WHERE file_id = ?",
		fileID,
	).Scan(&ownerUsername, &storageID, &fileSizeF, &paddedSizeF)
	fileSize := int64(fileSizeF)

	// paddedSize is used for provider stats (actual S3 object size)
	paddedSize := fileSize
	if paddedSizeF.Valid {
		paddedSize = int64(paddedSizeF.Float64)
	}

	if err != nil {
		if err != sql.ErrNoRows {
			logging.ErrorLogger.Printf("Database error checking file ownership for deletion: %v", err)
		}
		return echo.NewHTTPError(http.StatusNotFound, "File not found")
	}

	// Verify ownership
	if ownerUsername != username {
		return echo.NewHTTPError(http.StatusForbidden, "Not authorized to delete this file")
	}

	// Query all active storage locations for this file
	locations, err := models.GetActiveFileStorageLocations(database.DB, fileID)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to query storage locations for file %s: %v", fileID, err)
		// Fall through to primary-only delete if location query fails
		locations = nil
	}

	if len(locations) > 0 {
		// Multi-provider delete via registry
		removeLocations := make([]storage.RemoveLocation, len(locations))
		for i, loc := range locations {
			removeLocations[i] = storage.RemoveLocation{
				ProviderID: loc.ProviderID,
				StorageID:  loc.StorageID,
			}
		}
		results := storage.Registry.RemoveObjectAll(c.Request().Context(), removeLocations)
		for _, result := range results {
			if result.Success {
				models.UpdateFileStorageLocationStatus(database.DB, fileID, result.ProviderID, "deleted")
				if statsErr := models.IncrementStorageProviderStats(database.DB, result.ProviderID, -1, -paddedSize); statsErr != nil {
					logging.ErrorLogger.Printf("Failed to decrement provider stats for %s: %v", result.ProviderID, statsErr)
				}
			} else {
				logging.ErrorLogger.Printf("Failed to delete file %s from provider %s: %v", fileID, result.ProviderID, result.Error)
				models.UpdateFileStorageLocationStatus(database.DB, fileID, result.ProviderID, "delete_failed")
			}
		}
	} else {
		// No location records (pre-existing file or query failed): delete from primary
		err = storage.Registry.Primary().RemoveObject(c.Request().Context(), storageID, storage.RemoveObjectOptions{})
		if err != nil {
			logging.ErrorLogger.Printf("Failed to remove file from primary storage: %v", err)
			return echo.NewHTTPError(http.StatusInternalServerError, "Failed to delete file from storage")
		}
	}

	// Delete metadata from database (cascades to file_storage_locations via FK)
	_, err = tx.Exec("DELETE FROM file_metadata WHERE file_id = ?", fileID)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to delete file metadata: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to delete file metadata")
	}

	// Update user's storage usage (reduce by encrypted data size, not padded)
	user, err := models.GetUserByUsername(tx, username)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to get user: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update storage usage")
	}

	if err := user.UpdateStorageUsage(tx, -fileSize); err != nil {
		logging.ErrorLogger.Printf("Failed to update storage usage: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update storage usage")
	}

	// Commit transaction
	if err := tx.Commit(); err != nil {
		logging.ErrorLogger.Printf("Failed to commit transaction: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to complete file deletion")
	}

	database.LogUserAction(username, "deleted", fileID)
	logging.InfoLogger.Printf("File deleted: file_id=%s", fileID)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message": "File deleted successfully",
		"storage": map[string]interface{}{
			"total_bytes":     user.TotalStorageBytes,
			"limit_bytes":     user.StorageLimitBytes,
			"available_bytes": user.StorageLimitBytes - user.TotalStorageBytes,
		},
	})
}

// replicateToSecondary submits an automatic file copy task to the admin TaskRunner
// to copy a newly uploaded file from the primary provider to the secondary provider.
// This is a no-op when ENABLE_UPLOAD_REPLICATION is false or no secondary provider is configured.
// It returns immediately, running asynchronously in the task runner's concurrency-controlled queue.
func replicateToSecondary(fileID, storageID string, paddedSize int64) {
	cfg, err := config.LoadConfig()
	if err != nil || !cfg.Storage.EnableUploadReplication {
		return
	}
	if !storage.Registry.HasSecondary() {
		return
	}

	tr := GetTaskRunner()
	if tr == nil {
		logging.ErrorLogger.Printf("Replication: task runner not initialized, skipping replication for file %s", fileID)
		return
	}

	secondaryID := storage.Registry.SecondaryID()
	primaryID := storage.Registry.PrimaryID()

	// Submit copy task to the existing TaskRunner. This registers a tracked 'copy-file'
	// task, handles pending storage location insert, copy-streaming inside the pool,
	// hash verification against stored_blob_sha256sum, active storage location marking, and statistics updates.
	// AdminUsername "system-replication" marks it as initiated automatically by the system.
	_, submitErr := tr.SubmitCopyTask(CopyTaskRequest{
		TaskType:      "copy-file",
		AdminUsername: "system-replication",
		SourceID:      primaryID,
		DestID:        secondaryID,
		Verify:        true,
		FileID:        fileID,
	})
	if submitErr != nil {
		logging.ErrorLogger.Printf("Replication: failed to queue copy task for file %s to secondary: %v", fileID, submitErr)
		return
	}

	logging.InfoLogger.Printf("Replication task queued for file %s to secondary %s", fileID, secondaryID)
}
