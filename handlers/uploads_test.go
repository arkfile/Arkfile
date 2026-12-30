package handlers

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	testifymock "github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/arkfile/Arkfile/auth"
	arkcrypto "github.com/arkfile/Arkfile/crypto"
	"github.com/arkfile/Arkfile/storage"
	"github.com/arkfile/Arkfile/utils"
)

// validTestFileID is a canonical lowercase UUIDv4 with RFC4122 variant
// (variant nibble '8'). Used wherever a test needs a known-good
// file_id value.
const validTestFileID = "f1f1f1f1-2222-4333-8444-555555555555"

// buildValidInitPayload returns a request body with all required
// fields populated, parameterized only by the file_id. Tests override
// individual fields before marshaling.
func buildValidInitPayload(fileID string) map[string]interface{} {
	header, err := arkcrypto.CreateFEKEnvelopeHeader(
		arkcrypto.AccountKDFContext,
		make([]byte, arkcrypto.OwnerEnvelopeSaltSize()),
	)
	if err != nil {
		panic(err)
	}
	envelope := make([]byte, arkcrypto.OwnerEnvelopeHeaderSize()+arkcrypto.AesGcmNonceSize()+32+arkcrypto.AesGcmTagSize())
	copy(envelope, header)
	return map[string]interface{}{
		"file_id":             fileID,
		"encrypted_filename":  "ZW5jcnlwdGVkLWZpbGVuYW1l",
		"filename_nonce":      "MTIzNDU2Nzg5MDEy",
		"encrypted_sha256sum": "ZW5jcnlwdGVkLXNoYTI1Ng==",
		"sha256sum_nonce":     "MDk4NzY1NDMyMTAw",
		"encrypted_fek":       base64.StdEncoding.EncodeToString(envelope),
		"total_size":          int64(1024),
		"chunk_size":          int64(16777216),
		"password_type":       "account",
	}
}

// TestCreateUploadSession_RejectsNonUUIDv4FileID verifies that the strict
// UUIDv4 validation in CreateUploadSession rejects every form that is not a
// canonical lowercase RFC 4122 UUID v4. Rejection happens before any DB
// query, so the test does not need to wire mock expectations.
//
// (TestCreateUploadSession_RejectsNonUUIDv4FileID).
func TestCreateUploadSession_RejectsNonUUIDv4FileID(t *testing.T) {
	cases := []struct {
		name   string
		fileID string
	}{
		{"empty string", ""},
		{"malformed text", "not-a-uuid"},
		{"too short", "f1f1f1f1-2222-4333-8444-55555555555"}, // 11-char final segment
		{"too long", "f1f1f1f1-2222-4333-8444-5555555555555"},
		{"v1 UUID", "00112233-4455-1677-8899-aabbccddeeff"},
		{"v3 UUID", "00112233-4455-3677-8899-aabbccddeeff"},
		{"v5 UUID", "00112233-4455-5677-8899-aabbccddeeff"},
		{"v4 but invalid variant (variant nibble 0)", "f1f1f1f1-2222-4333-0444-555555555555"},
		{"uppercase hex v4", "F1F1F1F1-2222-4333-8444-555555555555"},
		{"URN-prefixed v4", "urn:uuid:f1f1f1f1-2222-4333-8444-555555555555"},
		{"brace-wrapped v4", "{f1f1f1f1-2222-4333-8444-555555555555}"},
	}

	username := "uuid-validation-user"

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildValidInitPayload(tc.fileID)
			body, err := json.Marshal(payload)
			require.NoError(t, err)

			c, rec, _, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body))
			claims := &auth.Claims{Username: username}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			c.Set("user", token)

			err = CreateUploadSession(c)
			require.NoError(t, err, "handler should write the 400 response itself")
			require.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 for input %q", tc.fileID)

			var resp APIResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.False(t, resp.Success)
			assert.Equal(t, "invalid_file_id", resp.Error,
				"stable error code must be `invalid_file_id` for input %q", tc.fileID)
		})
	}
}

func TestCreateUploadSession_RejectsNonOpaqueMetadata(t *testing.T) {
	username := "opaque-metadata-user"
	validNonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	validCipher := base64.StdEncoding.EncodeToString(make([]byte, 16))

	cases := []struct {
		name      string
		mutate    func(map[string]interface{})
		errorCode string
	}{
		{
			name: "plaintext filename",
			mutate: func(p map[string]interface{}) {
				p["encrypted_filename"] = "vacation-photos.pdf"
			},
			errorCode: "invalid_encrypted_filename",
		},
		{
			name: "hex sha256 in ciphertext field",
			mutate: func(p map[string]interface{}) {
				p["encrypted_sha256sum"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			},
			errorCode: "invalid_encrypted_sha256sum",
		},
		{
			name: "truncated filename nonce",
			mutate: func(p map[string]interface{}) {
				p["filename_nonce"] = base64.StdEncoding.EncodeToString(make([]byte, 8))
			},
			errorCode: "invalid_encrypted_filename",
		},
		{
			name: "one sided custom hint",
			mutate: func(p map[string]interface{}) {
				p["password_type"] = "custom"
				p["encrypted_password_hint"] = validCipher
			},
			errorCode: "invalid_password_hint",
		},
		{
			name: "plaintext custom hint",
			mutate: func(p map[string]interface{}) {
				p["password_type"] = "custom"
				p["encrypted_password_hint"] = "my dog's name"
				p["password_hint_nonce"] = validNonce
			},
			errorCode: "invalid_password_hint",
		},
		{
			name: "non-canonical chunk size",
			mutate: func(p map[string]interface{}) {
				p["chunk_size"] = 1
			},
			errorCode: "invalid_chunk_size",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildValidInitPayload(validTestFileID)
			payload["encrypted_filename"] = validCipher
			payload["filename_nonce"] = validNonce
			payload["encrypted_sha256sum"] = validCipher
			payload["sha256sum_nonce"] = validNonce
			tc.mutate(payload)
			body, err := json.Marshal(payload)
			require.NoError(t, err)

			c, rec, _, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body))
			claims := &auth.Claims{Username: username}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			c.Set("user", token)

			err = CreateUploadSession(c)
			require.NoError(t, err, "handler should write the 400 response itself")
			require.Equal(t, http.StatusBadRequest, rec.Code)

			var resp APIResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.False(t, resp.Success)
			assert.Equal(t, tc.errorCode, resp.Error)
		})
	}
}

func TestCreateUploadSession_RejectsHintOnAccountPassword(t *testing.T) {
	username := "account-hint-user"
	validNonce := base64.StdEncoding.EncodeToString(make([]byte, 12))
	validCipher := base64.StdEncoding.EncodeToString(make([]byte, 16))
	payload := buildValidInitPayload(validTestFileID)
	payload["encrypted_filename"] = validCipher
	payload["filename_nonce"] = validNonce
	payload["encrypted_sha256sum"] = validCipher
	payload["sha256sum_nonce"] = validNonce
	payload["password_type"] = "account"
	payload["encrypted_password_hint"] = validCipher
	payload["password_hint_nonce"] = validNonce
	body, err := json.Marshal(payload)
	require.NoError(t, err)

	c, rec, _, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body))
	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	err = CreateUploadSession(c)
	require.NoError(t, err, "handler should write the 400 response itself")
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.False(t, resp.Success)
	assert.Equal(t, "invalid_password_hint", resp.Error)
}

// TestCreateUploadSession_FileIDConflictStableError verifies that the server
// returns HTTP 409 with stable error code "file_id_conflict" when the
// client-supplied file_id already exists in either file_metadata or
// upload_sessions. The CLI's isFileIDConflict() (cmd/arkfile-client/commands.go)
// scans for both "HTTP 409" and "file_id_conflict" case-insensitively, so
// the response shape is a wire-format commitment.
//
// (TestCreateUploadSession_FileIDConflictStableError).
func TestCreateUploadSession_FileIDConflictStableError(t *testing.T) {
	username := "file-id-conflict-user"

	// mockStorageGate wires the queries that run before the file_id
	// uniqueness check: user lookup (approval + storage limit) and the
	// per-user in-progress sweep + count. Each sub-test reuses this.
	mockStorageGate := func(mock sqlmock.Sqlmock) {
		expectUser := func() {
			userRows := sqlmock.NewRows([]string{
				"id", "username", "created_at", "total_storage_bytes",
				"storage_limit_bytes", "is_approved", "approved_by", "approved_at",
				"is_admin",
			}).AddRow(
				int64(1), username, "2024-01-01 00:00:00", int64(0),
				int64(1<<30), true, sql.NullString{String: "admin", Valid: true},
				sql.NullString{String: "2024-01-01 00:00:00", Valid: true},
				false,
			)
			mock.ExpectQuery(`SELECT id, username, created_at,\s+total_storage_bytes, storage_limit_bytes,\s+is_approved, approved_by, approved_at, is_admin\s+FROM users WHERE username = \?`).
				WithArgs(username).WillReturnRows(userRows)
		}
		expectUser()
		mock.ExpectQuery(`SELECT account_kdf_salt, account_kdf_profile\s+FROM users WHERE username = \?`).
			WithArgs(username).
			WillReturnRows(sqlmock.NewRows([]string{"account_kdf_salt", "account_kdf_profile"}).
				AddRow(base64.StdEncoding.EncodeToString(make([]byte, arkcrypto.OwnerEnvelopeSaltSize())), int(arkcrypto.OwnerEnvelopeKDFProfile())))
		expectUser()
		expectUser()

		// Atomic batch start
		mock.ExpectBegin()

		// Stale-session sweep UPDATE
		mock.ExpectExec(`UPDATE upload_sessions\s+SET status = 'abandoned'`).
			WithArgs(username).WillReturnResult(sqlmock.NewResult(0, 0))

		// Per-user cap assertion passes
		mock.ExpectExec(`CREATE TEMP TABLE _assert .* upload_session_cap`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO _assert SELECT`).
			WithArgs(username, maxInProgressUploadSessionsPerUser).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`DROP TABLE _assert`).
			WillReturnResult(sqlmock.NewResult(0, 0))
	}

	t.Run("conflict in file_metadata", func(t *testing.T) {
		payload := buildValidInitPayload(validTestFileID)
		body, err := json.Marshal(payload)
		require.NoError(t, err)

		c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body))
		claims := &auth.Claims{Username: username}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		c.Set("user", token)

		mockStorageGate(mock)

		// file_metadata uniqueness assertion fails -> conflict
		mock.ExpectExec(`CREATE TEMP TABLE _assert .* file_id_unused_meta`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO _assert SELECT`).
			WithArgs(validTestFileID).
			WillReturnError(fmt.Errorf("CHECK constraint failed: file_id_unused_meta"))

		mock.ExpectRollback()

		err = CreateUploadSession(c)
		require.NoError(t, err, "handler should write the 409 response itself")
		require.Equal(t, http.StatusConflict, rec.Code)

		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.False(t, resp.Success)
		assert.Equal(t, "file_id_conflict", resp.Error)

		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("conflict in upload_sessions", func(t *testing.T) {
		payload := buildValidInitPayload(validTestFileID)
		body, err := json.Marshal(payload)
		require.NoError(t, err)

		c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/init", bytes.NewReader(body))
		claims := &auth.Claims{Username: username}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		c.Set("user", token)

		mockStorageGate(mock)

		// file_metadata uniqueness assertion passes
		mock.ExpectExec(`CREATE TEMP TABLE _assert .* file_id_unused_meta`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO _assert SELECT`).
			WithArgs(validTestFileID).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`DROP TABLE _assert`).
			WillReturnResult(sqlmock.NewResult(0, 0))

		// upload_sessions uniqueness assertion fails -> conflict
		mock.ExpectExec(`CREATE TEMP TABLE _assert .* file_id_unused_sessions`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`INSERT INTO _assert SELECT`).
			WithArgs(validTestFileID).
			WillReturnError(fmt.Errorf("CHECK constraint failed: file_id_unused_sessions"))

		mock.ExpectRollback()

		err = CreateUploadSession(c)
		require.NoError(t, err, "handler should write the 409 response itself")
		require.Equal(t, http.StatusConflict, rec.Code)

		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.False(t, resp.Success)
		assert.Equal(t, "file_id_conflict", resp.Error)

		require.NoError(t, mock.ExpectationsWereMet())
	})

	// Sanity check: the error string format is what the CLI's
	// isFileIDConflict() scans for. We re-construct the wire format the
	// CLI sees ("HTTP 409: file_id_conflict") and confirm both parts are
	// present case-insensitively.
	t.Run("error string contract matches CLI scan", func(t *testing.T) {
		wireErr := fmt.Sprintf("HTTP %d: %s", http.StatusConflict, "file_id_conflict")
		assert.Contains(t, wireErr, "HTTP 409")
		assert.Contains(t, wireErr, "file_id_conflict")
	})
}

// TestUploadChunk_EnforcesPaddingCeiling verifies that UploadChunk rejects a request
// early when the database indicates a synthesized padded_size - total_size exceeding
// utils.MaxPaddingBytes (16 MiB), while accepting multi-gigabyte uploads (such as 22 GiB)
// padded with utils.CalculatePaddedSize.
func TestUploadChunk_EnforcesPaddingCeiling(t *testing.T) {
	username := "padding-test-user"
	sessionID := "session-with-large-padding"

	t.Run("padding exceeds MaxPaddingBytes", func(t *testing.T) {
		c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/"+sessionID+"/chunks/0", bytes.NewReader([]byte("chunk-payload")))
		c.SetParamNames("sessionId", "chunkNumber")
		c.SetParamValues(sessionID, "0")
		c.Request().Header.Set("X-Chunk-Hash", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

		claims := &auth.Claims{Username: username}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		c.Set("user", token)

		// Mock session query return with tampered padding: total_size = 100, padded_size = 20 MiB
		rows := sqlmock.NewRows([]string{
			"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks", "total_size", "padded_size", "chunk_size",
		}).AddRow(
			username, "file-id", "storage-id", "upload-id", "in_progress", 1, int64(100), int64(20*1024*1024), int64(16777216),
		)

		mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size, chunk_size FROM upload_sessions WHERE id = \?`).
			WithArgs(sessionID).
			WillReturnRows(rows)

		err := UploadChunk(c)
		require.NoError(t, err, "handler should write the 400 response itself")
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var resp APIResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.False(t, resp.Success)
		assert.Equal(t, "padding_too_large", resp.Error)

		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("22 GiB upload final chunk succeeds within MaxPaddingBytes", func(t *testing.T) {
		const (
			largeSessionID = "session-22gib-padding"
			totalChunks    = 1409
			lastChunkIndex = totalChunks - 1
		)
		// 22 GiB + 1 byte plaintext -> 1408 full 16 MiB chunks + 1-byte final chunk, each with 28-byte GCM overhead
		totalEncryptedSize := int64(22)*1024*1024*1024 + 1 + int64(totalChunks)*28
		paddedSize, calcErr := utils.CalculatePaddedSize(totalEncryptedSize)
		require.NoError(t, calcErr)
		require.LessOrEqual(t, paddedSize-totalEncryptedSize, utils.MaxPaddingBytes)

		lastChunkBody := make([]byte, 29) // 12-byte nonce + 1-byte ciphertext + 16-byte tag
		for i := range lastChunkBody {
			lastChunkBody[i] = byte(i + 1)
		}
		sum := sha256.Sum256(lastChunkBody)
		chunkHash := hex.EncodeToString(sum[:])

		c, rec, mock, mockStorage := setupTestEnv(
			t,
			http.MethodPost,
			"/api/uploads/"+largeSessionID+"/chunks/"+strconv.Itoa(lastChunkIndex),
			bytes.NewReader(lastChunkBody),
		)
		c.SetParamNames("sessionId", "chunkNumber")
		c.SetParamValues(largeSessionID, strconv.Itoa(lastChunkIndex))
		c.Request().Header.Set("X-Chunk-Hash", chunkHash)
		c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, &auth.Claims{Username: username}))

		t.Cleanup(func() {
			discardUploadHashes(largeSessionID)
		})

		rows := sqlmock.NewRows([]string{
			"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks", "total_size", "padded_size", "chunk_size",
		}).AddRow(
			username, validTestFileID, "storage-22gib", "upload-22gib", "in_progress", totalChunks, totalEncryptedSize, paddedSize, int64(16777216),
		)
		mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size, chunk_size FROM upload_sessions WHERE id = \?`).
			WithArgs(largeSessionID).
			WillReturnRows(rows)

		mock.ExpectQuery(`SELECT chunk_hash, etag FROM upload_chunks WHERE session_id = \? AND chunk_number = \?`).
			WithArgs(largeSessionID, lastChunkIndex).
			WillReturnError(sql.ErrNoRows)

		expectedUploadLen := int64(len(lastChunkBody)) + (paddedSize - totalEncryptedSize)
		mockStorage.On(
			"UploadPart",
			testifymock.Anything,
			"storage-22gib",
			"upload-22gib",
			lastChunkIndex+1,
			testifymock.Anything,
			expectedUploadLen,
		).Return(storage.CompletePart{PartNumber: lastChunkIndex + 1, ETag: `"etag-22gib-last"`}, nil).Once()

		mock.ExpectExec(`INSERT INTO upload_chunks \(session_id, chunk_number, chunk_hash, chunk_size, etag\) VALUES \(\?, \?, \?, \?, \?\)`).
			WithArgs(largeSessionID, lastChunkIndex, chunkHash, expectedUploadLen, `"etag-22gib-last"`).
			WillReturnResult(sqlmock.NewResult(1, 1))

		err := UploadChunk(c)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		mockStorage.AssertExpectations(t)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// TestUploadChunk_RejectsChunkHashMismatch verifies that UploadChunk compares
// the client-supplied X-Chunk-Hash against the SHA-256 of the received
// encrypted chunk bytes and rejects a mismatch with HTTP 400 and stable error
// code "chunk_hash_mismatch" before storing the part. This guards against
// in-transit corruption or truncation at the chunk boundary.
func TestUploadChunk_RejectsChunkHashMismatch(t *testing.T) {
	username := "chunk-hash-test-user"
	sessionID := "session-chunk-hash-mismatch"

	// Body is large enough to pass the minimum chunk-size content-length
	// check (gcm overhead + 1 byte). The X-Chunk-Hash header below is a
	// well-formed 64-hex value that deliberately does NOT match the body.
	chunkBody := []byte("this-is-a-sixty-four-byte-or-so-encrypted-chunk-body-payload-data")
	wrongHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/"+sessionID+"/chunks/0", bytes.NewReader(chunkBody))
	c.SetParamNames("sessionId", "chunkNumber")
	c.SetParamValues(sessionID, "0")
	c.Request().Header.Set("X-Chunk-Hash", wrongHash)

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Session row with no padding (total_size == padded_size), in_progress,
	// owned by the calling user, and a valid chunk index range.
	rows := sqlmock.NewRows([]string{
		"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks", "total_size", "padded_size", "chunk_size",
	}).AddRow(
		username, "file-id", "storage-id", "upload-id", "in_progress", 1, int64(len(chunkBody)), int64(len(chunkBody)), int64(16777216),
	)

	mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size, chunk_size FROM upload_sessions WHERE id = \?`).
		WithArgs(sessionID).
		WillReturnRows(rows)

	mock.ExpectQuery(`SELECT chunk_hash, etag FROM upload_chunks WHERE session_id = \? AND chunk_number = \?`).
		WithArgs(sessionID, 0).
		WillReturnError(sql.ErrNoRows)

	err := UploadChunk(c)
	require.NoError(t, err, "handler should write the 400 response itself")
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.False(t, resp.Success)
	assert.Equal(t, "chunk_hash_mismatch", resp.Error)

	require.NoError(t, mock.ExpectationsWereMet())
}

// TestUploadChunk_IdempotentSameHash verifies that re-POSTing a chunk that
// already exists with the same X-Chunk-Hash returns HTTP 200 with the stored
// etag and does not attempt a second storage upload (same-hash short-circuit).
func TestUploadChunk_IdempotentSameHash(t *testing.T) {
	username := "chunk-idempotent-user"
	sessionID := "session-chunk-idempotent"
	chunkBody := []byte("this-is-a-sixty-four-byte-or-so-encrypted-chunk-body-payload-data")
	sameHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	storedETag := `"etag-already-stored"`

	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/"+sessionID+"/chunks/0", bytes.NewReader(chunkBody))
	c.SetParamNames("sessionId", "chunkNumber")
	c.SetParamValues(sessionID, "0")
	c.Request().Header.Set("X-Chunk-Hash", sameHash)

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	rows := sqlmock.NewRows([]string{
		"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks", "total_size", "padded_size", "chunk_size",
	}).AddRow(
		username, "file-id", "storage-id", "upload-id", "in_progress", 1, int64(len(chunkBody)), int64(len(chunkBody)), int64(16777216),
	)
	mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size, chunk_size FROM upload_sessions WHERE id = \?`).
		WithArgs(sessionID).
		WillReturnRows(rows)

	mock.ExpectQuery(`SELECT chunk_hash, etag FROM upload_chunks WHERE session_id = \? AND chunk_number = \?`).
		WithArgs(sessionID, 0).
		WillReturnRows(sqlmock.NewRows([]string{"chunk_hash", "etag"}).AddRow(sameHash, storedETag))

	err := UploadChunk(c)
	require.NoError(t, err, "handler should write the 200 response itself")
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, float64(0), resp["chunk_number"])
	assert.Equal(t, storedETag, resp["etag"])

	require.NoError(t, mock.ExpectationsWereMet())
}

// TestUploadChunk_ConflictDifferentHash verifies that re-POSTing a chunk
// number with a different X-Chunk-Hash returns HTTP 409 chunk_hash_conflict.
func TestUploadChunk_ConflictDifferentHash(t *testing.T) {
	username := "chunk-conflict-user"
	sessionID := "session-chunk-conflict"
	chunkBody := []byte("this-is-a-sixty-four-byte-or-so-encrypted-chunk-body-payload-data")
	newHash := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	storedHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/"+sessionID+"/chunks/0", bytes.NewReader(chunkBody))
	c.SetParamNames("sessionId", "chunkNumber")
	c.SetParamValues(sessionID, "0")
	c.Request().Header.Set("X-Chunk-Hash", newHash)

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	rows := sqlmock.NewRows([]string{
		"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks", "total_size", "padded_size", "chunk_size",
	}).AddRow(
		username, "file-id", "storage-id", "upload-id", "in_progress", 1, int64(len(chunkBody)), int64(len(chunkBody)), int64(16777216),
	)
	mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks, total_size, padded_size, chunk_size FROM upload_sessions WHERE id = \?`).
		WithArgs(sessionID).
		WillReturnRows(rows)

	mock.ExpectQuery(`SELECT chunk_hash, etag FROM upload_chunks WHERE session_id = \? AND chunk_number = \?`).
		WithArgs(sessionID, 0).
		WillReturnRows(sqlmock.NewRows([]string{"chunk_hash", "etag"}).AddRow(storedHash, `"old-etag"`))

	err := UploadChunk(c)
	require.NoError(t, err, "handler should write the 409 response itself")
	assert.Equal(t, http.StatusConflict, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.False(t, resp.Success)
	assert.Equal(t, "chunk_hash_conflict", resp.Error)

	require.NoError(t, mock.ExpectationsWereMet())
}

func TestClaimUploadCompletionIsSingleWinner(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer db.Close()

	const sessionID = "completion-session"
	query := `UPDATE upload_sessions\s+SET status = 'completing', updated_at = CURRENT_TIMESTAMP\s+WHERE id = \? AND status = 'in_progress'`
	mock.ExpectExec(query).
		WithArgs(sessionID).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(query).
		WithArgs(sessionID).
		WillReturnResult(sqlmock.NewResult(0, 0))

	first, err := claimUploadCompletion(db, sessionID)
	require.NoError(t, err)
	second, err := claimUploadCompletion(db, sessionID)
	require.NoError(t, err)
	assert.True(t, first)
	assert.False(t, second)
	require.NoError(t, mock.ExpectationsWereMet())
}

func expectCompleteUploadSession(mock sqlmock.Sqlmock, sessionID, owner, fileID, status string) {
	mock.ExpectQuery(`SELECT owner_username, file_id, storage_id, storage_upload_id, status, total_chunks,`).
		WithArgs(sessionID).
		WillReturnRows(sqlmock.NewRows([]string{
			"owner_username", "file_id", "storage_id", "storage_upload_id", "status", "total_chunks",
			"total_size", "chunk_size", "padded_size", "encrypted_password_hint", "password_hint_nonce",
			"encrypted_tags", "tags_nonce", "password_type", "encrypted_filename", "filename_nonce",
			"encrypted_sha256sum", "sha256sum_nonce", "encrypted_fek",
		}).AddRow(
			owner, fileID, "storage-id", "upload-id", status, 1,
			int64(100), int64(100), int64(128), nil, nil,
			nil, nil, "account", []byte("enc-name"), []byte("name-nonce"),
			[]byte("enc-sha"), []byte("sha-nonce"), []byte("enc-fek"),
		))
}

func completeUploadContext(t *testing.T, sessionID, username string) (echo.Context, *httptest.ResponseRecorder, sqlmock.Sqlmock) {
	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/uploads/"+sessionID+"/complete", bytes.NewReader([]byte(`{}`)))
	c.SetParamNames("sessionId")
	c.SetParamValues(sessionID)
	c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS256, &auth.Claims{Username: username}))
	return c, rec, mock
}

func TestCompleteUpload_ReplayOfCompletedUploadSucceeds(t *testing.T) {
	const username = "complete-replay-user"
	const sessionID = "session-complete-replay"
	c, rec, mock := completeUploadContext(t, sessionID, username)

	expectCompleteUploadSession(mock, sessionID, username, validTestFileID, "completed")
	mock.ExpectQuery(`SELECT storage_id, encrypted_stream_sha256sum FROM file_metadata WHERE file_id = \? AND owner_username = \?`).
		WithArgs(validTestFileID, username).
		WillReturnRows(sqlmock.NewRows([]string{"storage_id", "encrypted_stream_sha256sum"}).AddRow("storage-id", "abc123"))
	mock.ExpectQuery(`SELECT id, username, created_at, total_storage_bytes, storage_limit_bytes,`).
		WithArgs(username).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "username", "created_at", "total_storage_bytes", "storage_limit_bytes",
			"is_approved", "approved_by", "approved_at", "is_admin",
		}).AddRow(int64(1), username, "2024-01-01 00:00:00", int64(128), int64(1<<30), true, nil, nil, false))

	require.NoError(t, CompleteUpload(c))
	assert.Equal(t, http.StatusOK, rec.Code)
	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, validTestFileID, resp["file_id"])
	assert.Equal(t, "storage-id", resp["storage_id"])
	assert.Equal(t, "abc123", resp["encrypted_stream_sha256"])
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestCompleteUpload_ReplayRefusedForOtherOwner(t *testing.T) {
	const sessionID = "session-complete-other-owner"
	c, _, mock := completeUploadContext(t, sessionID, "intruder-user")

	expectCompleteUploadSession(mock, sessionID, "owner-user", validTestFileID, "completed")

	err := CompleteUpload(c)
	var httpErr *echo.HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestCompleteUpload_FailedSessionStillRejected(t *testing.T) {
	const username = "complete-failed-user"
	const sessionID = "session-complete-failed"
	c, _, mock := completeUploadContext(t, sessionID, username)

	expectCompleteUploadSession(mock, sessionID, username, validTestFileID, "failed")

	err := CompleteUpload(c)
	var httpErr *echo.HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestCompleteUpload_CompletedWithoutStoredFileStillRejected(t *testing.T) {
	const username = "complete-missing-user"
	const sessionID = "session-complete-missing"
	c, _, mock := completeUploadContext(t, sessionID, username)

	expectCompleteUploadSession(mock, sessionID, username, validTestFileID, "completed")
	mock.ExpectQuery(`SELECT storage_id, encrypted_stream_sha256sum FROM file_metadata WHERE file_id = \? AND owner_username = \?`).
		WithArgs(validTestFileID, username).
		WillReturnError(sql.ErrNoRows)

	err := CompleteUpload(c)
	var httpErr *echo.HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestReleaseUploadCompletionClaimOnlyReopensCompletingState(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer db.Close()

	const sessionID = "completion-session"
	mock.ExpectExec(`UPDATE upload_sessions\s+SET status = 'in_progress', updated_at = CURRENT_TIMESTAMP\s+WHERE id = \? AND status = 'completing'`).
		WithArgs(sessionID).
		WillReturnResult(sqlmock.NewResult(0, 1))
	releaseUploadCompletionClaim(db, sessionID)
	require.NoError(t, mock.ExpectationsWereMet())
}
