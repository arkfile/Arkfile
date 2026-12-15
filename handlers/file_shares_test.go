package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/config"
	"github.com/arkfile/Arkfile/crypto"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testShareID is a valid 43-character base64url string (32 bytes encoded without padding)
const testShareID = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopr"

// CreateFileShare Tests

func TestCreateFileShare_Success(t *testing.T) {
	username := "testuser"
	reqBody := map[string]interface{}{
		"share_id":              testShareID,
		"file_id":               "test-file-123",
		"salt":                  "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=",
		"encrypted_envelope":    "ZW5jcnlwdGVkLWVudmVsb3BlLWRhdGE=",
		"download_token_hash":   "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
		"expires_after_minutes": 43200,
	}
	jsonBody, _ := json.Marshal(reqBody)

	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/create", bytes.NewReader(jsonBody))
	c.Request().Header.Set("Origin", "https://evil.example")

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Mock share_id uniqueness check (no collision)
	mock.ExpectQuery(`SELECT share_id FROM file_share_keys WHERE share_id = \?`).
		WithArgs(testShareID).WillReturnError(sql.ErrNoRows)

	// Mock file ownership check
	fileOwnerSQL := `SELECT owner_username, password_type FROM file_metadata WHERE file_id = \?`
	fileRows := sqlmock.NewRows([]string{"owner_username", "password_type"}).
		AddRow(username, "account")
	mock.ExpectQuery(fileOwnerSQL).WithArgs("test-file-123").WillReturnRows(fileRows)

	// Mock share creation INSERT
	shareInsertSQL := `INSERT INTO file_share_keys \(share_id, file_id, owner_username, salt, encrypted_fek, download_token_hash, created_at, expires_at, max_accesses\) VALUES \(\?, \?, \?, \?, \?, \?, CURRENT_TIMESTAMP, \?, \?\)`
	mock.ExpectExec(shareInsertSQL).
		WithArgs(testShareID, "test-file-123", username, sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	// Mock user action logging
	logActionSQL := `INSERT INTO user_activity \(username, action, target\) VALUES \(\?, \?, \?\)`
	mock.ExpectExec(logActionSQL).
		WithArgs(username, "created_share", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	err := CreateFileShare(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response map[string]interface{}
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	assert.Equal(t, testShareID, response["share_id"])
	assert.NotEmpty(t, response["share_url"])
	assert.Contains(t, response["share_url"], "/shared/"+testShareID)
	assert.NotContains(t, response["share_url"], "evil.example")

	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestPublicShareBaseURL_UsesConfiguredBaseURLAndIgnoresOrigin(t *testing.T) {
	cfg := config.GetConfig()
	originalBaseURL := cfg.Server.BaseURL
	cfg.Server.BaseURL = "https://arkfile.example/"
	t.Cleanup(func() { cfg.Server.BaseURL = originalBaseURL })

	c, _, _, _ := setupTestEnv(t, http.MethodGet, "/api/share/create", nil)
	c.Request().Header.Set("Origin", "https://evil.example")

	baseURL, err := publicShareBaseURL(c)
	require.NoError(t, err)
	assert.Equal(t, "https://arkfile.example", baseURL)
}

func TestPublicShareBaseURL_DevelopmentFallbackIgnoresOrigin(t *testing.T) {
	cfg := config.GetConfig()
	originalBaseURL := cfg.Server.BaseURL
	cfg.Server.BaseURL = ""
	t.Cleanup(func() { cfg.Server.BaseURL = originalBaseURL })

	c, _, _, _ := setupTestEnv(t, http.MethodGet, "/api/share/create", nil)
	c.Request().Host = "local.arkfile.test:8443"
	c.Request().Header.Set("Origin", "https://evil.example")

	baseURL, err := publicShareBaseURL(c)
	require.NoError(t, err)
	assert.Equal(t, "https://local.arkfile.test:8443", baseURL)
}

func TestCreateFileShare_FileNotOwned(t *testing.T) {
	username := "testuser"
	reqBody := map[string]interface{}{
		"share_id":            testShareID,
		"file_id":             "test-file-456",
		"salt":                "dGVzdC1zYWx0LTMyLWJ5dGVzLWZvci1hcmdvbjJpZA==",
		"encrypted_envelope":  "ZW5jcnlwdGVkLWVudmVsb3BlLWRhdGE=",
		"download_token_hash": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
	}
	jsonBody, _ := json.Marshal(reqBody)

	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/create", bytes.NewReader(jsonBody))

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Mock share_id uniqueness check
	mock.ExpectQuery(`SELECT share_id FROM file_share_keys WHERE share_id = \?`).
		WithArgs(testShareID).WillReturnError(sql.ErrNoRows)

	// Mock file ownership - different owner
	fileOwnerSQL := `SELECT owner_username, password_type FROM file_metadata WHERE file_id = \?`
	fileRows := sqlmock.NewRows([]string{"owner_username", "password_type"}).
		AddRow("differentuser", "account")
	mock.ExpectQuery(fileOwnerSQL).WithArgs("test-file-456").WillReturnRows(fileRows)

	err := CreateFileShare(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Not authorized")

	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestCreateFileShare_MissingShareID(t *testing.T) {
	reqBody := map[string]interface{}{
		"file_id":             "test-file-123",
		"salt":                "dGVzdC1zYWx0",
		"encrypted_envelope":  "ZW5jcnlwdGVk",
		"download_token_hash": "abcdef123456",
	}
	jsonBody, _ := json.Marshal(reqBody)

	c, _, _, _ := setupTestEnv(t, http.MethodPost, "/api/share/create", bytes.NewReader(jsonBody))

	claims := &auth.Claims{Username: "testuser"}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	err := CreateFileShare(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Share ID is required")
}

func TestCreateFileShare_InvalidShareIDFormat(t *testing.T) {
	reqBody := map[string]interface{}{
		"share_id":            "too-short",
		"file_id":             "test-file-123",
		"salt":                "dGVzdC1zYWx0",
		"encrypted_envelope":  "ZW5jcnlwdGVk",
		"download_token_hash": "abcdef123456",
	}
	jsonBody, _ := json.Marshal(reqBody)

	c, _, _, _ := setupTestEnv(t, http.MethodPost, "/api/share/create", bytes.NewReader(jsonBody))

	claims := &auth.Claims{Username: "testuser"}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	err := CreateFileShare(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Invalid share ID format")
}

func TestCreateFileShare_ShareIDCollision(t *testing.T) {
	reqBody := map[string]interface{}{
		"share_id":            testShareID,
		"file_id":             "test-file-123",
		"salt":                "dGVzdC1zYWx0",
		"encrypted_envelope":  "ZW5jcnlwdGVk",
		"download_token_hash": "abcdef123456",
	}
	jsonBody, _ := json.Marshal(reqBody)

	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/create", bytes.NewReader(jsonBody))

	claims := &auth.Claims{Username: "testuser"}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Mock share_id uniqueness check - collision (share already exists)
	mock.ExpectQuery(`SELECT share_id FROM file_share_keys WHERE share_id = \?`).
		WithArgs(testShareID).
		WillReturnRows(sqlmock.NewRows([]string{"share_id"}).AddRow(testShareID))

	err := CreateFileShare(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusConflict, httpErr.Code)
	assert.Contains(t, httpErr.Message, "already exists")

	assert.NoError(t, mock.ExpectationsWereMet())
}

// GetShareEnvelope Tests

// NOTE: TestGetShareEnvelope_NonexistentShare requires complex mock setup for
// the recordFailedAttempt rate-limiting internals. The key share boundary tests
// (expired, revoked, max_accesses, rate-limited) are already covered below.

func TestGetShareEnvelope_Expired(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/expired-share", bytes.NewReader([]byte(`{
		"password": "TestPassword2025!Secure"
	}`)))
	c.SetParamNames("id")
	c.SetParamValues("expired-share")

	// Mock share lookup - returns expired share (expires_at in the past)
	expiredTime := time.Now().Add(-24 * time.Hour)
	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", "test-salt", "ZW5jcnlwdGVkLWZlaw==", expiredTime, nil, nil, 0, nil)
	mock.ExpectQuery(shareSQL).WithArgs("expired-share").WillReturnRows(shareRows)

	err := GetShareEnvelope(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "expired")
}

func TestGetShareEnvelope_Revoked(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/revoked-share", bytes.NewReader([]byte(`{
		"password": "TestPassword2025!Secure"
	}`)))
	c.SetParamNames("id")
	c.SetParamValues("revoked-share")

	// Mock share lookup - returns revoked share (revoked_at set)
	revokedTime := time.Now().Add(-1 * time.Hour)
	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", "test-salt", "ZW5jcnlwdGVkLWZlaw==", nil, revokedTime, "manual", 0, nil)
	mock.ExpectQuery(shareSQL).WithArgs("revoked-share").WillReturnRows(shareRows)

	err := GetShareEnvelope(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "revoked")
	assert.NotContains(t, fmt.Sprint(httpErr.Message), "manual")
}

func TestGetShareEnvelope_RevokedFreeformReasonRedacted(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/api/share/revoked-share", nil)
	c.SetParamNames("id")
	c.SetParamValues("revoked-share")

	revokedTime := time.Now().Add(-1 * time.Hour)
	ownerComment := "vacation-photos-for-jane-doe.pdf"
	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", "test-salt", "ZW5jcnlwdGVkLWZlaw==", nil, revokedTime, ownerComment, 0, nil)
	mock.ExpectQuery(shareSQL).WithArgs("revoked-share").WillReturnRows(shareRows)

	err := GetShareEnvelope(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Equal(t, "Share has been revoked", httpErr.Message)
	assert.NotContains(t, fmt.Sprint(httpErr.Message), ownerComment)
}

func TestGetShareEnvelope_RevokedTimeReasonIncludesCategory(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/api/share/revoked-share", nil)
	c.SetParamNames("id")
	c.SetParamValues("revoked-share")

	revokedTime := time.Now().Add(-1 * time.Hour)
	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", "test-salt", "ZW5jcnlwdGVkLWZlaw==", nil, revokedTime, "time", 0, nil)
	mock.ExpectQuery(shareSQL).WithArgs("revoked-share").WillReturnRows(shareRows)

	err := GetShareEnvelope(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Equal(t, "Share has been revoked: time", httpErr.Message)
}

func TestGetShareEnvelope_SuccessOmitsOwnerAndPlaintextMetadata(t *testing.T) {
	shareID := testShareID
	fileID := "11111111-2222-4333-8444-555555555555"
	ownerUsername := "share-owner-canary-user"
	salt := "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="
	envelope := "ZW5jcnlwdGVkLWVudmVsb3BlLWRhdGE="

	c, rec, mock, _ := setupTestEnv(t, http.MethodGet, "/api/share/"+shareID, nil)
	c.SetParamNames("id")
	c.SetParamValues(shareID)

	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow(fileID, ownerUsername, salt, envelope, nil, nil, nil, 0, nil)
	mock.ExpectQuery(shareSQL).WithArgs(shareID).WillReturnRows(shareRows)

	sizeSQL := `SELECT size_bytes FROM file_metadata WHERE file_id = \?`
	mock.ExpectQuery(sizeSQL).WithArgs(fileID).WillReturnRows(
		sqlmock.NewRows([]string{"size_bytes"}).AddRow(float64(1048576)),
	)

	err := GetShareEnvelope(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	allowed := map[string]struct{}{
		"share_id":           {},
		"file_id":            {},
		"salt":               {},
		"encrypted_envelope": {},
		"size_bytes":         {},
	}
	for key := range resp {
		if _, ok := allowed[key]; !ok {
			t.Errorf("anonymous share envelope JSON included unexpected key %q", key)
		}
	}
	for key := range allowed {
		if _, ok := resp[key]; !ok {
			t.Errorf("anonymous share envelope JSON missing required key %q", key)
		}
	}
	assert.Equal(t, shareID, resp["share_id"])
	assert.Equal(t, fileID, resp["file_id"])
	assert.Equal(t, salt, resp["salt"])
	assert.Equal(t, envelope, resp["encrypted_envelope"])
	assert.Equal(t, float64(1048576), resp["size_bytes"])
	assert.NotContains(t, rec.Body.String(), ownerUsername)
	assert.NotContains(t, rec.Body.String(), "password_hint")
	assert.NoError(t, mock.ExpectationsWereMet())
}

// Custom-password hints are owner-only metadata and must never reach anonymous
// share recipients through the public download metadata either.
func TestGetShareDownloadMetadata_OmitsOwnerMetadataAndHints(t *testing.T) {
	shareID := testShareID
	fileID := "11111111-2222-4333-8444-555555555555"

	c, rec, mock, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/"+shareID+"/metadata", nil)
	c.SetParamNames("id")
	c.SetParamValues(shareID)
	ticketKey, keyErr := crypto.GetShareTicketKey()
	require.NoError(t, keyErr)
	ticket, ticketErr := crypto.IssueShareTicket(ticketKey, shareID, "uninitialized", time.Now())
	require.NoError(t, ticketErr)
	c.Request().Header.Set("X-Share-Ticket", ticket)

	shareSQL := `SELECT file_id, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	mock.ExpectQuery(shareSQL).WithArgs(shareID).WillReturnRows(
		sqlmock.NewRows([]string{"file_id", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
			AddRow(fileID, nil, nil, nil, 0, nil),
	)

	chunkSQL := `SELECT size_bytes, chunk_count, chunk_size_bytes FROM file_metadata WHERE file_id = \?`
	mock.ExpectQuery(chunkSQL).WithArgs(fileID).WillReturnRows(
		sqlmock.NewRows([]string{"size_bytes", "chunk_count", "chunk_size_bytes"}).
			AddRow(float64(1048576), float64(1), float64(16777216)),
	)

	err := GetShareDownloadMetadata(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	allowed := map[string]struct{}{
		"file_id":          {},
		"size_bytes":       {},
		"chunk_count":      {},
		"chunk_size_bytes": {},
	}
	for key := range resp {
		if _, ok := allowed[key]; !ok {
			t.Errorf("anonymous share metadata JSON included unexpected key %q", key)
		}
	}
	assert.NotContains(t, rec.Body.String(), "password_hint")
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestGetShareDownloadMetadata_RequiresTicket(t *testing.T) {
	shareID := testShareID
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/"+shareID+"/metadata", nil)
	c.SetParamNames("id")
	c.SetParamValues(shareID)

	shareSQL := `SELECT file_id, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	mock.ExpectQuery(shareSQL).WithArgs(shareID).WillReturnRows(
		sqlmock.NewRows([]string{"file_id", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
			AddRow("11111111-2222-4333-8444-555555555555", nil, nil, nil, 0, nil),
	)

	err := GetShareDownloadMetadata(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "ticket")
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestGetShareEnvelope_MaxAccessesExceeded(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/share/exhausted-share", bytes.NewReader([]byte(`{
		"password": "TestPassword2025!Secure"
	}`)))
	c.SetParamNames("id")
	c.SetParamValues("exhausted-share")

	// Mock share lookup - access_count has reached max_accesses (3 of 3)
	shareSQL := `SELECT file_id, owner_username, salt, encrypted_fek, expires_at, revoked_at, revoked_reason, access_count, max_accesses FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "salt", "encrypted_fek", "expires_at", "revoked_at", "revoked_reason", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", "test-salt", "ZW5jcnlwdGVkLWZlaw==", nil, nil, nil, float64(3), float64(3))
	mock.ExpectQuery(shareSQL).WithArgs("exhausted-share").WillReturnRows(shareRows)
	mock.ExpectQuery(`SELECT expires_at FROM share_download_leases WHERE share_id = \? AND entity_id = \?`).
		WithArgs("exhausted-share", sqlmock.AnyArg()).
		WillReturnError(sql.ErrNoRows)

	err := GetShareEnvelope(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Download limit reached")
}

func TestShareRateLimitMiddleware_BlocksAndFailsClosed(t *testing.T) {
	c, rec, mock, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/ratelimit-share/envelope", nil)
	c.SetParamNames("id")
	c.SetParamValues("ratelimit-share")

	futureTime := time.Now().Add(5 * time.Minute)
	mock.ExpectQuery(`SELECT next_allowed_attempt`).
		WithArgs("ratelimit-share", sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"next_allowed_attempt"}).AddRow(futureTime))
	mock.ExpectExec(`INSERT OR IGNORE INTO share_access_attempts`).
		WithArgs("ratelimit-share", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT failed_count FROM share_access_attempts`).
		WithArgs("ratelimit-share", sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"failed_count"}).AddRow(5))
	mock.ExpectExec(`UPDATE share_access_attempts`).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	called := false
	err := ShareRateLimitMiddleware(func(echo.Context) error {
		called = true
		return nil
	})(c)
	require.NoError(t, err)
	assert.False(t, called)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.NoError(t, mock.ExpectationsWereMet())

	c2, rec2, mock2, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/ratelimit-share/envelope", nil)
	c2.SetParamNames("id")
	c2.SetParamValues("ratelimit-share")
	mock2.ExpectQuery(`SELECT next_allowed_attempt`).
		WithArgs("ratelimit-share", sqlmock.AnyArg()).
		WillReturnError(sql.ErrConnDone)
	err = ShareRateLimitMiddleware(func(echo.Context) error {
		t.Fatal("handler ran after a rate-limit database error")
		return nil
	})(c2)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, rec2.Code)
	assert.Equal(t, "1", rec2.Header().Get("Retry-After"))
	assert.NoError(t, mock2.ExpectationsWereMet())
}

// ListShares Tests

func TestListShares_Success(t *testing.T) {
	c, rec, mock, _ := setupTestEnv(t, http.MethodGet, "/api/shares", nil)
	c.Request().Header.Set("Origin", "https://evil.example")

	username := "testuser"
	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Mock the JOIN query with new column set (9 columns)
	sharesSQL := `SELECT sk.share_id, sk.file_id, sk.created_at, sk.expires_at`
	sharesRows := sqlmock.NewRows([]string{
		"share_id", "file_id", "created_at", "expires_at",
		"revoked_at", "revoked_reason", "access_count", "max_accesses", "size_bytes",
	}).
		AddRow("share-abc", "file-123", "2026-04-17 10:00:00", nil, nil, nil, float64(2), float64(10), float64(1048576))
	mock.ExpectQuery(sharesSQL).WithArgs(username, sqlmock.AnyArg(), sqlmock.AnyArg()).WillReturnRows(sharesRows)

	err := ListShares(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response map[string]interface{}
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	shares := response["shares"].([]interface{})
	assert.Equal(t, 1, len(shares))

	share := shares[0].(map[string]interface{})
	assert.Equal(t, "share-abc", share["share_id"])
	assert.Equal(t, "file-123", share["file_id"])
	assert.Equal(t, true, share["is_active"])
	assert.Equal(t, float64(2), share["access_count"])
	assert.NotContains(t, share["share_url"], "evil.example")

	assert.NoError(t, mock.ExpectationsWereMet())
}

// GetSharedFile Tests

func TestGetSharedFile_Success(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/share/test-share-id", nil)

	c.SetParamNames("id")
	c.SetParamValues("test-share-id")

	// Mock share existence check
	shareSQL := `SELECT file_id, owner_username, expires_at FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "expires_at"}).
		AddRow("test-file-123", "owneruser", nil)
	mock.ExpectQuery(shareSQL).WithArgs("test-share-id").WillReturnRows(shareRows)

	// Mock file metadata lookup
	fileMetaSQL := `SELECT 1 FROM file_metadata WHERE file_id = \?`
	fileMetaRows := sqlmock.NewRows([]string{"1"}).AddRow(1)
	mock.ExpectQuery(fileMetaSQL).WithArgs("test-file-123").WillReturnRows(fileMetaRows)

	// Handler tries to render a template which fails in test (no renderer)
	err := GetSharedFile(c)
	require.Error(t, err)
	assert.Equal(t, "noindex, nofollow", c.Response().Header().Get("X-Robots-Tag"))

	assert.NoError(t, mock.ExpectationsWereMet())
}

// RevokeShare Tests

func TestRevokeShare_Success(t *testing.T) {
	c, rec, mock, _ := setupTestEnv(t, http.MethodPost, "/api/shares/test-share-id/revoke", bytes.NewReader([]byte(`{"reason":"manual"}`)))

	username := "testuser"
	c.Set("username", username)
	c.Set("userID", 1)
	c.SetParamNames("id")
	c.SetParamValues("test-share-id")

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	// Mock share ownership verification
	shareOwnerSQL := `SELECT owner_username FROM file_share_keys WHERE share_id = \?`
	shareRows := sqlmock.NewRows([]string{"owner_username"}).AddRow(username)
	mock.ExpectQuery(shareOwnerSQL).WithArgs("test-share-id").WillReturnRows(shareRows)

	// Mock share revocation
	revokeSQL := `UPDATE file_share_keys SET revoked_at = CURRENT_TIMESTAMP, revoked_reason = \? WHERE share_id = \?`
	mock.ExpectExec(revokeSQL).WithArgs("manual", "test-share-id").WillReturnResult(sqlmock.NewResult(1, 1))

	// Mock user action logging
	logActionSQL := `INSERT INTO user_activity \(username, action, target\) VALUES \(\?, \?, \?\)`
	mock.ExpectExec(logActionSQL).
		WithArgs(username, "revoked_share", "test-share-id").
		WillReturnResult(sqlmock.NewResult(1, 1))

	err := RevokeShare(c)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response map[string]interface{}
	err = json.Unmarshal(rec.Body.Bytes(), &response)
	require.NoError(t, err)

	assert.Equal(t, "Share revoked successfully", response["message"])

	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestRevokeShare_InvalidReasonRejected(t *testing.T) {
	c, _, mock, _ := setupTestEnv(t, http.MethodPost, "/api/shares/test-share-id/revoke", bytes.NewReader([]byte(`{"reason":"extremely_unvetted_custom_reason_or_pii"}`)))

	username := "testuser"
	c.SetParamNames("id")
	c.SetParamValues("test-share-id")

	claims := &auth.Claims{Username: username}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	c.Set("user", token)

	err := RevokeShare(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusBadRequest, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Invalid revocation reason")

	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestDownloadShareChunk_AtomicDoubleSpendBlocked(t *testing.T) {
	_, expectedHash := ticketTokenAndHash(t)
	ticketKey, err := crypto.GetShareTicketKey()
	require.NoError(t, err)
	ticket, err := crypto.IssueShareTicket(ticketKey, "test-share-id", "uninitialized", time.Now())
	require.NoError(t, err)

	// Create an exhausted share attempt
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/test-share-id/chunks/0", nil)
	c.SetParamNames("id", "chunkIndex")
	c.SetParamValues("test-share-id", "0")
	c.Request().Header.Set("X-Share-Ticket", ticket)

	// 1. Mock share SELECT lookup
	shareSQL := `SELECT file_id, owner_username, expires_at, revoked_at, revoked_reason, \s*download_token_hash, access_count, max_accesses`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "expires_at", "revoked_at", "revoked_reason", "download_token_hash", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", nil, nil, nil, expectedHash, float64(2), float64(2)) // access_count == max_accesses
	mock.ExpectQuery(shareSQL).WithArgs("test-share-id").WillReturnRows(shareRows)
	mock.ExpectQuery(`SELECT expires_at FROM share_download_leases`).
		WithArgs("test-share-id", sqlmock.AnyArg()).
		WillReturnError(sql.ErrNoRows)

	// Since access_count >= max_accesses and this address has no lease, chunk 0 is refused.
	err = DownloadShareChunk(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Download limit reached")

	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestDownloadShareChunk_AtomicConditionalFailure(t *testing.T) {
	_, expectedHash := ticketTokenAndHash(t)
	ticketKey, err := crypto.GetShareTicketKey()
	require.NoError(t, err)
	ticket, err := crypto.IssueShareTicket(ticketKey, "test-share-id", "uninitialized", time.Now())
	require.NoError(t, err)

	// Simulate an active atomic UPDATE returning RowsAffected == 0 because limit was synchronously hit
	c, _, mock, _ := setupTestEnv(t, http.MethodGet, "/api/public/shares/test-share-id/chunks/0", nil)
	c.SetParamNames("id", "chunkIndex")
	c.SetParamValues("test-share-id", "0")
	c.Request().Header.Set("X-Share-Ticket", ticket)

	// 1. Mock share SELECT lookup
	shareSQL := `SELECT file_id, owner_username, expires_at, revoked_at, revoked_reason, \s*download_token_hash, access_count, max_accesses`
	shareRows := sqlmock.NewRows([]string{"file_id", "owner_username", "expires_at", "revoked_at", "revoked_reason", "download_token_hash", "access_count", "max_accesses"}).
		AddRow("test-file-123", "owneruser", nil, nil, nil, expectedHash, float64(1), float64(2)) // currently 1 of 2
	mock.ExpectQuery(shareSQL).WithArgs("test-share-id").WillReturnRows(shareRows)

	// 2. Mock file metadata lookup
	fileMetadataSQL := `SELECT storage_id, size_bytes, chunk_count, chunk_size_bytes`
	fileMetadataRows := sqlmock.NewRows([]string{"storage_id", "size_bytes", "chunk_count", "chunk_size_bytes"}).
		AddRow("test-storage-key", float64(1048576), float64(1), float64(1048576))
	mock.ExpectQuery(fileMetadataSQL).WithArgs("test-file-123").WillReturnRows(fileMetadataRows)

	// 3. Mock atomic UPDATE increment returning 0 rows affected (because another concurrent request grabbed the last spot)
	updateSQL := `UPDATE file_share_keys`
	mock.ExpectExec(updateSQL).WithArgs("test-share-id").WillReturnResult(sqlmock.NewResult(0, 0)) // 0 rows affected

	err = DownloadShareChunk(c)
	require.Error(t, err)
	httpErr, ok := err.(*echo.HTTPError)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, httpErr.Code)
	assert.Contains(t, httpErr.Message, "Download limit reached")

	assert.NoError(t, mock.ExpectationsWereMet())
}
