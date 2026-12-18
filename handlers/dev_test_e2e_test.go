package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/database"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
)

func setupDevTestE2EDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(`
		CREATE TABLE mfa_usage_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL,
			code_hash TEXT NOT NULL,
			window_start INTEGER NOT NULL,
			used_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		CREATE TABLE file_share_keys (
			share_id TEXT PRIMARY KEY,
			owner_username TEXT NOT NULL,
			expires_at DATETIME
		);
	`)
	require.NoError(t, err)

	prev := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = prev })
	return db
}

func TestAdminResetTOTPReplay(t *testing.T) {
	db := setupDevTestE2EDB(t)
	_, err := db.Exec(`INSERT INTO mfa_usage_log (username, code_hash, window_start) VALUES ('alice', 'h1', 100), ('bob', 'h2', 100)`)
	require.NoError(t, err)

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/dev-test/totp-replay/reset", strings.NewReader(`{"username":"alice"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	require.NoError(t, AdminResetTOTPReplay(c))
	require.Equal(t, http.StatusOK, rec.Code)

	var aliceCount, bobCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM mfa_usage_log WHERE username = 'alice'`).Scan(&aliceCount))
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM mfa_usage_log WHERE username = 'bob'`).Scan(&bobCount))
	require.Equal(t, 0, aliceCount)
	require.Equal(t, 1, bobCount)
}

func TestAdminExpireShareAndExpireOwnShare(t *testing.T) {
	db := setupDevTestE2EDB(t)
	future := time.Now().UTC().Add(10 * time.Minute)
	_, err := db.Exec(`INSERT INTO file_share_keys (share_id, owner_username, expires_at) VALUES ('share-1', 'alice', ?), ('share-2', 'bob', ?)`, future, future)
	require.NoError(t, err)

	e := echo.New()

	// Alice cannot expire Bob's share via expire-self.
	req := httptest.NewRequest(http.MethodPost, "/api/dev-test/shares/expire-self", strings.NewReader(`{"share_id":"share-2"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS512, &auth.Claims{Username: "alice"}))
	require.NoError(t, ExpireOwnShare(c))
	require.Equal(t, http.StatusNotFound, rec.Code)

	// Alice can expire her own share via expire-self.
	req = httptest.NewRequest(http.MethodPost, "/api/dev-test/shares/expire-self", strings.NewReader(`{"share_id":"share-1"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	c = e.NewContext(req, rec)
	c.Set("user", jwt.NewWithClaims(jwt.SigningMethodHS512, &auth.Claims{Username: "alice"}))
	require.NoError(t, ExpireOwnShare(c))
	require.Equal(t, http.StatusOK, rec.Code)

	var exp1 time.Time
	require.NoError(t, db.QueryRow(`SELECT expires_at FROM file_share_keys WHERE share_id = 'share-1'`).Scan(&exp1))
	require.True(t, exp1.Before(time.Now().UTC()))

	// Admin can expire Bob's share.
	req = httptest.NewRequest(http.MethodPost, "/api/admin/dev-test/shares/expire", strings.NewReader(`{"share_id":"share-2"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	c = e.NewContext(req, rec)
	require.NoError(t, AdminExpireShare(c))
	require.Equal(t, http.StatusOK, rec.Code)

	var exp2 time.Time
	require.NoError(t, db.QueryRow(`SELECT expires_at FROM file_share_keys WHERE share_id = 'share-2'`).Scan(&exp2))
	require.True(t, exp2.Before(time.Now().UTC()))
}

func TestAdminResetShareEnumeration(t *testing.T) {
	enumGuard.mu.Lock()
	enumGuard.trackers["test-entity"] = &enumerationTracker{
		uniqueShareIDs: map[string]bool{"s1": true, "s2": true, "s3": true, "s4": true},
		totalHits:      4,
	}
	enumGuard.mu.Unlock()

	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/dev-test/share-enumeration/reset", strings.NewReader(`{}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	require.NoError(t, AdminResetShareEnumeration(c))
	require.Equal(t, http.StatusOK, rec.Code)

	enumGuard.mu.Lock()
	remaining := len(enumGuard.trackers)
	enumGuard.mu.Unlock()
	require.Equal(t, 0, remaining)
}
