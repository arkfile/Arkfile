package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/arkfile/Arkfile/database"
	"github.com/labstack/echo/v4"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
)

func TestAdminListSessions(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(`
		CREATE TABLE session_families (
			family_id TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			login_kind TEXT,
			session_started_at TIMESTAMP NOT NULL,
			last_user_activity TIMESTAMP NOT NULL,
			last_transfer_request_at TIMESTAMP,
			grace_target TEXT,
			grace_target_kind TEXT,
			grace_last_request_at TIMESTAMP,
			ended_at TIMESTAMP,
			ended_reason TEXT
		);
	`)
	require.NoError(t, err)

	now := time.Now().UTC()
	_, err = db.Exec(
		`INSERT INTO session_families (family_id, username, login_kind, session_started_at, last_user_activity, ended_at)
		 VALUES
		 ('fam-alice-1', 'alice', NULL, ?, ?, NULL),
		 ('fam-alice-2', 'alice', NULL, ?, ?, NULL),
		 ('fam-carol', 'carol', NULL, ?, ?, NULL),
		 ('fam-bob', 'bob', NULL, ?, ?, ?)`,
		now.Add(-2*time.Hour), now.Add(-10*time.Minute),
		now.Add(-time.Hour), now.Add(-5*time.Minute),
		now.Add(-8*time.Hour), now.Add(-7*time.Hour),
		now.Add(-3*time.Hour), now.Add(-time.Hour), now,
	)
	require.NoError(t, err)

	prev := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = prev })

	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/sessions", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	require.NoError(t, AdminListSessions(c))
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, float64(3), data["session_count"])
	require.Equal(t, float64(2), data["user_count"])

	sessions, ok := data["sessions"].([]interface{})
	require.True(t, ok)
	require.Len(t, sessions, 3)

	statusByFamily := map[string]string{}
	for _, raw := range sessions {
		row := raw.(map[string]interface{})
		statusByFamily[row["family_id"].(string)] = row["status"].(string)
		require.NotEmpty(t, row["expected_expiration"])
		_, hasHash := row["token_hash"]
		require.False(t, hasHash)
	}
	require.Equal(t, "active", statusByFamily["fam-alice-1"])
	require.Equal(t, "active", statusByFamily["fam-alice-2"])
	require.Equal(t, "idle", statusByFamily["fam-carol"])
	_, endedListed := statusByFamily["fam-bob"]
	require.False(t, endedListed)

	req = httptest.NewRequest(http.MethodGet, "/api/admin/sessions?username=alice", nil)
	rec = httptest.NewRecorder()
	c = e.NewContext(req, rec)
	require.NoError(t, AdminListSessions(c))
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	data = resp.Data.(map[string]interface{})
	require.Equal(t, float64(2), data["session_count"])
	require.Equal(t, float64(1), data["user_count"])

	var endedAt sql.NullString
	require.NoError(t, db.QueryRow(`SELECT ended_at FROM session_families WHERE family_id = 'fam-carol'`).Scan(&endedAt))
	require.False(t, endedAt.Valid)
}
