package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/database"
	"github.com/labstack/echo/v4"
)

type resetTOTPReplayRequest struct {
	Username string `json:"username"`
}

type expireShareRequest struct {
	ShareID string `json:"share_id"`
}

// AdminResetTOTPReplay clears recorded TOTP usage windows for a user so
// automated e2e suites do not have to sleep 30 seconds between unrelated logins.
// Registered only when ADMIN_DEV_TEST_API_ENABLED=true.
func AdminResetTOTPReplay(c echo.Context) error {
	var request resetTOTPReplayRequest
	if err := c.Bind(&request); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid request")
	}
	username := strings.TrimSpace(request.Username)
	if username == "" {
		return JSONError(c, http.StatusBadRequest, "Username is required")
	}

	res, err := database.DB.Exec(`DELETE FROM mfa_usage_log WHERE username = ?`, username)
	if err != nil {
		return JSONError(c, http.StatusInternalServerError, "Failed to clear TOTP replay log")
	}
	cleared, _ := res.RowsAffected()
	return JSONResponse(c, http.StatusOK, "TOTP replay log cleared", map[string]interface{}{
		"username": username,
		"cleared":  cleared,
	})
}

// AdminExpireShare moves a share's expires_at into the past so e2e tests can
// verify server-side expiry enforcement without sleeping for a full minute.
// Registered only when ADMIN_DEV_TEST_API_ENABLED=true.
func AdminExpireShare(c echo.Context) error {
	var request expireShareRequest
	if err := c.Bind(&request); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid request")
	}
	shareID := strings.TrimSpace(request.ShareID)
	if shareID == "" {
		return JSONError(c, http.StatusBadRequest, "share_id is required")
	}

	expiredAt := time.Now().UTC().Add(-2 * time.Minute)
	res, err := database.DB.Exec(
		`UPDATE file_share_keys SET expires_at = ? WHERE share_id = ?`,
		expiredAt, shareID,
	)
	if err != nil {
		return JSONError(c, http.StatusInternalServerError, "Failed to expire share")
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return JSONError(c, http.StatusNotFound, "Share not found")
	}
	return JSONResponse(c, http.StatusOK, "Share expired", map[string]interface{}{
		"share_id":   shareID,
		"expires_at": expiredAt.Format(time.RFC3339),
	})
}

// ExpireOwnShare moves one of the authenticated caller's own shares into the
// past so browser e2e tests can verify expiry enforcement without sleeping.
// Registered only when ADMIN_DEV_TEST_API_ENABLED=true.
func ExpireOwnShare(c echo.Context) error {
	username := auth.GetUsernameFromToken(c)
	if username == "" {
		return JSONError(c, http.StatusUnauthorized, "Unauthorized")
	}
	var request expireShareRequest
	if err := c.Bind(&request); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid request")
	}
	shareID := strings.TrimSpace(request.ShareID)
	if shareID == "" {
		return JSONError(c, http.StatusBadRequest, "share_id is required")
	}

	expiredAt := time.Now().UTC().Add(-2 * time.Minute)
	res, err := database.DB.Exec(
		`UPDATE file_share_keys SET expires_at = ? WHERE share_id = ? AND owner_username = ?`,
		expiredAt, shareID, username,
	)
	if err != nil {
		return JSONError(c, http.StatusInternalServerError, "Failed to expire share")
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return JSONError(c, http.StatusNotFound, "Share not found")
	}
	return JSONResponse(c, http.StatusOK, "Share expired", map[string]interface{}{
		"share_id":   shareID,
		"expires_at": expiredAt.Format(time.RFC3339),
	})
}

// AdminResetShareEnumeration clears the in-memory share enumeration guard so
// consecutive fast e2e runs on localhost do not carry 404 penalties across suites.
// Registered only when ADMIN_DEV_TEST_API_ENABLED=true.
func AdminResetShareEnumeration(c echo.Context) error {
	ResetShareEnumerationGuard()
	return JSONResponse(c, http.StatusOK, "Share enumeration guard reset", map[string]interface{}{
		"reset": true,
	})
}
