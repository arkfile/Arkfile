package handlers

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"

	"github.com/labstack/echo/v4"

	"github.com/arkfile/Arkfile/auth"
	"github.com/arkfile/Arkfile/database"
	"github.com/arkfile/Arkfile/logging"
	"github.com/arkfile/Arkfile/models"
	"github.com/arkfile/Arkfile/utils"
)

// BootstrapRegisterInitRequest represents the initial bootstrap registration request
type BootstrapRegisterInitRequest struct {
	BootstrapToken      string `json:"bootstrap_token"`
	Username            string `json:"username"`
	RegistrationRequest string `json:"registration_request"` // base64 encoded
}

// BootstrapRegisterFinalizeRequest represents the final bootstrap registration request
type BootstrapRegisterFinalizeRequest struct {
	BootstrapToken     string `json:"bootstrap_token"`
	SessionID          string `json:"session_id"`
	Username           string `json:"username"`
	RegistrationRecord string `json:"registration_record"` // base64 encoded
	AccountKDFSalt     string `json:"account_kdf_salt"`
	AccountKDFProfile  int    `json:"account_kdf_profile"`
}

// BootstrapRegisterResponse handles the first step of OPAQUE registration for the bootstrap admin.
func BootstrapRegisterResponse(c echo.Context) error {
	// SECURITY: Strict localhost-only check using the kernel-reported
	// transport peer address. MUST NOT use c.RealIP(). That value follows
	// e.IPExtractor, and forwarded-IP headers are client-controllable.
	if !DirectLocalConnection(c) {
		logging.ErrorLogger.Printf("SECURITY ALERT: Bootstrap attempt from non-local peer")
		return JSONError(c, http.StatusForbidden, "Bootstrap endpoints only accessible from localhost")
	}

	var request BootstrapRegisterInitRequest
	if err := c.Bind(&request); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid request format")
	}
	// 1. Validate Bootstrap Token
	isValid, err := auth.ValidateBootstrapToken(request.BootstrapToken)
	if err != nil {
		logging.ErrorLogger.Printf("Bootstrap token validation error: %v", err)
		return JSONError(c, http.StatusInternalServerError, "Failed to validate token")
	}
	if !isValid {
		return JSONError(c, http.StatusUnauthorized, "Invalid bootstrap token")
	}

	// 2. Validate Username
	if request.Username == "" {
		return JSONError(c, http.StatusBadRequest, "Username is required")
	}
	if err := utils.ValidateUsername(request.Username); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid username: "+err.Error())
	}

	// 3. Check if user already exists
	exists, err := models.UserExists(database.DB, request.Username)
	if err != nil {
		return JSONError(c, http.StatusInternalServerError, "Database error")
	}
	if exists {
		return JSONError(c, http.StatusConflict, "User already exists")
	}

	// 4. Decode registration request from client
	registrationRequest, err := base64.StdEncoding.DecodeString(request.RegistrationRequest)
	if err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid registration request encoding")
	}

	// 5. Create server registration response (OPAQUE)
	registrationResponse, registrationSecret, err := auth.CreateRegistrationResponse(registrationRequest)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to create registration response: %v", err)
		return JSONError(c, http.StatusInternalServerError, "Registration response creation failed")
	}

	// 6. Create session for multi-step protocol
	// We use a specific "bootstrap_registration" type to distinguish from normal registration
	sessionID, err := auth.CreateAuthSession(database.DB, request.Username, "bootstrap_registration", registrationSecret)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to create bootstrap session for %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "Session creation failed")
	}

	// 7. Encode response for transmission
	responseB64 := base64.StdEncoding.EncodeToString(registrationResponse)

	return JSONResponse(c, http.StatusOK, "Bootstrap registration initiated", map[string]interface{}{
		"session_id":            sessionID,
		"registration_response": responseB64,
	})
}

// BootstrapRegisterFinalize completes the OPAQUE registration for the bootstrap admin.
func BootstrapRegisterFinalize(c echo.Context) error {
	// SECURITY: Strict localhost-only check using the kernel-reported
	// transport peer address. MUST NOT use c.RealIP(). That value follows
	// e.IPExtractor, and forwarded-IP headers are client-controllable.
	if !DirectLocalConnection(c) {
		logging.ErrorLogger.Printf("SECURITY ALERT: Bootstrap attempt from non-local peer")
		return JSONError(c, http.StatusForbidden, "Bootstrap endpoints only accessible from localhost")
	}

	var request BootstrapRegisterFinalizeRequest
	if err := c.Bind(&request); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid request format")
	}
	if err := validateAccountKDFMetadata(request.AccountKDFSalt, request.AccountKDFProfile); err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid Account Key derivation metadata")
	}

	// 1. Validate Bootstrap Token
	isValid, err := auth.ValidateBootstrapToken(request.BootstrapToken)
	if err != nil {
		logging.ErrorLogger.Printf("Bootstrap token validation error: %v", err)
		return JSONError(c, http.StatusInternalServerError, "Failed to validate token")
	}
	if !isValid {
		return JSONError(c, http.StatusUnauthorized, "Invalid bootstrap token")
	}

	// 2. Validate session and get registration secret
	sessionUsername, registrationSecret, err := auth.ValidateAuthSession(database.DB, request.SessionID, "bootstrap_registration")
	if err != nil {
		logging.ErrorLogger.Printf("Invalid bootstrap session: %v", err)
		return JSONError(c, http.StatusUnauthorized, "Invalid or expired session")
	}

	// 3. Verify username matches session
	if sessionUsername != request.Username {
		return JSONError(c, http.StatusBadRequest, "Username mismatch")
	}

	// 4. Decode registration record
	registrationRecord, err := base64.StdEncoding.DecodeString(request.RegistrationRecord)
	if err != nil {
		return JSONError(c, http.StatusBadRequest, "Invalid registration record encoding")
	}

	// 5. Store user record with server secret (OPAQUE)
	userRecord, err := auth.StoreUserRecord(registrationSecret, registrationRecord)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to store user record for %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "Failed to store user record")
	}

	// 6. Atomically consume the bootstrap token, create the admin user, and
	// store the OPAQUE record in one rqlite batch transaction.
	userStmt, _, err := models.CreateUserStmt(
		request.Username,
		request.AccountKDFSalt,
		request.AccountKDFProfile,
		true,
		true,
	)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to create user %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "User creation failed")
	}

	stmts := make([]database.Stmt, 0, 6)
	stmts = append(stmts, database.AssertStmts(
		"bootstrap_token_unconsumed",
		`EXISTS(SELECT 1 FROM system_keys WHERE key_id = 'bootstrap_token' AND consumed_at IS NULL)`,
	)...)
	stmts = append(stmts,
		database.NewStmt(`
			UPDATE system_keys
			SET consumed_at = CURRENT_TIMESTAMP
			WHERE key_id = 'bootstrap_token' AND consumed_at IS NULL`,
		),
		userStmt,
		database.NewStmt(`
			INSERT INTO opaque_user_data
			(username, opaque_user_record, created_at)
			VALUES (?, ?, CURRENT_TIMESTAMP)`,
			request.Username, hex.EncodeToString(userRecord),
		),
	)

	if _, err := database.ExecBatch(database.DB, stmts...); err != nil {
		if database.IsConstraintFailure(err, "bootstrap_token_unconsumed") {
			logging.ErrorLogger.Printf("SECURITY: Bootstrap token already consumed; rejecting finalize for %s", request.Username)
			return JSONError(c, http.StatusUnauthorized, "Bootstrap token already consumed")
		}
		logging.ErrorLogger.Printf("Failed to finalize bootstrap for %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "User creation failed")
	}

	// 7. Cleanup Session
	auth.DeleteAuthSession(database.DB, request.SessionID)

	// 8. Bootstrap token is now consumed (consumed_at set inside the
	// finalize transaction). The encrypted row stays in system_keys for
	// audit purposes; ValidateBootstrapToken rejects any future redemption
	// because of the non-NULL consumed_at.

	tempToken, _, err := auth.GenerateTemporaryMFATokenForLogin(request.Username, models.LoginKindAdmin)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to generate temporary MFA token for %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "Registration succeeded but setup token creation failed")
	}

	logging.InfoLogger.Printf("BOOTSTRAP: Admin user %s created successfully via OPAQUE.", request.Username)

	challenge, err := auth.BuildMFAChallenge(database.DB, request.Username)
	if err != nil {
		logging.ErrorLogger.Printf("Failed to build MFA challenge after bootstrap for %s: %v", request.Username, err)
		return JSONError(c, http.StatusInternalServerError, "Registration succeeded but setup session is incomplete")
	}

	resp := map[string]interface{}{
		"temp_token":  tempToken,
		"auth_method": "OPAQUE",
		"username":    request.Username,
		"is_admin":    true,
	}
	auth.ApplyMFAChallenge(resp, challenge)

	return JSONResponse(c, http.StatusCreated, "Admin account created successfully. Two-factor authentication setup is required.", resp)
}
