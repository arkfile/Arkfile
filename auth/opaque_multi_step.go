package auth

/*
#include "opaque_wrapper.h"
#include <stdlib.h>
*/
import "C"
import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"math"
	"time"
	"unsafe"

	"github.com/google/uuid"
)

func init() {
	if C.wrap_sodium_init() < 0 {
		panic("FATAL: libsodium initialization failed")
	}
}

// sodiumInitStatus exposes wrap_sodium_init for unit tests.
func sodiumInitStatus() int {
	return int(C.wrap_sodium_init())
}

type opaqueHeaderConstants struct {
	UserRecordLen         int
	SharedSecretLen       int
	ExportKeyLen          int
	AuthULen              int
	RegistrationRecordLen int
	UserSessionPublicLen  int
	UserSessionSecretLen  int
	ServerSessionLen      int
	RegisterUserSecLen    int
	RegisterRequestLen    int
	RegisterPublicLen     int
	RegisterSecretLen     int
	ServerPrivateKeyLen   int
}

// queryCOpaqueConstants returns the live buffer sizes compiled from opaque.h and sodium.h.
func queryCOpaqueConstants() opaqueHeaderConstants {
	var raw C.wrap_opaque_constants
	C.wrap_opaque_get_constants(&raw)
	return opaqueHeaderConstants{
		UserRecordLen:         int(raw.user_record_len),
		SharedSecretLen:       int(raw.shared_secret_len),
		ExportKeyLen:          int(raw.export_key_len),
		AuthULen:              int(raw.auth_u_len),
		RegistrationRecordLen: int(raw.registration_record_len),
		UserSessionPublicLen:  int(raw.user_session_public_len),
		UserSessionSecretLen:  int(raw.user_session_secret_len),
		ServerSessionLen:      int(raw.server_session_len),
		RegisterUserSecLen:    int(raw.register_user_sec_len),
		RegisterRequestLen:    int(raw.register_request_len),
		RegisterPublicLen:     int(raw.register_public_len),
		RegisterSecretLen:     int(raw.register_secret_len),
		ServerPrivateKeyLen:   int(raw.server_private_key_len),
	}
}

// zeroCBytes overwrites a C-heap buffer of the given length with zeros before
// it is freed, so sensitive material (passwords, server secrets, user records)
// does not linger in process memory after use.
func zeroCBytes(p unsafe.Pointer, n int) {
	if p == nil || n <= 0 {
		return
	}
	C.sodium_memzero(p, C.size_t(n))
}

// zeroBytes overwrites a Go byte slice with zeros. Used to scrub sensitive
// OPAQUE session material that is not returned to the caller.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Multi-step OPAQUE registration flow

// CreateRegistrationResponse handles server-side step of registration.
// Takes client's registration request (M) and returns server response (rpub) and secret (rsec).
func CreateRegistrationResponse(requestData []byte) ([]byte, []byte, error) {
	if len(requestData) != OPAQUE_REGISTER_REQUEST_LEN {
		return nil, nil, fmt.Errorf("invalid registration request length: expected %d, got %d",
			OPAQUE_REGISTER_REQUEST_LEN, len(requestData))
	}

	// Get server private key. libopaque derives the matching public key
	// internally, so no separate public key is needed here.
	serverPrivateKey, err := GetServerPrivateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get server keys: %w", err)
	}
	if len(serverPrivateKey) != OPAQUE_SERVER_PRIVATE_KEY_LEN {
		return nil, nil, fmt.Errorf("invalid server private key length: expected %d, got %d",
			OPAQUE_SERVER_PRIVATE_KEY_LEN, len(serverPrivateKey))
	}

	responseSecret := make([]byte, OPAQUE_REGISTER_SECRET_LEN)
	responsePublic := make([]byte, OPAQUE_REGISTER_PUBLIC_LEN)

	cRequestData := C.CBytes(requestData)
	defer C.free(cRequestData)

	cServerPrivateKey := C.CBytes(serverPrivateKey)
	defer C.free(cServerPrivateKey)
	defer zeroCBytes(cServerPrivateKey, len(serverPrivateKey))

	ret := C.wrap_opaque_create_registration_response(
		(*C.uint8_t)(cRequestData),
		C.size_t(len(requestData)),
		(*C.uint8_t)(cServerPrivateKey),
		C.size_t(len(serverPrivateKey)),
		(*C.uint8_t)(unsafe.Pointer(&responseSecret[0])),
		C.size_t(len(responseSecret)),
		(*C.uint8_t)(unsafe.Pointer(&responsePublic[0])),
		C.size_t(len(responsePublic)),
	)

	if ret != 0 {
		zeroBytes(responseSecret)
		return nil, nil, fmt.Errorf("registration response creation failed: error code %d", ret)
	}

	return responsePublic, responseSecret, nil
}

// StoreUserRecord finalizes registration by storing the user record.
// Takes the server secret and client's finalized registration record, returns complete user record.
func StoreUserRecord(rsec []byte, rrec []byte) ([]byte, error) {
	if len(rsec) != OPAQUE_REGISTER_SECRET_LEN {
		return nil, fmt.Errorf("invalid server secret length: expected %d, got %d",
			OPAQUE_REGISTER_SECRET_LEN, len(rsec))
	}

	if len(rrec) != OPAQUE_REGISTRATION_RECORD_LEN {
		return nil, fmt.Errorf("invalid registration record length: expected %d, got %d",
			OPAQUE_REGISTRATION_RECORD_LEN, len(rrec))
	}

	userRecord := make([]byte, OPAQUE_USER_RECORD_LEN)

	// Scrub sensitive C-heap copies before freeing.
	cServerSecret := C.CBytes(rsec)
	defer C.free(cServerSecret)
	defer zeroCBytes(cServerSecret, len(rsec))

	cClientRecord := C.CBytes(rrec)
	defer C.free(cClientRecord)
	defer zeroCBytes(cClientRecord, len(rrec))

	cUserRecord := C.CBytes(userRecord)
	defer C.free(cUserRecord)
	defer zeroCBytes(cUserRecord, OPAQUE_USER_RECORD_LEN)

	ret := C.wrap_opaque_store_user_record(
		(*C.uint8_t)(cServerSecret),
		C.size_t(len(rsec)),
		(*C.uint8_t)(cClientRecord),
		C.size_t(len(rrec)),
		(*C.uint8_t)(cUserRecord),
		C.size_t(OPAQUE_USER_RECORD_LEN),
	)

	if ret != 0 {
		return nil, fmt.Errorf("user record storage failed: error code %d", ret)
	}

	copy(userRecord, C.GoBytes(unsafe.Pointer(cUserRecord), C.int(OPAQUE_USER_RECORD_LEN)))

	return userRecord, nil
}

// Multi-step OPAQUE authentication flow

// CreateCredentialResponse handles server-side step of authentication.
// Takes client's credential request (pub), user record (rec), and username, returns server response.
func CreateCredentialResponse(credentialRequest []byte, userRecord []byte, username string) ([]byte, []byte, error) {
	if len(credentialRequest) != OPAQUE_USER_SESSION_PUBLIC_LEN {
		return nil, nil, fmt.Errorf("invalid credential request length: expected %d, got %d",
			OPAQUE_USER_SESSION_PUBLIC_LEN, len(credentialRequest))
	}

	if len(userRecord) != OPAQUE_USER_RECORD_LEN {
		return nil, nil, fmt.Errorf("invalid user record length: expected %d, got %d",
			OPAQUE_USER_RECORD_LEN, len(userRecord))
	}

	if username == "" {
		return nil, nil, fmt.Errorf("username (idU) is required")
	}
	if len(username) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("username exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	serverID := OpaqueServerID()
	if serverID == "" || len(serverID) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("invalid server identity (idS) length")
	}

	// Allocate buffers for server response. The server-side session key (sk)
	// is never used by Arkfile, so scrub it on return rather than leaving it
	// in memory.
	resp := make([]byte, OPAQUE_SERVER_SESSION_LEN)
	sk := make([]byte, OPAQUE_SHARED_SECRETBYTES)
	defer zeroBytes(sk)
	authU := make([]byte, OPAQUE_AUTH_U_LEN)

	context := []byte("arkfile_auth")
	idU := []byte(username)
	idS := []byte(serverID)

	cCredentialRequest := C.CBytes(credentialRequest)
	defer C.free(cCredentialRequest)

	cUserRecord := C.CBytes(userRecord)
	defer C.free(cUserRecord)
	defer zeroCBytes(cUserRecord, len(userRecord))

	cContext := C.CBytes(context)
	defer C.free(cContext)

	cIdU := C.CBytes(idU)
	defer C.free(cIdU)

	cIdS := C.CBytes(idS)
	defer C.free(cIdS)

	ret := C.wrap_opaque_create_credential_response(
		(*C.uint8_t)(cCredentialRequest),
		C.size_t(len(credentialRequest)),
		(*C.uint8_t)(cUserRecord),
		C.size_t(len(userRecord)),
		(*C.uint8_t)(cIdU),
		C.size_t(len(idU)),
		(*C.uint8_t)(cIdS),
		C.size_t(len(idS)),
		(*C.uint8_t)(cContext),
		C.size_t(len(context)),
		(*C.uint8_t)(unsafe.Pointer(&resp[0])),
		C.size_t(len(resp)),
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		C.size_t(len(sk)),
		(*C.uint8_t)(unsafe.Pointer(&authU[0])),
		C.size_t(len(authU)),
	)

	if ret != 0 {
		zeroBytes(authU)
		return nil, nil, fmt.Errorf("credential response creation failed: error code %d", ret)
	}

	return resp, authU, nil
}

// UserAuth validates the client's authentication token.
// Takes server's authU and client's authU, returns nil if they match.
func UserAuth(authUServer []byte, authUClient []byte) error {
	if len(authUServer) != OPAQUE_AUTH_U_LEN || len(authUClient) != OPAQUE_AUTH_U_LEN {
		return fmt.Errorf("invalid authU length: expected %d bytes", OPAQUE_AUTH_U_LEN)
	}

	cAuthUServer := C.CBytes(authUServer)
	defer C.free(cAuthUServer)
	defer zeroCBytes(cAuthUServer, len(authUServer))

	cAuthUClient := C.CBytes(authUClient)
	defer C.free(cAuthUClient)
	defer zeroCBytes(cAuthUClient, len(authUClient))

	ret := C.wrap_opaque_user_auth(
		(*C.uint8_t)(cAuthUServer),
		C.size_t(len(authUServer)),
		(*C.uint8_t)(cAuthUClient),
		C.size_t(len(authUClient)),
	)

	if ret != 0 {
		return fmt.Errorf("authentication failed: authU mismatch")
	}

	return nil
}

// Session Management Functions

// CreateAuthSession creates a new authentication session for multi-step protocol
func CreateAuthSession(db *sql.DB, username string, flowType string, serverPublicKey []byte) (string, error) {
	sessionID := uuid.New().String()
	expiresAt := time.Now().Add(15 * time.Minute)

	query := "INSERT INTO opaque_auth_sessions (session_id, username, session_type, auth_u_server, expires_at) VALUES (?, ?, ?, ?, ?)"

	_, err := db.Exec(query, sessionID, username, flowType, serverPublicKey, expiresAt)
	if err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}

	return sessionID, nil
}

// ValidateAuthSession validates and retrieves session data
func ValidateAuthSession(db *sql.DB, sessionID string, expectedFlowType string) (username string, serverPk []byte, err error) {
	// Use Go's time.Now() for comparison to ensure consistency with how expires_at was stored
	// This avoids issues with SQLite's CURRENT_TIMESTAMP being UTC vs local time storage
	query := "SELECT username, auth_u_server FROM opaque_auth_sessions WHERE session_id = ? AND session_type = ? AND expires_at > ?"

	err = db.QueryRow(query, sessionID, expectedFlowType, time.Now()).Scan(&username, &serverPk)
	if err != nil {
		if err == sql.ErrNoRows {
			// Check if it's expired or just not found/wrong type
			var count int
			checkErr := db.QueryRow("SELECT COUNT(*) FROM opaque_auth_sessions WHERE session_id = ?", sessionID).Scan(&count)
			if checkErr == nil && count > 0 {
				return "", nil, fmt.Errorf("session expired or invalid type")
			}
			return "", nil, fmt.Errorf("invalid or expired session (not found)")
		}
		return "", nil, fmt.Errorf("session validation failed: %w", err)
	}

	// Fix for rqlite/sqlite driver issue where BLOBs might be returned as Base64 strings
	// If the length is not 64 bytes (likely ~88 bytes for Base64), try to decode it
	if len(serverPk) != 64 {
		// Try to decode as Base64
		decoded, err := base64.StdEncoding.DecodeString(string(serverPk))
		if err == nil && len(decoded) == 64 {
			serverPk = decoded
		}
		// If decoding fails or length is still wrong, we leave it as is
		// UserAuth will catch the invalid length later
	}

	return username, serverPk, nil
}

// DeleteAuthSession removes a session after use
func DeleteAuthSession(db *sql.DB, sessionID string) error {
	query := "DELETE FROM opaque_auth_sessions WHERE session_id = ?"
	_, err := db.Exec(query, sessionID)
	if err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}
	return nil
}

// CleanupExpiredSessions removes all expired sessions
func CleanupExpiredSessions(db *sql.DB) error {
	query := "DELETE FROM opaque_auth_sessions WHERE expires_at < CURRENT_TIMESTAMP"
	result, err := db.Exec(query)
	if err != nil {
		return fmt.Errorf("failed to cleanup expired sessions: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected > 0 {
		fmt.Printf("Cleaned up %d expired OPAQUE sessions\n", rowsAffected)
	}

	return nil
}
