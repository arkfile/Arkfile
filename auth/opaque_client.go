package auth

/*
#include "opaque_wrapper.h"
#include <stdlib.h>
*/
import "C"
import (
	"encoding/binary"
	"fmt"
	"math"
	"unsafe"
)

// Client-side OPAQUE operations for CLI tools.
// These functions implement the client-side of the OPAQUE protocol
// and maintain privacy-first properties by never sending passwords to the server.

// validateEmbeddedPasswordBlob verifies that a variable-length libopaque state
// buffer (usrCtx or sec) is large enough for its header + at least 1 password
// byte, and that its embedded host-endian uint16 pwdU_len matches len(blob)
// before the slice is copied across cgo.
func validateEmbeddedPasswordBlob(blob []byte, headerLen int, label string) error {
	if len(blob) <= headerLen {
		return fmt.Errorf("invalid %s length: expected more than %d, got %d", label, headerLen, len(blob))
	}
	embeddedPwdLen := int(binary.NativeEndian.Uint16(blob[headerLen-2 : headerLen]))
	if embeddedPwdLen <= 0 || len(blob) != headerLen+embeddedPwdLen {
		return fmt.Errorf("invalid %s length: buffer size %d disagrees with embedded password length %d",
			label, len(blob), embeddedPwdLen)
	}
	return nil
}

// Registration Flow - Client Side

// ClientCreateRegistrationRequest creates the initial registration request.
// This is Step 1 of the registration flow (client-side).
// Input: password (user's password)
// Output: usrCtx (client context to store), M (registration request to send to server)
func ClientCreateRegistrationRequest(password []byte) ([]byte, []byte, error) {
	if len(password) == 0 {
		return nil, nil, fmt.Errorf("password cannot be empty")
	}
	if len(password) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("password exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	// Allocate buffers - usrCtx must be OPAQUE_REGISTER_USER_SEC_LEN + password length
	usrCtx := make([]byte, OPAQUE_REGISTER_USER_SEC_LEN+len(password))
	M := make([]byte, OPAQUE_REGISTER_REQUEST_LEN)

	cPassword := C.CBytes(password)
	defer C.free(cPassword)
	defer zeroCBytes(cPassword, len(password))

	ret := C.wrap_opaque_create_registration_request(
		(*C.uint8_t)(cPassword),
		C.size_t(len(password)),
		(*C.uint8_t)(unsafe.Pointer(&usrCtx[0])),
		C.size_t(len(usrCtx)),
		(*C.uint8_t)(unsafe.Pointer(&M[0])),
		C.size_t(len(M)),
	)

	if ret != 0 {
		zeroBytes(usrCtx)
		return nil, nil, fmt.Errorf("registration request creation failed: error code %d", ret)
	}

	return usrCtx, M, nil
}

// ClientFinalizeRegistration finalizes the registration process.
// This is Step 3 of the registration flow (client-side).
// Input: usrCtx (client context from step 1), serverResponse (rpub from server),
// username, and serverID (idS, fetched from the server's /api/config/opaque so
// it matches the server's OPAQUE transcript exactly).
// Output: rrec (registration record to send to server), exportKey (client export key)
func ClientFinalizeRegistration(usrCtx []byte, serverResponse []byte, username string, serverID string) ([]byte, []byte, error) {
	if err := validateEmbeddedPasswordBlob(usrCtx, OPAQUE_REGISTER_USER_SEC_LEN, "user context"); err != nil {
		return nil, nil, err
	}

	if len(serverResponse) != OPAQUE_REGISTER_PUBLIC_LEN {
		return nil, nil, fmt.Errorf("invalid server response length: expected %d, got %d",
			OPAQUE_REGISTER_PUBLIC_LEN, len(serverResponse))
	}

	if username == "" {
		return nil, nil, fmt.Errorf("username (idU) is required")
	}
	if len(username) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("username exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	if serverID == "" {
		return nil, nil, fmt.Errorf("server identity (idS) is required")
	}
	if len(serverID) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("server identity exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	rrec := make([]byte, OPAQUE_REGISTRATION_RECORD_LEN)
	exportKey := make([]byte, OPAQUE_EXPORT_KEY_LEN)

	idU := []byte(username)
	idS := []byte(serverID)

	// usrCtx contains plaintext password bytes; scrub C-heap copy before free.
	cUsrCtx := C.CBytes(usrCtx)
	defer C.free(cUsrCtx)
	defer zeroCBytes(cUsrCtx, len(usrCtx))

	cServerResponse := C.CBytes(serverResponse)
	defer C.free(cServerResponse)

	cIdU := C.CBytes(idU)
	defer C.free(cIdU)

	cIdS := C.CBytes(idS)
	defer C.free(cIdS)

	ret := C.wrap_opaque_finalize_request(
		(*C.uint8_t)(cUsrCtx),
		C.size_t(len(usrCtx)),
		(*C.uint8_t)(cServerResponse),
		C.size_t(len(serverResponse)),
		(*C.uint8_t)(cIdU),
		C.size_t(len(idU)),
		(*C.uint8_t)(cIdS),
		C.size_t(len(idS)),
		(*C.uint8_t)(unsafe.Pointer(&rrec[0])),
		C.size_t(len(rrec)),
		(*C.uint8_t)(unsafe.Pointer(&exportKey[0])),
		C.size_t(len(exportKey)),
	)

	if ret != 0 {
		zeroBytes(rrec)
		zeroBytes(exportKey)
		return nil, nil, fmt.Errorf("registration finalization failed: error code %d", ret)
	}

	return rrec, exportKey, nil
}

// Authentication Flow - Client Side

// ClientCreateCredentialRequest creates the initial authentication request.
// This is Step 1 of the authentication flow (client-side).
// Input: password (user's password)
// Output: sec (client secret to store), pub (credential request to send to server)
func ClientCreateCredentialRequest(password []byte) ([]byte, []byte, error) {
	if len(password) == 0 {
		return nil, nil, fmt.Errorf("password cannot be empty")
	}
	if len(password) > math.MaxUint16 {
		return nil, nil, fmt.Errorf("password exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	// Allocate buffers - sec must be OPAQUE_USER_SESSION_SECRET_LEN + password length
	sec := make([]byte, OPAQUE_USER_SESSION_SECRET_LEN+len(password))
	pub := make([]byte, OPAQUE_USER_SESSION_PUBLIC_LEN)

	cPassword := C.CBytes(password)
	defer C.free(cPassword)
	defer zeroCBytes(cPassword, len(password))

	ret := C.wrap_opaque_create_credential_request(
		(*C.uint8_t)(cPassword),
		C.size_t(len(password)),
		(*C.uint8_t)(unsafe.Pointer(&sec[0])),
		C.size_t(len(sec)),
		(*C.uint8_t)(unsafe.Pointer(&pub[0])),
		C.size_t(len(pub)),
	)

	if ret != 0 {
		zeroBytes(sec)
		return nil, nil, fmt.Errorf("credential request creation failed: error code %d", ret)
	}

	return sec, pub, nil
}

// ClientRecoverCredentials recovers credentials from server response.
// This is Step 3 of the authentication flow (client-side).
// Input: sec (client secret from step 1), serverResponse (credential response from
// server), username, and serverID (idS, fetched from /api/config/opaque so it
// matches the server's OPAQUE transcript exactly).
// Output: sk (session key), authU (authentication token to send to server), exportKey (client export key)
func ClientRecoverCredentials(sec []byte, serverResponse []byte, username string, serverID string) ([]byte, []byte, []byte, error) {
	if err := validateEmbeddedPasswordBlob(sec, OPAQUE_USER_SESSION_SECRET_LEN, "client secret"); err != nil {
		return nil, nil, nil, err
	}

	if len(serverResponse) != OPAQUE_SERVER_SESSION_LEN {
		return nil, nil, nil, fmt.Errorf("invalid server response length: expected %d, got %d",
			OPAQUE_SERVER_SESSION_LEN, len(serverResponse))
	}

	if username == "" {
		return nil, nil, nil, fmt.Errorf("username (idU) is required")
	}
	if len(username) > math.MaxUint16 {
		return nil, nil, nil, fmt.Errorf("username exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	if serverID == "" {
		return nil, nil, nil, fmt.Errorf("server identity (idS) is required")
	}
	if len(serverID) > math.MaxUint16 {
		return nil, nil, nil, fmt.Errorf("server identity exceeds maximum OPAQUE length (%d bytes)", math.MaxUint16)
	}

	sk := make([]byte, OPAQUE_SHARED_SECRETBYTES)
	authU := make([]byte, OPAQUE_AUTH_U_LEN)
	exportKey := make([]byte, OPAQUE_EXPORT_KEY_LEN)

	idU := []byte(username)
	idS := []byte(serverID)
	context := []byte("arkfile_auth")

	// sec contains plaintext password bytes; scrub C-heap copy before free.
	cSec := C.CBytes(sec)
	defer C.free(cSec)
	defer zeroCBytes(cSec, len(sec))

	cServerResponse := C.CBytes(serverResponse)
	defer C.free(cServerResponse)

	cIdU := C.CBytes(idU)
	defer C.free(cIdU)

	cIdS := C.CBytes(idS)
	defer C.free(cIdS)

	cContext := C.CBytes(context)
	defer C.free(cContext)

	ret := C.wrap_opaque_recover_credentials(
		(*C.uint8_t)(cServerResponse),
		C.size_t(len(serverResponse)),
		(*C.uint8_t)(cSec),
		C.size_t(len(sec)),
		(*C.uint8_t)(cContext),
		C.size_t(len(context)),
		(*C.uint8_t)(cIdU),
		C.size_t(len(idU)),
		(*C.uint8_t)(cIdS),
		C.size_t(len(idS)),
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		C.size_t(len(sk)),
		(*C.uint8_t)(unsafe.Pointer(&authU[0])),
		C.size_t(len(authU)),
		(*C.uint8_t)(unsafe.Pointer(&exportKey[0])),
		C.size_t(len(exportKey)),
	)

	if ret != 0 {
		zeroBytes(sk)
		zeroBytes(authU)
		zeroBytes(exportKey)
		return nil, nil, nil, fmt.Errorf("incorrect password or account not found")
	}

	return sk, authU, exportKey, nil
}
