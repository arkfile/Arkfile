package auth

// OPAQUE protocol constants from libopaque
const (
	OPAQUE_USER_RECORD_LEN         = 256
	OPAQUE_SHARED_SECRETBYTES      = 64
	OPAQUE_EXPORT_KEY_LEN          = 64 // crypto_hash_sha512_BYTES
	OPAQUE_AUTH_U_LEN              = 64 // crypto_auth_hmacsha512_BYTES
	OPAQUE_REGISTRATION_RECORD_LEN = 192
	OPAQUE_USER_SESSION_PUBLIC_LEN = 96
	OPAQUE_USER_SESSION_SECRET_LEN = 226
	OPAQUE_SERVER_SESSION_LEN      = 320

	// Multi-step registration constants
	OPAQUE_REGISTER_USER_SEC_LEN = 34 // 32 (r) + 2 (pwdU_len)
	OPAQUE_REGISTER_REQUEST_LEN  = 32 // crypto_core_ristretto255_BYTES (blinded element M)
	OPAQUE_REGISTER_PUBLIC_LEN  = 64 // 32 (Z) + 32 (pkS) - server response
	OPAQUE_REGISTER_SECRET_LEN  = 64 // 32 (skS) + 32 (kU)

	OPAQUE_SERVER_PRIVATE_KEY_LEN = 32 // crypto_scalarmult_SCALARBYTES
)
