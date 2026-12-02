#include "opaque_wrapper.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <opaque.h>

// Compile-time invariants locking libopaque and libsodium buffer sizes.
_Static_assert(OPAQUE_USER_RECORD_LEN == 256, "OPAQUE_USER_RECORD_LEN changed");
_Static_assert(OPAQUE_SHARED_SECRETBYTES == 64, "OPAQUE_SHARED_SECRETBYTES changed");
_Static_assert(crypto_hash_sha512_BYTES == 64, "crypto_hash_sha512_BYTES changed");
_Static_assert(crypto_auth_hmacsha512_BYTES == 64, "crypto_auth_hmacsha512_BYTES changed");
_Static_assert(OPAQUE_REGISTRATION_RECORD_LEN == 192, "OPAQUE_REGISTRATION_RECORD_LEN changed");
_Static_assert(OPAQUE_USER_SESSION_PUBLIC_LEN == 96, "OPAQUE_USER_SESSION_PUBLIC_LEN changed");
_Static_assert(OPAQUE_USER_SESSION_SECRET_LEN == 226, "OPAQUE_USER_SESSION_SECRET_LEN changed");
_Static_assert(OPAQUE_SERVER_SESSION_LEN == 320, "OPAQUE_SERVER_SESSION_LEN changed");
_Static_assert(OPAQUE_REGISTER_USER_SEC_LEN == 34, "OPAQUE_REGISTER_USER_SEC_LEN changed");
_Static_assert(crypto_core_ristretto255_BYTES == 32, "crypto_core_ristretto255_BYTES changed");
_Static_assert(OPAQUE_REGISTER_PUBLIC_LEN == 64, "OPAQUE_REGISTER_PUBLIC_LEN changed");
_Static_assert(OPAQUE_REGISTER_SECRET_LEN == 64, "OPAQUE_REGISTER_SECRET_LEN changed");
_Static_assert(crypto_scalarmult_SCALARBYTES == 32, "crypto_scalarmult_SCALARBYTES changed");
_Static_assert(OPAQUE_REGISTER_USER_SEC_LEN > sizeof(uint16_t), "OPAQUE_REGISTER_USER_SEC_LEN too small");
_Static_assert(OPAQUE_USER_SESSION_SECRET_LEN > sizeof(uint16_t), "OPAQUE_USER_SESSION_SECRET_LEN too small");

// Initialize libsodium (idempotent: 0 on first init, 1 if already initialized, -1 on failure)
int wrap_sodium_init(void) {
    return sodium_init();
}

void wrap_opaque_get_constants(wrap_opaque_constants* out) {
    if (out == NULL) {
        return;
    }
    out->user_record_len = OPAQUE_USER_RECORD_LEN;
    out->shared_secret_len = OPAQUE_SHARED_SECRETBYTES;
    out->export_key_len = crypto_hash_sha512_BYTES;
    out->auth_u_len = crypto_auth_hmacsha512_BYTES;
    out->registration_record_len = OPAQUE_REGISTRATION_RECORD_LEN;
    out->user_session_public_len = OPAQUE_USER_SESSION_PUBLIC_LEN;
    out->user_session_secret_len = OPAQUE_USER_SESSION_SECRET_LEN;
    out->server_session_len = OPAQUE_SERVER_SESSION_LEN;
    out->register_user_sec_len = OPAQUE_REGISTER_USER_SEC_LEN;
    out->register_request_len = crypto_core_ristretto255_BYTES;
    out->register_public_len = OPAQUE_REGISTER_PUBLIC_LEN;
    out->register_secret_len = OPAQUE_REGISTER_SECRET_LEN;
    out->server_private_key_len = crypto_scalarmult_SCALARBYTES;
}

static void log_opaque_error(const char* func_name, int ret) {
    if (ret != 0) {
        fprintf(stderr, "[OPAQUE ERROR] %s failed with code: %d\n", func_name, ret);
    }
}

static int check_exact_buf(const void* ptr, size_t actual_len, size_t expected_len,
                           const char* name, const char* func_name) {
    if (ptr == NULL) {
        fprintf(stderr, "[OPAQUE ERROR] %s: %s is NULL\n", func_name, name);
        return -1;
    }
    if (actual_len != expected_len) {
        fprintf(stderr, "[OPAQUE ERROR] %s: %s length %zu != expected %zu\n",
                func_name, name, actual_len, expected_len);
        return -1;
    }
    return 0;
}

static int check_u16_slice(const uint8_t* ptr, size_t len,
                           const char* name, const char* func_name) {
    if (ptr == NULL || len == 0 || len > UINT16_MAX) {
        fprintf(stderr, "[OPAQUE ERROR] %s: invalid %s slice (ptr=%p, len=%zu)\n",
                func_name, name, (const void*)ptr, len);
        return -1;
    }
    return 0;
}

// Validate a variable-length client state blob (usr_ctx or sec) whose fixed
// header ends with uint16_t pwdU_len followed by pwdU_len password bytes.
// Prevents libopaque from reading past the end of a truncated or mutated buffer.
static int check_embedded_pwd_blob(const uint8_t* buf, size_t buf_len, size_t header_len,
                                   const char* name, const char* func_name) {
    if (buf == NULL || buf_len <= header_len) {
        fprintf(stderr, "[OPAQUE ERROR] %s: %s too short (len=%zu, min=%zu)\n",
                func_name, name, buf_len, header_len + 1);
        return -1;
    }
    uint16_t embedded_pwd_len = 0;
    memcpy(&embedded_pwd_len, buf + (header_len - sizeof(uint16_t)), sizeof(uint16_t));
    if (embedded_pwd_len == 0 || buf_len != header_len + (size_t)embedded_pwd_len) {
        fprintf(stderr, "[OPAQUE ERROR] %s: %s length %zu disagrees with embedded pwdU_len %u\n",
                func_name, name, buf_len, (unsigned)embedded_pwd_len);
        return -1;
    }
    return 0;
}

// Step 1: Create registration request (client-side)
int wrap_opaque_create_registration_request(const uint8_t* password, size_t pwd_len,
                                            uint8_t* usr_ctx, size_t usr_ctx_len,
                                            uint8_t* M, size_t M_len) {
    const char* fn = "wrap_opaque_create_registration_request";
    if (check_u16_slice(password, pwd_len, "password", fn) ||
        check_exact_buf(usr_ctx, usr_ctx_len, (size_t)OPAQUE_REGISTER_USER_SEC_LEN + pwd_len, "usr_ctx", fn) ||
        check_exact_buf(M, M_len, crypto_core_ristretto255_BYTES, "M", fn)) {
        return -1;
    }

    int ret = opaque_CreateRegistrationRequest(password, (uint16_t)pwd_len, usr_ctx, M);
    log_opaque_error("opaque_CreateRegistrationRequest", ret);
    return ret;
}

// Step 2: Create registration response (server-side)
int wrap_opaque_create_registration_response(const uint8_t* M, size_t M_len,
                                             const uint8_t* skS, size_t skS_len,
                                             uint8_t* rsec, size_t rsec_len,
                                             uint8_t* rpub, size_t rpub_len) {
    const char* fn = "wrap_opaque_create_registration_response";
    if (check_exact_buf(M, M_len, crypto_core_ristretto255_BYTES, "M", fn) ||
        check_exact_buf(skS, skS_len, crypto_scalarmult_SCALARBYTES, "skS", fn) ||
        check_exact_buf(rsec, rsec_len, OPAQUE_REGISTER_SECRET_LEN, "rsec", fn) ||
        check_exact_buf(rpub, rpub_len, OPAQUE_REGISTER_PUBLIC_LEN, "rpub", fn)) {
        return -1;
    }

    int ret = opaque_CreateRegistrationResponse(M, skS, rsec, rpub);
    log_opaque_error("opaque_CreateRegistrationResponse", ret);
    return ret;
}

// Step 3: Finalize registration request (client-side)
int wrap_opaque_finalize_request(const uint8_t* usr_ctx, size_t usr_ctx_len,
                                 const uint8_t* rpub, size_t rpub_len,
                                 const uint8_t* idU, size_t idU_len,
                                 const uint8_t* idS, size_t idS_len,
                                 uint8_t* rrec, size_t rrec_len,
                                 uint8_t* export_key, size_t export_key_len) {
    const char* fn = "wrap_opaque_finalize_request";
    if (check_embedded_pwd_blob(usr_ctx, usr_ctx_len, OPAQUE_REGISTER_USER_SEC_LEN, "usr_ctx", fn) ||
        check_exact_buf(rpub, rpub_len, OPAQUE_REGISTER_PUBLIC_LEN, "rpub", fn) ||
        check_u16_slice(idU, idU_len, "idU", fn) ||
        check_u16_slice(idS, idS_len, "idS", fn) ||
        check_exact_buf(rrec, rrec_len, OPAQUE_REGISTRATION_RECORD_LEN, "rrec", fn) ||
        check_exact_buf(export_key, export_key_len, crypto_hash_sha512_BYTES, "export_key", fn)) {
        return -1;
    }

    Opaque_Ids ids = {
        .idU_len = (uint16_t)idU_len,
        .idU = (uint8_t*)idU,
        .idS_len = (uint16_t)idS_len,
        .idS = (uint8_t*)idS
    };
    int ret = opaque_FinalizeRequest(usr_ctx, rpub, &ids, rrec, export_key);
    log_opaque_error("opaque_FinalizeRequest", ret);
    return ret;
}

// Step 4: Store user record (server-side)
int wrap_opaque_store_user_record(const uint8_t* rsec, size_t rsec_len,
                                  const uint8_t* rrec, size_t rrec_len,
                                  uint8_t* rec, size_t rec_len) {
    const char* fn = "wrap_opaque_store_user_record";
    if (check_exact_buf(rsec, rsec_len, OPAQUE_REGISTER_SECRET_LEN, "rsec", fn) ||
        check_exact_buf(rrec, rrec_len, OPAQUE_REGISTRATION_RECORD_LEN, "rrec", fn) ||
        check_exact_buf(rec, rec_len, OPAQUE_USER_RECORD_LEN, "rec", fn)) {
        return -1;
    }

    opaque_StoreUserRecord(rsec, rrec, rec);
    return 0;
}

// Multi-step authentication - Step 1: Create credential request (client-side)
int wrap_opaque_create_credential_request(const uint8_t* password, size_t pwd_len,
                                          uint8_t* sec, size_t sec_len,
                                          uint8_t* pub, size_t pub_len) {
    const char* fn = "wrap_opaque_create_credential_request";
    if (check_u16_slice(password, pwd_len, "password", fn) ||
        check_exact_buf(sec, sec_len, (size_t)OPAQUE_USER_SESSION_SECRET_LEN + pwd_len, "sec", fn) ||
        check_exact_buf(pub, pub_len, OPAQUE_USER_SESSION_PUBLIC_LEN, "pub", fn)) {
        return -1;
    }

    int ret = opaque_CreateCredentialRequest(password, (uint16_t)pwd_len, sec, pub);
    log_opaque_error("opaque_CreateCredentialRequest", ret);
    return ret;
}

// Multi-step authentication - Step 2: Create credential response (server-side)
int wrap_opaque_create_credential_response(const uint8_t* pub, size_t pub_len,
                                           const uint8_t* rec, size_t rec_len,
                                           const uint8_t* idU, size_t idU_len,
                                           const uint8_t* idS, size_t idS_len,
                                           const uint8_t* ctx, size_t ctx_len,
                                           uint8_t* resp, size_t resp_len,
                                           uint8_t* sk, size_t sk_len,
                                           uint8_t* authU, size_t authU_len) {
    const char* fn = "wrap_opaque_create_credential_response";
    if (check_exact_buf(pub, pub_len, OPAQUE_USER_SESSION_PUBLIC_LEN, "pub", fn) ||
        check_exact_buf(rec, rec_len, OPAQUE_USER_RECORD_LEN, "rec", fn) ||
        check_u16_slice(idU, idU_len, "idU", fn) ||
        check_u16_slice(idS, idS_len, "idS", fn) ||
        check_u16_slice(ctx, ctx_len, "ctx", fn) ||
        check_exact_buf(resp, resp_len, OPAQUE_SERVER_SESSION_LEN, "resp", fn) ||
        check_exact_buf(sk, sk_len, OPAQUE_SHARED_SECRETBYTES, "sk", fn) ||
        check_exact_buf(authU, authU_len, crypto_auth_hmacsha512_BYTES, "authU", fn)) {
        return -1;
    }

    Opaque_Ids opaque_ids = {
        .idU_len = (uint16_t)idU_len,
        .idU = (uint8_t*)idU,
        .idS_len = (uint16_t)idS_len,
        .idS = (uint8_t*)idS
    };

    int ret = opaque_CreateCredentialResponse(pub, rec, &opaque_ids, ctx, (uint16_t)ctx_len, resp, sk, authU);
    log_opaque_error("opaque_CreateCredentialResponse", ret);
    return ret;
}

// Multi-step authentication - Step 3: Recover credentials (client-side)
// Note: failure in opaque_RecoverCredentials typically means wrong password, so
// libopaque failures are not logged to stderr; boundary violations still fail closed.
int wrap_opaque_recover_credentials(const uint8_t* resp, size_t resp_len,
                                    const uint8_t* sec, size_t sec_len,
                                    const uint8_t* ctx, size_t ctx_len,
                                    const uint8_t* idU, size_t idU_len,
                                    const uint8_t* idS, size_t idS_len,
                                    uint8_t* sk, size_t sk_len,
                                    uint8_t* authU, size_t authU_len,
                                    uint8_t* export_key, size_t export_key_len) {
    const char* fn = "wrap_opaque_recover_credentials";
    if (check_exact_buf(resp, resp_len, OPAQUE_SERVER_SESSION_LEN, "resp", fn) ||
        check_embedded_pwd_blob(sec, sec_len, OPAQUE_USER_SESSION_SECRET_LEN, "sec", fn) ||
        check_u16_slice(ctx, ctx_len, "ctx", fn) ||
        check_u16_slice(idU, idU_len, "idU", fn) ||
        check_u16_slice(idS, idS_len, "idS", fn) ||
        check_exact_buf(sk, sk_len, OPAQUE_SHARED_SECRETBYTES, "sk", fn) ||
        check_exact_buf(authU, authU_len, crypto_auth_hmacsha512_BYTES, "authU", fn) ||
        check_exact_buf(export_key, export_key_len, crypto_hash_sha512_BYTES, "export_key", fn)) {
        return -1;
    }

    Opaque_Ids ids = {
        .idU_len = (uint16_t)idU_len,
        .idU = (uint8_t*)idU,
        .idS_len = (uint16_t)idS_len,
        .idS = (uint8_t*)idS
    };

    return opaque_RecoverCredentials(resp, sec, ctx, (uint16_t)ctx_len, &ids, sk, authU, export_key);
}

// Multi-step authentication - Step 4: Authenticate user (server-side validation)
int wrap_opaque_user_auth(const uint8_t* authU_server, size_t authU_server_len,
                          const uint8_t* authU_client, size_t authU_client_len) {
    const char* fn = "wrap_opaque_user_auth";
    if (check_exact_buf(authU_server, authU_server_len, crypto_auth_hmacsha512_BYTES, "authU_server", fn) ||
        check_exact_buf(authU_client, authU_client_len, crypto_auth_hmacsha512_BYTES, "authU_client", fn)) {
        return -1;
    }

    int ret = opaque_UserAuth(authU_server, authU_client);
    log_opaque_error("opaque_UserAuth", ret);
    return ret;
}
