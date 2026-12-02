#ifndef OPAQUE_WRAPPER_H
#define OPAQUE_WRAPPER_H

#include <stddef.h>
#include <stdint.h>
#include <sodium.h>

// Snapshot of C macro buffer lengths from opaque.h and sodium.h so Go unit
// tests can assert exact parity with auth/constants.go.
typedef struct {
    size_t user_record_len;
    size_t shared_secret_len;
    size_t export_key_len;
    size_t auth_u_len;
    size_t registration_record_len;
    size_t user_session_public_len;
    size_t user_session_secret_len;
    size_t server_session_len;
    size_t register_user_sec_len;
    size_t register_request_len;
    size_t register_public_len;
    size_t register_secret_len;
    size_t server_private_key_len;
} wrap_opaque_constants;

// Library initialization and constant introspection
int wrap_sodium_init(void);
void wrap_opaque_get_constants(wrap_opaque_constants* out);

// Multi-step registration functions (explicit buffer lengths validated in C)
int wrap_opaque_create_registration_request(const uint8_t* password, size_t pwd_len,
                                            uint8_t* usr_ctx, size_t usr_ctx_len,
                                            uint8_t* M, size_t M_len);

int wrap_opaque_create_registration_response(const uint8_t* M, size_t M_len,
                                             const uint8_t* skS, size_t skS_len,
                                             uint8_t* rsec, size_t rsec_len,
                                             uint8_t* rpub, size_t rpub_len);

int wrap_opaque_finalize_request(const uint8_t* usr_ctx, size_t usr_ctx_len,
                                 const uint8_t* rpub, size_t rpub_len,
                                 const uint8_t* idU, size_t idU_len,
                                 const uint8_t* idS, size_t idS_len,
                                 uint8_t* rrec, size_t rrec_len,
                                 uint8_t* export_key, size_t export_key_len);

int wrap_opaque_store_user_record(const uint8_t* rsec, size_t rsec_len,
                                  const uint8_t* rrec, size_t rrec_len,
                                  uint8_t* rec, size_t rec_len);

// Multi-step authentication functions (explicit buffer lengths validated in C)
int wrap_opaque_create_credential_request(const uint8_t* password, size_t pwd_len,
                                          uint8_t* sec, size_t sec_len,
                                          uint8_t* pub, size_t pub_len);

int wrap_opaque_create_credential_response(const uint8_t* pub, size_t pub_len,
                                           const uint8_t* rec, size_t rec_len,
                                           const uint8_t* idU, size_t idU_len,
                                           const uint8_t* idS, size_t idS_len,
                                           const uint8_t* ctx, size_t ctx_len,
                                           uint8_t* resp, size_t resp_len,
                                           uint8_t* sk, size_t sk_len,
                                           uint8_t* authU, size_t authU_len);

int wrap_opaque_recover_credentials(const uint8_t* resp, size_t resp_len,
                                    const uint8_t* sec, size_t sec_len,
                                    const uint8_t* ctx, size_t ctx_len,
                                    const uint8_t* idU, size_t idU_len,
                                    const uint8_t* idS, size_t idS_len,
                                    uint8_t* sk, size_t sk_len,
                                    uint8_t* authU, size_t authU_len,
                                    uint8_t* export_key, size_t export_key_len);

int wrap_opaque_user_auth(const uint8_t* authU_server, size_t authU_server_len,
                          const uint8_t* authU_client, size_t authU_client_len);

#endif // OPAQUE_WRAPPER_H
