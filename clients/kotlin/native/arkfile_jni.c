#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>
#include <opaque.h>
#include <argon2.h>

#define ARGON2_SALT_LEN 32
#define ARGON2_OUT_LEN 32
#define OPAQUE_CONTEXT "arkfile_auth"

_Static_assert(OPAQUE_USER_RECORD_LEN == 256, "OPAQUE_USER_RECORD_LEN");
_Static_assert(OPAQUE_SHARED_SECRETBYTES == 64, "OPAQUE_SHARED_SECRETBYTES");
_Static_assert(crypto_hash_sha512_BYTES == 64, "crypto_hash_sha512_BYTES");
_Static_assert(crypto_auth_hmacsha512_BYTES == 64, "crypto_auth_hmacsha512_BYTES");
_Static_assert(OPAQUE_REGISTRATION_RECORD_LEN == 192, "OPAQUE_REGISTRATION_RECORD_LEN");
_Static_assert(OPAQUE_USER_SESSION_PUBLIC_LEN == 96, "OPAQUE_USER_SESSION_PUBLIC_LEN");
_Static_assert(OPAQUE_USER_SESSION_SECRET_LEN == 226, "OPAQUE_USER_SESSION_SECRET_LEN");
_Static_assert(OPAQUE_SERVER_SESSION_LEN == 320, "OPAQUE_SERVER_SESSION_LEN");
_Static_assert(OPAQUE_REGISTER_USER_SEC_LEN == 34, "OPAQUE_REGISTER_USER_SEC_LEN");
_Static_assert(crypto_core_ristretto255_BYTES == 32, "crypto_core_ristretto255_BYTES");
_Static_assert(OPAQUE_REGISTER_PUBLIC_LEN == 64, "OPAQUE_REGISTER_PUBLIC_LEN");
_Static_assert(OPAQUE_REGISTER_SECRET_LEN == 64, "OPAQUE_REGISTER_SECRET_LEN");
_Static_assert(crypto_scalarmult_SCALARBYTES == 32, "crypto_scalarmult_SCALARBYTES");
_Static_assert(crypto_sign_BYTES == 64, "crypto_sign_BYTES");
_Static_assert(crypto_sign_PUBLICKEYBYTES == 32, "crypto_sign_PUBLICKEYBYTES");
_Static_assert(ARGON2_OK == 0, "ARGON2_OK");
_Static_assert(OPAQUE_REGISTER_USER_SEC_LEN > sizeof(uint16_t), "register header");
_Static_assert(OPAQUE_USER_SESSION_SECRET_LEN > sizeof(uint16_t), "session header");

static int ensure_sodium(JNIEnv *env) {
    if (sodium_init() < 0) {
        jclass ex = (*env)->FindClass(env, "net/arkfile/app/crypto/NativeCryptoException");
        if (ex != NULL) {
            (*env)->ThrowNew(env, ex, "sodium_init failed");
        }
        return -1;
    }
    return 0;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    if (sodium_init() < 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

static void throw_type(JNIEnv *env, const char *class_name, const char *message) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass ex = (*env)->FindClass(env, class_name);
    if (ex == NULL) {
        return;
    }
    (*env)->ThrowNew(env, ex, message);
}

static void throw_arg(JNIEnv *env, const char *message) {
    throw_type(env, "java/lang/IllegalArgumentException", message);
}

static void throw_native(JNIEnv *env, const char *message) {
    throw_type(env, "net/arkfile/app/crypto/NativeCryptoException", message);
}

static void scrub_free(void *ptr, size_t len) {
    if (ptr == NULL) {
        return;
    }
    sodium_memzero(ptr, len);
    free(ptr);
}

static int copy_bytes(JNIEnv *env, jbyteArray arr, uint8_t **out, size_t *out_len) {
    if (arr == NULL) {
        throw_arg(env, "byte array is null");
        return -1;
    }
    jsize n = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        return -1;
    }
    uint8_t *buf = NULL;
    if (n > 0) {
        buf = (uint8_t *)malloc((size_t)n);
        if (buf == NULL) {
            throw_native(env, "out of memory");
            return -1;
        }
        (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            scrub_free(buf, (size_t)n);
            return -1;
        }
    }
    *out = buf;
    *out_len = (size_t)n;
    return 0;
}

static int u16_text(size_t len, const char *name, JNIEnv *env) {
    if (len == 0 || len > UINT16_MAX) {
        throw_arg(env, name);
        return -1;
    }
    return 0;
}

static int exact_len(size_t actual, size_t expected, const char *name, JNIEnv *env) {
    if (actual != expected) {
        throw_arg(env, name);
        return -1;
    }
    return 0;
}

static int embedded_pwd_ok(const uint8_t *buf, size_t buf_len, size_t header_len) {
    uint16_t embedded = 0;
    if (buf == NULL || buf_len <= header_len || header_len < sizeof(uint16_t)) {
        return 0;
    }
    memcpy(&embedded, buf + (header_len - sizeof(uint16_t)), sizeof(uint16_t));
    return embedded > 0 && buf_len == header_len + (size_t)embedded;
}

static jbyteArray to_array(JNIEnv *env, const uint8_t *data, size_t len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr == NULL) {
        return NULL;
    }
    if (len > 0) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
        if ((*env)->ExceptionCheck(env)) {
            return NULL;
        }
    }
    return arr;
}

static jobjectArray pair_arrays(JNIEnv *env, jbyteArray first, jbyteArray second) {
    jclass array_class = (*env)->FindClass(env, "[B");
    if (array_class == NULL) {
        return NULL;
    }
    jobjectArray pair = (*env)->NewObjectArray(env, 2, array_class, NULL);
    if (pair == NULL) {
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, pair, 0, first);
    (*env)->SetObjectArrayElement(env, pair, 1, second);
    return pair;
}

JNIEXPORT jintArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeConstants(JNIEnv *env, jclass cls) {
    (void)cls;
    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    jint values[] = {
        OPAQUE_USER_RECORD_LEN,
        OPAQUE_SHARED_SECRETBYTES,
        crypto_hash_sha512_BYTES,
        crypto_auth_hmacsha512_BYTES,
        OPAQUE_REGISTRATION_RECORD_LEN,
        OPAQUE_USER_SESSION_PUBLIC_LEN,
        OPAQUE_USER_SESSION_SECRET_LEN,
        OPAQUE_SERVER_SESSION_LEN,
        OPAQUE_REGISTER_USER_SEC_LEN,
        crypto_core_ristretto255_BYTES,
        OPAQUE_REGISTER_PUBLIC_LEN,
        OPAQUE_REGISTER_SECRET_LEN,
        crypto_scalarmult_SCALARBYTES,
        crypto_sign_BYTES,
        crypto_sign_PUBLICKEYBYTES,
        ARGON2_SALT_LEN,
        ARGON2_OUT_LEN
    };
    jintArray out = (*env)->NewIntArray(env, (jsize)(sizeof(values) / sizeof(values[0])));
    if (out == NULL) {
        return NULL;
    }
    (*env)->SetIntArrayRegion(env, out, 0, (jsize)(sizeof(values) / sizeof(values[0])), values);
    return out;
}

JNIEXPORT jbyteArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeArgon2idHashRaw(
    JNIEnv *env, jclass cls,
    jbyteArray password, jbyteArray salt,
    jint t_cost, jint m_cost, jint parallelism, jint out_len) {
    (void)cls;
    uint8_t *pwd = NULL;
    uint8_t *salt_buf = NULL;
    uint8_t *hash = NULL;
    size_t pwd_len = 0;
    size_t salt_len = 0;
    jbyteArray result = NULL;

    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    if (t_cost <= 0 || m_cost <= 0 || parallelism <= 0) {
        throw_arg(env, "argon2 cost");
        return NULL;
    }
    if (copy_bytes(env, password, &pwd, &pwd_len) != 0) {
        return NULL;
    }
    if (copy_bytes(env, salt, &salt_buf, &salt_len) != 0) {
        scrub_free(pwd, pwd_len);
        return NULL;
    }
    if (u16_text(pwd_len, "password length", env) != 0 ||
        exact_len(salt_len, ARGON2_SALT_LEN, "salt length", env) != 0 ||
        exact_len((size_t)out_len, ARGON2_OUT_LEN, "output length", env) != 0) {
        goto done;
    }
    hash = (uint8_t *)malloc(ARGON2_OUT_LEN);
    if (hash == NULL) {
        throw_native(env, "out of memory");
        goto done;
    }
    int rc = argon2id_hash_raw(
        (uint32_t)t_cost,
        (uint32_t)m_cost,
        (uint32_t)parallelism,
        pwd,
        pwd_len,
        salt_buf,
        salt_len,
        hash,
        ARGON2_OUT_LEN);
    if (rc != ARGON2_OK) {
        throw_native(env, "argon2id_hash_raw failed");
        goto done;
    }
    result = to_array(env, hash, ARGON2_OUT_LEN);

done:
    scrub_free(pwd, pwd_len);
    scrub_free(salt_buf, salt_len);
    scrub_free(hash, hash == NULL ? 0 : ARGON2_OUT_LEN);
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeOpaqueCreateRegistrationRequest(
    JNIEnv *env, jclass cls, jbyteArray password) {
    (void)cls;
    uint8_t *pwd = NULL;
    uint8_t *usr_ctx = NULL;
    uint8_t request[crypto_core_ristretto255_BYTES];
    size_t pwd_len = 0;
    size_t ctx_len = 0;
    jobjectArray pair = NULL;
    memset(request, 0, sizeof(request));

    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    if (copy_bytes(env, password, &pwd, &pwd_len) != 0) {
        return NULL;
    }
    if (u16_text(pwd_len, "password length", env) != 0) {
        scrub_free(pwd, pwd_len);
        return NULL;
    }
    ctx_len = (size_t)OPAQUE_REGISTER_USER_SEC_LEN + pwd_len;
    usr_ctx = (uint8_t *)malloc(ctx_len);
    if (usr_ctx == NULL) {
        scrub_free(pwd, pwd_len);
        throw_native(env, "out of memory");
        return NULL;
    }
    int rc = opaque_CreateRegistrationRequest(pwd, (uint16_t)pwd_len, usr_ctx, request);
    scrub_free(pwd, pwd_len);
    if (rc != 0) {
        scrub_free(usr_ctx, ctx_len);
        sodium_memzero(request, sizeof(request));
        throw_native(env, "opaque_CreateRegistrationRequest failed");
        return NULL;
    }
    jbyteArray ctx_arr = to_array(env, usr_ctx, ctx_len);
    jbyteArray req_arr = to_array(env, request, sizeof(request));
    scrub_free(usr_ctx, ctx_len);
    sodium_memzero(request, sizeof(request));
    if (ctx_arr == NULL || req_arr == NULL) {
        return NULL;
    }
    pair = pair_arrays(env, ctx_arr, req_arr);
    return pair;
}

JNIEXPORT jbyteArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeOpaqueFinalizeRegistration(
    JNIEnv *env, jclass cls,
    jbyteArray usr_ctx, jbyteArray rpub, jbyteArray username, jbyteArray server_id) {
    (void)cls;
    uint8_t *ctx = NULL;
    uint8_t *pub = NULL;
    uint8_t *id_u = NULL;
    uint8_t *id_s = NULL;
    size_t ctx_len = 0, pub_len = 0, id_u_len = 0, id_s_len = 0;
    uint8_t record[OPAQUE_REGISTRATION_RECORD_LEN];
    jbyteArray result = NULL;
    memset(record, 0, sizeof(record));

    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    if (copy_bytes(env, usr_ctx, &ctx, &ctx_len) != 0) {
        return NULL;
    }
    if (copy_bytes(env, rpub, &pub, &pub_len) != 0 ||
        copy_bytes(env, username, &id_u, &id_u_len) != 0 ||
        copy_bytes(env, server_id, &id_s, &id_s_len) != 0) {
        goto done;
    }
    if (!embedded_pwd_ok(ctx, ctx_len, OPAQUE_REGISTER_USER_SEC_LEN)) {
        throw_arg(env, "usrCtx length");
        goto done;
    }
    if (exact_len(pub_len, OPAQUE_REGISTER_PUBLIC_LEN, "rpub length", env) != 0 ||
        u16_text(id_u_len, "username length", env) != 0 ||
        u16_text(id_s_len, "server id length", env) != 0) {
        goto done;
    }
    Opaque_Ids ids = {
        .idU_len = (uint16_t)id_u_len,
        .idU = id_u,
        .idS_len = (uint16_t)id_s_len,
        .idS = id_s
    };
    int rc = opaque_FinalizeRequest(ctx, pub, &ids, record, NULL);
    if (rc != 0) {
        throw_native(env, "opaque_FinalizeRequest failed");
        goto done;
    }
    result = to_array(env, record, sizeof(record));

done:
    scrub_free(ctx, ctx_len);
    sodium_memzero(pub, pub_len);
    free(pub);
    sodium_memzero(id_u, id_u_len);
    free(id_u);
    sodium_memzero(id_s, id_s_len);
    free(id_s);
    sodium_memzero(record, sizeof(record));
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeOpaqueCreateCredentialRequest(
    JNIEnv *env, jclass cls, jbyteArray password) {
    (void)cls;
    uint8_t *pwd = NULL;
    uint8_t *sec = NULL;
    uint8_t pub[OPAQUE_USER_SESSION_PUBLIC_LEN];
    size_t pwd_len = 0;
    size_t sec_len = 0;
    memset(pub, 0, sizeof(pub));

    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    if (copy_bytes(env, password, &pwd, &pwd_len) != 0) {
        return NULL;
    }
    if (u16_text(pwd_len, "password length", env) != 0) {
        scrub_free(pwd, pwd_len);
        return NULL;
    }
    sec_len = (size_t)OPAQUE_USER_SESSION_SECRET_LEN + pwd_len;
    sec = (uint8_t *)malloc(sec_len);
    if (sec == NULL) {
        scrub_free(pwd, pwd_len);
        throw_native(env, "out of memory");
        return NULL;
    }
    int rc = opaque_CreateCredentialRequest(pwd, (uint16_t)pwd_len, sec, pub);
    scrub_free(pwd, pwd_len);
    if (rc != 0) {
        scrub_free(sec, sec_len);
        sodium_memzero(pub, sizeof(pub));
        throw_native(env, "opaque_CreateCredentialRequest failed");
        return NULL;
    }
    jbyteArray sec_arr = to_array(env, sec, sec_len);
    jbyteArray pub_arr = to_array(env, pub, sizeof(pub));
    scrub_free(sec, sec_len);
    sodium_memzero(pub, sizeof(pub));
    if (sec_arr == NULL || pub_arr == NULL) {
        return NULL;
    }
    return pair_arrays(env, sec_arr, pub_arr);
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeOpaqueRecoverCredentials(
    JNIEnv *env, jclass cls,
    jbyteArray response, jbyteArray sec, jbyteArray username, jbyteArray server_id) {
    (void)cls;
    uint8_t *resp = NULL;
    uint8_t *sec_buf = NULL;
    uint8_t *id_u = NULL;
    uint8_t *id_s = NULL;
    size_t resp_len = 0, sec_len = 0, id_u_len = 0, id_s_len = 0;
    uint8_t sk[OPAQUE_SHARED_SECRETBYTES];
    uint8_t auth_u[crypto_auth_hmacsha512_BYTES];
    const uint8_t *ctx = (const uint8_t *)OPAQUE_CONTEXT;
    jobjectArray pair = NULL;
    memset(sk, 0, sizeof(sk));
    memset(auth_u, 0, sizeof(auth_u));

    if (ensure_sodium(env) != 0) {
        return NULL;
    }
    if (copy_bytes(env, response, &resp, &resp_len) != 0) {
        return NULL;
    }
    if (copy_bytes(env, sec, &sec_buf, &sec_len) != 0 ||
        copy_bytes(env, username, &id_u, &id_u_len) != 0 ||
        copy_bytes(env, server_id, &id_s, &id_s_len) != 0) {
        goto done;
    }
    if (exact_len(resp_len, OPAQUE_SERVER_SESSION_LEN, "response length", env) != 0) {
        goto done;
    }
    if (!embedded_pwd_ok(sec_buf, sec_len, OPAQUE_USER_SESSION_SECRET_LEN)) {
        throw_arg(env, "sec length");
        goto done;
    }
    if (u16_text(id_u_len, "username length", env) != 0 ||
        u16_text(id_s_len, "server id length", env) != 0) {
        goto done;
    }
    Opaque_Ids ids = {
        .idU_len = (uint16_t)id_u_len,
        .idU = id_u,
        .idS_len = (uint16_t)id_s_len,
        .idS = id_s
    };
    int rc = opaque_RecoverCredentials(
        resp, sec_buf, ctx, (uint16_t)strlen(OPAQUE_CONTEXT), &ids, sk, auth_u, NULL);
    if (rc != 0) {
        throw_native(env, "opaque_RecoverCredentials failed");
        goto done;
    }
    jbyteArray sk_arr = to_array(env, sk, sizeof(sk));
    jbyteArray auth_arr = to_array(env, auth_u, sizeof(auth_u));
    if (sk_arr != NULL && auth_arr != NULL) {
        pair = pair_arrays(env, sk_arr, auth_arr);
    }

done:
    sodium_memzero(resp, resp_len);
    free(resp);
    scrub_free(sec_buf, sec_len);
    sodium_memzero(id_u, id_u_len);
    free(id_u);
    sodium_memzero(id_s, id_s_len);
    free(id_s);
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(auth_u, sizeof(auth_u));
    return pair;
}

JNIEXPORT jboolean JNICALL
Java_net_arkfile_app_crypto_ArkfileNative_nativeEd25519VerifyDetached(
    JNIEnv *env, jclass cls,
    jbyteArray signature, jbyteArray message, jbyteArray public_key) {
    (void)cls;
    uint8_t *sig = NULL;
    uint8_t *msg = NULL;
    uint8_t *pk = NULL;
    size_t sig_len = 0, msg_len = 0, pk_len = 0;
    jboolean ok = JNI_FALSE;

    if (ensure_sodium(env) != 0) {
        return JNI_FALSE;
    }
    if (copy_bytes(env, signature, &sig, &sig_len) != 0) {
        return JNI_FALSE;
    }
    if (copy_bytes(env, message, &msg, &msg_len) != 0 ||
        copy_bytes(env, public_key, &pk, &pk_len) != 0) {
        goto done;
    }
    if (exact_len(sig_len, crypto_sign_BYTES, "signature length", env) != 0 ||
        exact_len(pk_len, crypto_sign_PUBLICKEYBYTES, "public key length", env) != 0) {
        goto done;
    }
    if (crypto_sign_verify_detached(sig, msg, msg_len, pk) == 0) {
        ok = JNI_TRUE;
    }

done:
    sodium_memzero(sig, sig_len);
    free(sig);
    sodium_memzero(msg, msg_len);
    free(msg);
    sodium_memzero(pk, pk_len);
    free(pk);
    return ok;
}
