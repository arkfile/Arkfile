#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include "fido_wrapper.h"

static void throw_state(JNIEnv *env, const char *message) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass ex = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (ex != NULL) {
        (*env)->ThrowNew(env, ex, message);
    }
}

static jbyteArray to_array(JNIEnv *env, const uint8_t *data, size_t len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr == NULL) {
        return NULL;
    }
    if (len > 0 && data != NULL) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
    }
    return arr;
}

static int copy_jbytes(JNIEnv *env, jbyteArray arr, uint8_t **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (arr == NULL) {
        return 0;
    }
    jsize n = (*env)->GetArrayLength(env, arr);
    if (n < 0) {
        return -1;
    }
    if (n == 0) {
        return 0;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)n);
    if (buf == NULL) {
        throw_state(env, "out of memory");
        return -1;
    }
    (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = (size_t)n;
    return 0;
}

static jobjectArray byte_pair(JNIEnv *env, jbyteArray first, jbyteArray second, jbyteArray third) {
    jclass array_class = (*env)->FindClass(env, "[B");
    if (array_class == NULL) {
        return NULL;
    }
    int count = third == NULL ? 2 : 3;
    jobjectArray out = (*env)->NewObjectArray(env, count, array_class, NULL);
    if (out == NULL) {
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, out, 0, first);
    (*env)->SetObjectArrayElement(env, out, 1, second);
    if (third != NULL) {
        (*env)->SetObjectArrayElement(env, out, 2, third);
    }
    return out;
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_SecurityKeyNative_nativeListDevices(JNIEnv *env, jclass cls) {
    (void)cls;
    if (wrap_fido_init() != 0) {
        throw_state(env, "libfido2 init failed");
        return NULL;
    }
    char **paths = NULL;
    size_t count = 0;
    if (wrap_fido_list_devices(&paths, &count) != 0) {
        throw_state(env, "failed to list security key devices");
        return NULL;
    }
    if (count == 0) {
        wrap_fido_free_paths(paths, count);
        throw_state(env, "no security key devices found");
        return NULL;
    }
    jclass string_class = (*env)->FindClass(env, "java/lang/String");
    jobjectArray out = (*env)->NewObjectArray(env, (jsize)count, string_class, NULL);
    if (out == NULL) {
        wrap_fido_free_paths(paths, count);
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        jstring path = (*env)->NewStringUTF(env, paths[i] != NULL ? paths[i] : "");
        (*env)->SetObjectArrayElement(env, out, (jsize)i, path);
        (*env)->DeleteLocalRef(env, path);
    }
    wrap_fido_free_paths(paths, count);
    return out;
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_SecurityKeyNative_nativeMakeCredential(
    JNIEnv *env, jclass cls,
    jstring device_path,
    jbyteArray client_data_hash,
    jstring rp_id,
    jstring rp_name,
    jbyteArray user_id,
    jstring user_name,
    jstring user_display_name,
    jint resident_key,
    jint user_verification) {
    (void)cls;
    uint8_t *hash = NULL;
    uint8_t *user = NULL;
    size_t hash_len = 0;
    size_t user_len = 0;
    const char *path = NULL;
    const char *rp = NULL;
    const char *name = NULL;
    const char *user_name_c = NULL;
    const char *display = NULL;
    wrap_fido_attestation attestation;
    jobjectArray result = NULL;
    memset(&attestation, 0, sizeof(attestation));

    if (wrap_fido_init() != 0) {
        throw_state(env, "libfido2 init failed");
        return NULL;
    }
    if (copy_jbytes(env, client_data_hash, &hash, &hash_len) != 0) {
        return NULL;
    }
    if (copy_jbytes(env, user_id, &user, &user_len) != 0) {
        free(hash);
        return NULL;
    }
    if (hash_len != 32 || user_len == 0 || device_path == NULL || rp_id == NULL) {
        free(hash);
        free(user);
        throw_state(env, "invalid make-credential parameters");
        return NULL;
    }
    path = (*env)->GetStringUTFChars(env, device_path, NULL);
    rp = (*env)->GetStringUTFChars(env, rp_id, NULL);
    user_name_c = user_name != NULL ? (*env)->GetStringUTFChars(env, user_name, NULL) : "";
    display = user_display_name != NULL ? (*env)->GetStringUTFChars(env, user_display_name, NULL) : "";
    if (rp_name != NULL) {
        name = (*env)->GetStringUTFChars(env, rp_name, NULL);
    }

    wrap_fido_make_cred_req req;
    memset(&req, 0, sizeof(req));
    req.client_data_hash = hash;
    req.client_data_hash_len = hash_len;
    req.rp_id = rp;
    req.rp_name = (name != NULL && name[0] != '\0') ? name : NULL;
    req.user_id = user;
    req.user_id_len = user_len;
    req.user_name = user_name_c;
    req.user_display_name = display;
    req.cred_type = WRAP_FIDO_CRED_ES256;
    req.resident_key = (int)resident_key;
    req.user_verification = (int)user_verification;

    if (wrap_fido_make_credential(path, &req, &attestation) != 0) {
        throw_state(env, "security key enrollment failed (touch the key when prompted)");
        goto done;
    }
    jbyteArray auth = to_array(env, attestation.auth_data, attestation.auth_data_len);
    jbyteArray cred = to_array(env, attestation.credential_id, attestation.credential_id_len);
    if (auth != NULL && cred != NULL) {
        result = byte_pair(env, auth, cred, NULL);
    }

done:
    if (path != NULL) (*env)->ReleaseStringUTFChars(env, device_path, path);
    if (rp != NULL) (*env)->ReleaseStringUTFChars(env, rp_id, rp);
    if (user_name != NULL && user_name_c != NULL) (*env)->ReleaseStringUTFChars(env, user_name, user_name_c);
    if (user_display_name != NULL && display != NULL) (*env)->ReleaseStringUTFChars(env, user_display_name, display);
    if (rp_name != NULL && name != NULL) (*env)->ReleaseStringUTFChars(env, rp_name, name);
    wrap_fido_attestation_free(&attestation);
    free(hash);
    free(user);
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_net_arkfile_app_crypto_SecurityKeyNative_nativeGetAssertion(
    JNIEnv *env, jclass cls,
    jstring device_path,
    jbyteArray client_data_hash,
    jstring rp_id,
    jobjectArray allow_ids,
    jint user_verification) {
    (void)cls;
    uint8_t *hash = NULL;
    size_t hash_len = 0;
    const char *path = NULL;
    const char *rp = NULL;
    uint8_t **ids = NULL;
    size_t *lens = NULL;
    size_t count = 0;
    wrap_fido_assertion assertion;
    jobjectArray result = NULL;
    memset(&assertion, 0, sizeof(assertion));

    if (wrap_fido_init() != 0) {
        throw_state(env, "libfido2 init failed");
        return NULL;
    }
    if (copy_jbytes(env, client_data_hash, &hash, &hash_len) != 0) {
        return NULL;
    }
    if (hash_len != 32 || device_path == NULL || rp_id == NULL) {
        free(hash);
        throw_state(env, "invalid assertion parameters");
        return NULL;
    }
    if (allow_ids != NULL) {
        count = (size_t)(*env)->GetArrayLength(env, allow_ids);
    }
    if (count > 0) {
        ids = (uint8_t **)calloc(count, sizeof(uint8_t *));
        lens = (size_t *)calloc(count, sizeof(size_t));
        if (ids == NULL || lens == NULL) {
            free(hash);
            free(ids);
            free(lens);
            throw_state(env, "out of memory");
            return NULL;
        }
        for (size_t i = 0; i < count; i++) {
            jbyteArray item = (jbyteArray)(*env)->GetObjectArrayElement(env, allow_ids, (jsize)i);
            if (copy_jbytes(env, item, &ids[i], &lens[i]) != 0 || lens[i] == 0) {
                throw_state(env, "empty allowed credential id");
                goto done;
            }
            (*env)->DeleteLocalRef(env, item);
        }
    }

    path = (*env)->GetStringUTFChars(env, device_path, NULL);
    rp = (*env)->GetStringUTFChars(env, rp_id, NULL);

    wrap_fido_assert_req req;
    memset(&req, 0, sizeof(req));
    req.client_data_hash = hash;
    req.client_data_hash_len = hash_len;
    req.rp_id = rp;
    req.allow_cred_ids = (const uint8_t *const *)ids;
    req.allow_cred_lens = lens;
    req.allow_cred_count = count;
    req.user_verification = (int)user_verification;

    if (wrap_fido_get_assertion(path, &req, &assertion) != 0) {
        throw_state(env, "security key authentication failed (touch the key when prompted)");
        goto done;
    }
    jbyteArray auth = to_array(env, assertion.auth_data, assertion.auth_data_len);
    jbyteArray sig = to_array(env, assertion.signature, assertion.signature_len);
    jbyteArray cred = to_array(env, assertion.credential_id, assertion.credential_id_len);
    if (auth != NULL && sig != NULL && cred != NULL) {
        result = byte_pair(env, auth, sig, cred);
    }

done:
    if (path != NULL) (*env)->ReleaseStringUTFChars(env, device_path, path);
    if (rp != NULL) (*env)->ReleaseStringUTFChars(env, rp_id, rp);
    wrap_fido_assertion_free(&assertion);
    if (ids != NULL) {
        for (size_t i = 0; i < count; i++) {
            free(ids[i]);
        }
    }
    free(ids);
    free(lens);
    free(hash);
    return result;
}
