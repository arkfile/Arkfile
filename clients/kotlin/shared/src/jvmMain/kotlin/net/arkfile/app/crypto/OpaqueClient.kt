package net.arkfile.app.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

fun embeddedPasswordLength(blob: ByteArray, headerLen: Int): Int {
    if (blob.size < headerLen || headerLen < 2) {
        return -1
    }
    val view = ByteBuffer.wrap(blob, headerLen - 2, 2).order(ByteOrder.nativeOrder())
    return view.short.toInt() and 0xffff
}

fun validateEmbeddedPasswordBlob(blob: ByteArray, headerLen: Int) {
    val embedded = embeddedPasswordLength(blob, headerLen)
    if (embedded <= 0 || blob.size != headerLen + embedded) {
        throw IllegalArgumentException("embedded password length")
    }
}

class OpaqueSession(
    val serverId: String,
) {
    fun registrationRequest(password: ByteArray): Pair<ByteArray, ByteArray> {
        val pair = ArkfileNative.opaqueCreateRegistrationRequest(password)
        return pair[0] to pair[1]
    }

    fun finalizeRegistration(usrCtx: ByteArray, serverResponse: ByteArray, username: String): ByteArray {
        validateEmbeddedPasswordBlob(usrCtx, NativeLengths.REGISTER_USER_SEC)
        try {
            return ArkfileNative.opaqueFinalizeRegistration(
                usrCtx,
                serverResponse,
                username.toByteArray(StandardCharsets.UTF_8),
                serverId.toByteArray(StandardCharsets.UTF_8),
            )
        } finally {
            usrCtx.scrub()
        }
    }

    fun credentialRequest(password: ByteArray): Pair<ByteArray, ByteArray> {
        val pair = ArkfileNative.opaqueCreateCredentialRequest(password)
        return pair[0] to pair[1]
    }

    fun recoverCredentials(sec: ByteArray, serverResponse: ByteArray, username: String): ByteArray {
        validateEmbeddedPasswordBlob(sec, NativeLengths.USER_SESSION_SECRET)
        val pair = try {
            ArkfileNative.opaqueRecoverCredentials(
                serverResponse,
                sec,
                username.toByteArray(StandardCharsets.UTF_8),
                serverId.toByteArray(StandardCharsets.UTF_8),
            )
        } finally {
            sec.scrub()
        }
        pair[0].scrub()
        return pair[1]
    }
}
