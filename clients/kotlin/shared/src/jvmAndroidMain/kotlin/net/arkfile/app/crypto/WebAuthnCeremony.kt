package net.arkfile.app.crypto

import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

fun webAuthnOrigin(serverUrl: String): String = serverUrl.trim().trimEnd('/')

fun webAuthnClientData(type: String, challenge: String, origin: String): ByteArray {
    fun escape(value: String): String = value.replace("\\", "\\\\").replace("\"", "\\\"")
    val json = "{\"challenge\":\"${escape(challenge)}\",\"origin\":\"${escape(origin)}\",\"type\":\"${escape(type)}\"}"
    return json.utf8()
}

fun webAuthnNoneAttestation(authData: ByteArray): ByteArray {
    val out = ArrayList<Byte>(authData.size + 64)
    out += 0xa3.toByte()
    cborText(out, "fmt")
    cborText(out, "none")
    cborText(out, "attStmt")
    out += 0xa0.toByte()
    cborText(out, "authData")
    cborBytes(out, authData)
    return out.toByteArray()
}

fun webAuthnLabelError(label: String): String? {
    val trimmed = label.trim()
    if (trimmed.isEmpty()) {
        return null
    }
    if (trimmed.length > 64) {
        return "Label must be at most 64 characters."
    }
    for (ch in trimmed) {
        val code = ch.code
        if (code < 0x20 || code > 0x7e) {
            return "Label must use ASCII printable characters only."
        }
    }
    return null
}

fun registerSecurityKey(options: JsonObject, origin: String): JsonObject {
    return SecurityKeys.register(options, origin)
}

fun authenticateSecurityKey(options: JsonObject, origin: String): JsonObject {
    return SecurityKeys.authenticate(options, origin)
}

internal fun webAuthnSha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

internal fun JsonObject.webAuthnText(name: String): String {
    val value = this[name] ?: return ""
    val primitive = value as? JsonPrimitive ?: return ""
    return primitive.content
}

internal fun ByteArray.toUrlBase64(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)

internal fun decodeUrlBase64(value: String): ByteArray {
    val pad = when (value.length % 4) {
        2 -> "$value=="
        3 -> "$value="
        else -> value
    }
    return Base64.getUrlDecoder().decode(pad)
}

private fun cborText(out: MutableList<Byte>, text: String) {
    val bytes = text.utf8()
    out += (0x60 + bytes.size).toByte()
    for (b in bytes) {
        out += b
    }
}

private fun cborBytes(out: MutableList<Byte>, data: ByteArray) {
    when {
        data.size < 24 -> out += (0x40 + data.size).toByte()
        data.size < 256 -> {
            out += 0x58
            out += data.size.toByte()
        }
        else -> {
            out += 0x59
            out += (data.size shr 8).toByte()
            out += data.size.toByte()
        }
    }
    for (b in data) {
        out += b
    }
}
