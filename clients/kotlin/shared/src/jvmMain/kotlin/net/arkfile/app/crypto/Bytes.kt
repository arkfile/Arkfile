package net.arkfile.app.crypto

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

const val MAX_PASSWORD_BYTES = 1024

fun ByteArray.scrub() {
    fill(0)
}

fun ByteArray.privateCopy(): ByteArray {
    val copy = copyOf()
    if (copy.isEmpty() || copy.all { it == 0.toByte() }) {
        copy.scrub()
        throw IllegalStateException("The account key is not available")
    }
    return copy
}

fun ByteArray.toHex(): String {
    val out = CharArray(size * 2)
    val alphabet = "0123456789abcdef"
    for (i in indices) {
        val v = this[i].toInt() and 0xff
        out[i * 2] = alphabet[v ushr 4]
        out[i * 2 + 1] = alphabet[v and 0x0f]
    }
    return String(out)
}

fun hexToBytes(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "odd hex length" }
    val out = ByteArray(hex.length / 2)
    var i = 0
    while (i < hex.length) {
        out[i / 2] = ((hex[i].digitToInt(16) shl 4) + hex[i + 1].digitToInt(16)).toByte()
        i += 2
    }
    return out
}

fun ByteArray.toBase64(): String = Base64.getEncoder().encodeToString(this)

fun base64ToBytes(value: String): ByteArray = Base64.getDecoder().decode(value)

fun String.utf8(): ByteArray = toByteArray(StandardCharsets.UTF_8)

fun sha256(vararg parts: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    for (part in parts) {
        digest.update(part)
    }
    return digest.digest()
}
