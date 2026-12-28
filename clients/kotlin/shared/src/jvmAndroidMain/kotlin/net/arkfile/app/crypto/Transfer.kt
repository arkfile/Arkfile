package net.arkfile.app.crypto

import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID

const val OWNER_ENVELOPE_PREFIX_BYTES = 3

fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun newFileId(): String = UUID.randomUUID().toString()

fun chunkCountFor(plaintextSize: Long, chunkSize: Long): Long {
    if (plaintextSize <= 0L) {
        return 1L
    }
    return (plaintextSize + chunkSize - 1L) / chunkSize
}

fun totalEncryptedSize(plaintextSize: Long, chunkSize: Long = ActiveCrypto.chunkBytes.toLong()): Long {
    val overhead = CryptoFloors.chunking.aes.overheadBytes.toLong()
    if (plaintextSize <= 0L) {
        return overhead
    }
    val full = plaintextSize / chunkSize
    val last = plaintextSize % chunkSize
    return if (last == 0L) {
        full * (chunkSize + overhead)
    } else {
        full * (chunkSize + overhead) + last + overhead
    }
}

fun plaintextLength(sizeBytes: Long, chunkCount: Long): Long {
    val plain = sizeBytes - CryptoFloors.chunking.aes.overheadBytes.toLong() * chunkCount
    return if (plain < 0L) 0L else plain
}

fun ownerEnvelopeHeader(passwordType: String, salt: ByteArray): ByteArray {
    require(salt.size == CryptoFloors.chunking.saltSizeBytes) { "public salt length" }
    val keyType = when (passwordType) {
        "account" -> CryptoFloors.chunking.accountKeyType
        "custom" -> CryptoFloors.chunking.customKeyType
        else -> throw IllegalArgumentException("password type")
    }
    val header = ByteArray(CryptoFloors.chunking.headerSizeBytes)
    header[0] = CryptoFloors.chunking.envelopeVersion.toByte()
    header[1] = keyType.toByte()
    header[2] = CryptoFloors.chunking.kdfProfile.toByte()
    salt.copyInto(header, destinationOffset = OWNER_ENVELOPE_PREFIX_BYTES)
    return header
}

fun passwordTypeOfHeader(header: ByteArray): String {
    require(header.size >= OWNER_ENVELOPE_PREFIX_BYTES) { "envelope header" }
    return when (header[1].toInt() and 0xff) {
        CryptoFloors.chunking.accountKeyType -> "account"
        CryptoFloors.chunking.customKeyType -> "custom"
        else -> throw IllegalArgumentException("unsupported FEK envelope key type")
    }
}

fun saltOfHeader(header: ByteArray): ByteArray {
    val saltSize = CryptoFloors.chunking.saltSizeBytes
    require(header.size >= OWNER_ENVELOPE_PREFIX_BYTES + saltSize) { "envelope header" }
    return header.copyOfRange(OWNER_ENVELOPE_PREFIX_BYTES, OWNER_ENVELOPE_PREFIX_BYTES + saltSize)
}

fun wrapFek(fek: ByteArray, kek: ByteArray, salt: ByteArray, passwordType: String, fileId: String): String {
    val header = ownerEnvelopeHeader(passwordType, salt)
    val aad = buildFekEnvelopeAad(fileId, header)
    val encrypted = AesGcm.encryptPrefixed(kek, fek, aad)
    return (header + encrypted).toBase64()
}

fun encryptMetadataField(plaintext: String, key: ByteArray, fileId: String, field: String, owner: String): Pair<String, String> {
    val aad = buildMetadataFieldAad(fileId, field, owner)
    val blob = AesGcm.encryptPrefixed(key, plaintext.utf8(), aad)
    val nonceSize = CryptoFloors.chunking.aes.nonceSizeBytes
    val nonce = blob.copyOfRange(0, nonceSize)
    val body = blob.copyOfRange(nonceSize, blob.size)
    return body.toBase64() to nonce.toBase64()
}

fun encryptChunk(plaintext: ByteArray, fek: ByteArray, fileId: String, chunkIndex: Long, totalChunks: Long): ByteArray {
    return encryptChunk(plaintext, 0, plaintext.size, fek, fileId, chunkIndex, totalChunks)
}

fun encryptChunk(
    plaintext: ByteArray,
    offset: Int,
    length: Int,
    fek: ByteArray,
    fileId: String,
    chunkIndex: Long,
    totalChunks: Long,
): ByteArray {
    return AesGcm.encryptPrefixed(fek, plaintext, offset, length, buildChunkAad(fileId, chunkIndex, totalChunks))
}

fun decryptChunk(ciphertext: ByteArray, fek: ByteArray, fileId: String, chunkIndex: Long, totalChunks: Long): ByteArray {
    return decryptChunk(ciphertext, ciphertext.size, fek, fileId, chunkIndex, totalChunks)
}

fun decryptChunk(
    ciphertext: ByteArray,
    length: Int,
    fek: ByteArray,
    fileId: String,
    chunkIndex: Long,
    totalChunks: Long,
): ByteArray {
    return AesGcm.decryptPrefixed(fek, ciphertext, length, buildChunkAad(fileId, chunkIndex, totalChunks))
}

fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

fun newShareId(): String {
    val raw = ByteArray(32)
    val random = SecureRandom()
    while (true) {
        random.nextBytes(raw)
        val id = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        if (id[0] != '-' && id[0] != '_') {
            return id
        }
    }
}

fun hashDownloadToken(tokenBase64: String): String {
    val raw = base64ToBytes(tokenBase64)
    return try {
        sha256Hex(raw).let { hex ->
            java.util.Base64.getEncoder().encodeToString(hexToBytes(hex))
        }
    } finally {
        raw.scrub()
    }
}

fun safeBasename(name: String): String {
    val leaf = name.substringAfterLast('/').substringAfterLast('\\').trim()
    val cleaned = buildString {
        var used = 0
        var index = 0
        while (index < leaf.length && used < 200) {
            val code = leaf.codePointAt(index)
            val count = Character.charCount(code)
            index += count
            val chars = String(Character.toChars(code))
            if (code <= 31 || code == 127 || chars == "/" || chars == "\\") {
                continue
            }
            val next = chars.utf8().size
            if (used + next > 200) {
                break
            }
            append(chars)
            used += next
        }
    }.trim().trim('.')
    return cleaned.ifBlank { "download" }
}

fun reserveDownloadName(directory: File, filename: String): File {
    val safe = safeBasename(filename)
    val dot = safe.lastIndexOf('.')
    val stem = if (dot > 0) safe.substring(0, dot) else safe
    val ext = if (dot > 0) safe.substring(dot) else ""
    val taken = directory.listFiles()?.map { it.name.lowercase() }?.toHashSet() ?: hashSetOf()
    var candidate = safe
    var suffix = 2
    while (candidate.lowercase() in taken && suffix < 1000) {
        candidate = "$stem-$suffix$ext"
        suffix += 1
    }
    return File(directory, candidate)
}

inline fun <T> File.streamUnlessFailed(block: (java.io.OutputStream) -> T): T {
    var ok = false
    try {
        val value = outputStream().use { block(it) }
        ok = true
        return value
    } finally {
        if (!ok && exists()) {
            delete()
        }
    }
}
