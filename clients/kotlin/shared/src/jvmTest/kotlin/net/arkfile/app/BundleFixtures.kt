package net.arkfile.app

import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Base64
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_PASSWORD_HINT
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.AAD_FIELD_TAGS
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.chunkCountFor
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.deriveCustomKey
import net.arkfile.app.crypto.encryptChunk
import net.arkfile.app.crypto.encryptMetadataField
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.toHex
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.wrapFek

internal const val INTEROP_FILE_ID = "00112233-4455-6677-8899-aabbccddeeff"
internal const val INTEROP_CUSTOM_FILE_ID = "11223344-5566-4777-8888-99aabbccddee"
internal const val INTEROP_OWNER = "Vector.User-2026"
internal const val INTEROP_PASSWORD = "ArkfileVectorPassword-2026!"
internal const val INTEROP_CUSTOM_PASSWORD = "ArkfileCustomInterop-2026!"
internal const val INTEROP_SALT_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
internal const val INTEROP_CUSTOM_SALT_HEX = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
internal const val INTEROP_FEK_HEX = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"

internal fun writeInteropBundle(file: File, plaintext: ByteArray, filename: String = "interop.bin") {
    val password = INTEROP_PASSWORD.utf8()
    val salt = hexToBytes(INTEROP_SALT_HEX)
    val account = deriveAccountKey(password, salt)
    password.fill(0)
    val fek = hexToBytes(INTEROP_FEK_HEX)
    try {
        val wrapped = wrapFek(fek, account, salt, "account", INTEROP_FILE_ID)
        val digest = MessageDigest.getInstance("SHA-256").digest(plaintext).toHex()
        val filenameField = encryptMetadataField(filename, account, INTEROP_FILE_ID, AAD_FIELD_FILENAME, INTEROP_OWNER)
        val shaField = encryptMetadataField(digest, account, INTEROP_FILE_ID, AAD_FIELD_SHA256, INTEROP_OWNER)
        val chunk = encryptChunk(plaintext, fek, INTEROP_FILE_ID, 0, 1)
        val json = buildString {
            append("""{"version":2,"file_id":"$INTEROP_FILE_ID","owner_username":"$INTEROP_OWNER","password_type":"account",""")
            append(""""account_kdf_salt":"${Base64.getEncoder().encodeToString(salt)}","account_kdf_profile":1,""")
            append(""""encrypted_fek":"$wrapped",""")
            append(""""encrypted_filename":"${filenameField.first}","filename_nonce":"${filenameField.second}",""")
            append(""""encrypted_sha256sum":"${shaField.first}","sha256sum_nonce":"${shaField.second}",""")
            append(""""size_bytes":${chunk.size},"chunk_count":1,"chunk_size_bytes":${CryptoFloors.chunking.plaintextChunkSizeBytes},""")
            append(""""envelope_version":2}""")
        }
        writeRawBundle(file, json, chunk)
    } finally {
        account.fill(0)
        fek.fill(0)
    }
}

internal fun writeCustomMultiChunkInteropBundle(
    file: File,
    plaintext: ByteArray,
    filename: String = "custom-multi.bin",
    tags: String = "kotlin,interop-v2",
    hint: String = "vector-custom-hint",
    chunkSize: Int = 16,
    paddingBytes: Int = 64,
) {
    val accountPassword = INTEROP_PASSWORD.utf8()
    val customPassword = INTEROP_CUSTOM_PASSWORD.utf8()
    val accountSalt = hexToBytes(INTEROP_SALT_HEX)
    val customSalt = hexToBytes(INTEROP_CUSTOM_SALT_HEX)
    val account = deriveAccountKey(accountPassword, accountSalt)
    val custom = deriveCustomKey(customPassword, customSalt)
    accountPassword.fill(0)
    customPassword.fill(0)
    val fek = hexToBytes(INTEROP_FEK_HEX)
    try {
        val wrapped = wrapFek(fek, custom, customSalt, "custom", INTEROP_CUSTOM_FILE_ID)
        val digest = MessageDigest.getInstance("SHA-256").digest(plaintext).toHex()
        val filenameField = encryptMetadataField(filename, account, INTEROP_CUSTOM_FILE_ID, AAD_FIELD_FILENAME, INTEROP_OWNER)
        val shaField = encryptMetadataField(digest, account, INTEROP_CUSTOM_FILE_ID, AAD_FIELD_SHA256, INTEROP_OWNER)
        val tagsField = encryptMetadataField(tags, account, INTEROP_CUSTOM_FILE_ID, AAD_FIELD_TAGS, INTEROP_OWNER)
        val hintField = encryptMetadataField(hint, account, INTEROP_CUSTOM_FILE_ID, AAD_FIELD_PASSWORD_HINT, INTEROP_OWNER)

        val totalChunks = chunkCountFor(plaintext.size.toLong(), chunkSize.toLong())
        val payload = ByteArrayOutputStream()
        var offset = 0
        for (idx in 0L until totalChunks) {
            val end = minOf(offset + chunkSize, plaintext.size)
            val enc = encryptChunk(plaintext.copyOfRange(offset, end), fek, INTEROP_CUSTOM_FILE_ID, idx, totalChunks)
            payload.write(enc)
            offset = end
        }
        val sizeBytes = payload.size()
        payload.write(ByteArray(paddingBytes))
        val paddedSize = payload.size()

        val json = buildString {
            append("""{"version":2,"file_id":"$INTEROP_CUSTOM_FILE_ID","owner_username":"$INTEROP_OWNER","password_type":"custom",""")
            append(""""account_kdf_salt":"${Base64.getEncoder().encodeToString(accountSalt)}","account_kdf_profile":1,""")
            append(""""encrypted_fek":"$wrapped",""")
            append(""""encrypted_filename":"${filenameField.first}","filename_nonce":"${filenameField.second}",""")
            append(""""encrypted_sha256sum":"${shaField.first}","sha256sum_nonce":"${shaField.second}",""")
            append(""""encrypted_tags":"${tagsField.first}","tags_nonce":"${tagsField.second}",""")
            append(""""encrypted_password_hint":"${hintField.first}","password_hint_nonce":"${hintField.second}",""")
            append(""""size_bytes":$sizeBytes,"padded_size":$paddedSize,"chunk_count":$totalChunks,"chunk_size_bytes":$chunkSize,""")
            append(""""envelope_version":2}""")
        }
        writeRawBundle(file, json, payload.toByteArray())
    } finally {
        account.fill(0)
        custom.fill(0)
        fek.fill(0)
    }
}

private fun writeRawBundle(file: File, json: String, payload: ByteArray) {
    val jsonBytes = json.toByteArray(Charsets.UTF_8)
    val header = ByteArray(10)
    header[0] = 'A'.code.toByte()
    header[1] = 'R'.code.toByte()
    header[2] = 'K'.code.toByte()
    header[3] = 'B'.code.toByte()
    header[4] = 0
    header[5] = 2
    val length = jsonBytes.size
    header[6] = (length shr 24).toByte()
    header[7] = (length shr 16).toByte()
    header[8] = (length shr 8).toByte()
    header[9] = length.toByte()
    file.writeBytes(header + jsonBytes + payload)
}

internal fun sampleBundleJson(json: String): ByteArray {
    val jsonBytes = json.toByteArray(Charsets.UTF_8)
    val header = ByteArray(10)
    header[0] = 'A'.code.toByte()
    header[1] = 'R'.code.toByte()
    header[2] = 'K'.code.toByte()
    header[3] = 'B'.code.toByte()
    header[5] = 2
    val length = jsonBytes.size
    header[6] = (length shr 24).toByte()
    header[7] = (length shr 16).toByte()
    header[8] = (length shr 8).toByte()
    header[9] = length.toByte()
    return header + jsonBytes + ByteArray(32)
}
