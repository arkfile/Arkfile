package net.arkfile.app

import java.io.File
import java.security.MessageDigest
import java.util.Base64
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.encryptChunk
import net.arkfile.app.crypto.encryptMetadataField
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.toHex
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.wrapFek

internal const val INTEROP_FILE_ID = "00112233-4455-6677-8899-aabbccddeeff"
internal const val INTEROP_OWNER = "Vector.User-2026"
internal const val INTEROP_PASSWORD = "ArkfileVectorPassword-2026!"
internal const val INTEROP_SALT_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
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
        file.writeBytes(header + jsonBytes + chunk)
    } finally {
        account.fill(0)
        fek.fill(0)
    }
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
