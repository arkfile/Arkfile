package net.arkfile.app.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

fun putLenPrefixed(out: ByteBuffer, text: String) {
    val bytes = text.toByteArray(StandardCharsets.UTF_8)
    out.putInt(bytes.size)
    out.put(bytes)
}

fun buildChunkAad(fileId: String, chunkIndex: Long, totalChunks: Long): ByteArray {
    val fileBytes = fileId.toByteArray(StandardCharsets.UTF_8)
    val buf = ByteBuffer.allocate(4 + fileBytes.size + 8 + 8).order(ByteOrder.BIG_ENDIAN)
    buf.putInt(fileBytes.size)
    buf.put(fileBytes)
    buf.putLong(chunkIndex)
    buf.putLong(totalChunks)
    return buf.array()
}

fun buildFekEnvelopeAad(fileId: String, envelopeHeader: ByteArray): ByteArray {
    val fileBytes = fileId.toByteArray(StandardCharsets.UTF_8)
    val buf = ByteBuffer.allocate(4 + fileBytes.size + envelopeHeader.size).order(ByteOrder.BIG_ENDIAN)
    buf.putInt(fileBytes.size)
    buf.put(fileBytes)
    buf.put(envelopeHeader)
    return buf.array()
}

fun buildMetadataFieldAad(fileId: String, fieldName: String, ownerUsername: String): ByteArray {
    val fileBytes = fileId.toByteArray(StandardCharsets.UTF_8)
    val fieldBytes = fieldName.toByteArray(StandardCharsets.UTF_8)
    val userBytes = ownerUsername.toByteArray(StandardCharsets.UTF_8)
    val buf = ByteBuffer.allocate(4 + fileBytes.size + 4 + fieldBytes.size + 4 + userBytes.size)
        .order(ByteOrder.BIG_ENDIAN)
    buf.putInt(fileBytes.size)
    buf.put(fileBytes)
    buf.putInt(fieldBytes.size)
    buf.put(fieldBytes)
    buf.putInt(userBytes.size)
    buf.put(userBytes)
    return buf.array()
}

const val AAD_FIELD_FILENAME = "encrypted_filename"
const val AAD_FIELD_SHA256 = "encrypted_sha256sum"
const val AAD_FIELD_PASSWORD_HINT = "encrypted_password_hint"
const val AAD_FIELD_TAGS = "encrypted_tags"

fun shareEnvelopeAad(shareId: String, fileId: String): ByteArray {
    return (shareId + fileId).toByteArray(StandardCharsets.UTF_8)
}
