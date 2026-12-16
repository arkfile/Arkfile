package net.arkfile.app.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long

data class ShareKdfParams(
    val algorithm: String,
    val memoryKiB: Int,
    val timeCost: Int,
    val parallelism: Int,
    val keyLength: Int,
)

data class ShareEnvelopePlaintext(
    val fek: String,
    val downloadToken: String,
    val filename: String,
    val sizeBytes: Long,
    val sha256: String,
    val kdf: ShareKdfParams,
)

fun validateShareKdf(params: ShareKdfParams) {
    val floor = CryptoFloors.argon2
    val algorithm = CryptoFloors.argon2.shareAlgorithm
    if (params.algorithm != algorithm) {
        throw IllegalArgumentException("Unsupported KDF algorithm: ${params.algorithm} (expected $algorithm)")
    }
    if (params.memoryKiB < floor.memoryCostKiB) {
        throw IllegalArgumentException("KDF memory parameter below system floor: ${params.memoryKiB} < ${floor.memoryCostKiB}")
    }
    if (params.timeCost < floor.timeCost) {
        throw IllegalArgumentException("KDF iterations parameter below system floor: ${params.timeCost} < ${floor.timeCost}")
    }
    if (params.parallelism < floor.parallelism) {
        throw IllegalArgumentException("KDF parallelism parameter below system floor: ${params.parallelism} < ${floor.parallelism}")
    }
    if (params.keyLength < floor.keyLength) {
        throw IllegalArgumentException("KDF derived key length below system floor: ${params.keyLength} < ${floor.keyLength}")
    }
}

private val shareJson = Json { ignoreUnknownKeys = true }

fun parseShareEnvelope(plaintext: ByteArray): ShareEnvelopePlaintext {
    val root = shareJson.parseToJsonElement(plaintext.toString(Charsets.UTF_8)).jsonObject
    val fek = root["fek"]?.jsonPrimitive?.content.orEmpty()
    val token = root["download_token"]?.jsonPrimitive?.content.orEmpty()
    if (fek.isEmpty() || token.isEmpty()) {
        throw IllegalArgumentException("invalid envelope: missing required fields")
    }
    val kdfObject = root["kdf_params"]?.jsonObject
        ?: throw IllegalArgumentException("missing KDF parameters block in share envelope")
    val kdf = ShareKdfParams(
        algorithm = kdfObject["algorithm"]?.jsonPrimitive?.content.orEmpty(),
        memoryKiB = kdfObject["m_kib"]?.jsonPrimitive?.int ?: 0,
        timeCost = kdfObject["t"]?.jsonPrimitive?.int ?: 0,
        parallelism = kdfObject["p"]?.jsonPrimitive?.int ?: 0,
        keyLength = kdfObject["dk"]?.jsonPrimitive?.int ?: 0,
    )
    validateShareKdf(kdf)
    return ShareEnvelopePlaintext(
        fek = fek,
        downloadToken = token,
        filename = root["filename"]?.jsonPrimitive?.content.orEmpty(),
        sizeBytes = root["size_bytes"]?.jsonPrimitive?.long ?: 0L,
        sha256 = root["sha256"]?.jsonPrimitive?.content.orEmpty(),
        kdf = kdf,
    )
}

fun decryptMetadataField(key: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray): ByteArray {
    return AesGcm.decrypt(key, nonce, ciphertextAndTag, aad)
}

fun decryptOwnerFek(accountKey: ByteArray, envelope: ByteArray, fileId: String): ByteArray {
    val headerLen = CryptoFloors.chunking.headerSizeBytes
    val aes = CryptoFloors.chunking.aes
    require(envelope.size == headerLen + aes.nonceSizeBytes + aes.keySizeBytes + aes.tagSizeBytes) { "owner envelope length" }
    val header = envelope.copyOfRange(0, headerLen)
    val nonce = envelope.copyOfRange(headerLen, headerLen + aes.nonceSizeBytes)
    val body = envelope.copyOfRange(headerLen + aes.nonceSizeBytes, envelope.size)
    val aad = buildFekEnvelopeAad(fileId, header)
    return AesGcm.decrypt(accountKey, nonce, body, aad)
}
