package net.arkfile.app.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

data class Argon2Params(
    val memoryCostKiB: Int,
    val timeCost: Int,
    val parallelism: Int,
    val keyLength: Int,
    val variant: String,
) {
    val shareAlgorithm: String
        get() = when (variant) {
            "Argon2id" -> "argon2id"
            else -> throw IllegalStateException("unsupported Argon2 variant: $variant (expected Argon2id)")
        }
}

data class PasswordRules(
    val minAccountPasswordLength: Int,
    val minCustomPasswordLength: Int,
    val minSharePasswordLength: Int,
    val maxPasswordLength: Int,
    val minCharacterClassesRequired: Int,
    val specialCharacters: String,
)

data class AesGcmParams(
    val nonceSizeBytes: Int,
    val tagSizeBytes: Int,
    val keySizeBytes: Int,
) {
    val overheadBytes: Int = nonceSizeBytes + tagSizeBytes
    val tagBits: Int = tagSizeBytes * 8
}

data class FileTagsParams(
    val maxTagsPerFile: Int,
    val maxTagLength: Int,
    val maxTagsPerFilterQuery: Int,
)

data class ChunkingFloor(
    val plaintextChunkSizeBytes: Int,
    val envelopeVersion: Int,
    val headerSizeBytes: Int,
    val saltSizeBytes: Int,
    val kdfProfile: Int,
    val accountKeyType: Int,
    val customKeyType: Int,
    val aes: AesGcmParams,
)

object CryptoFloors {
    private val json = Json { ignoreUnknownKeys = true }

    val argon2: Argon2Params
    val passwords: PasswordRules
    val chunking: ChunkingFloor
    val fileTags: FileTagsParams

    init {
        val argon = json.parseToJsonElement(readResource("argon2id-params.json")).jsonObject
        val variant = argon.getValue("variant").jsonPrimitive.content
        if (variant != "Argon2id") {
            throw IllegalStateException("unsupported Argon2 variant: $variant (expected Argon2id)")
        }
        argon2 = Argon2Params(
            memoryCostKiB = positive(argon.getValue("memoryCostKiB").jsonPrimitive.int, "memoryCostKiB"),
            timeCost = positive(argon.getValue("timeCost").jsonPrimitive.int, "timeCost"),
            parallelism = positive(argon.getValue("parallelism").jsonPrimitive.int, "parallelism"),
            keyLength = positive(argon.getValue("keyLength").jsonPrimitive.int, "keyLength"),
            variant = variant,
        )
        if (argon2.parallelism > 255) {
            throw IllegalStateException("argon2 parallelism does not fit a single byte")
        }
        if (argon2.keyLength != NativeLengths.ARGON2_OUT) {
            throw IllegalStateException("argon2 keyLength ${argon2.keyLength} does not match the native output length ${NativeLengths.ARGON2_OUT}")
        }
        val passwordsJson = json.parseToJsonElement(readResource("password-requirements.json")).jsonObject
        passwords = PasswordRules(
            minAccountPasswordLength = positive(passwordsJson.getValue("minAccountPasswordLength").jsonPrimitive.int, "minAccountPasswordLength"),
            minCustomPasswordLength = positive(passwordsJson.getValue("minCustomPasswordLength").jsonPrimitive.int, "minCustomPasswordLength"),
            minSharePasswordLength = positive(passwordsJson.getValue("minSharePasswordLength").jsonPrimitive.int, "minSharePasswordLength"),
            maxPasswordLength = positive(passwordsJson.getValue("maxPasswordLength").jsonPrimitive.int, "maxPasswordLength"),
            minCharacterClassesRequired = positive(passwordsJson.getValue("minCharacterClassesRequired").jsonPrimitive.int, "minCharacterClassesRequired"),
            specialCharacters = passwordsJson.getValue("specialCharacters").jsonPrimitive.content,
        )
        if (passwords.specialCharacters.isEmpty()) {
            throw IllegalStateException("password specialCharacters is empty")
        }
        if (passwords.maxPasswordLength < passwords.minAccountPasswordLength ||
            passwords.maxPasswordLength < passwords.minCustomPasswordLength ||
            passwords.maxPasswordLength < passwords.minSharePasswordLength
        ) {
            throw IllegalStateException("maxPasswordLength is below a minimum length")
        }
        if (passwords.minCharacterClassesRequired > 4) {
            throw IllegalStateException("minCharacterClassesRequired is above the four character classes")
        }
        val chunk = json.parseToJsonElement(readResource("chunking-params.json")).jsonObject
        val envelope = chunk.getValue("envelope").jsonObject
        val keyTypes = envelope.getValue("keyTypes").jsonObject
        val aesJson = chunk.getValue("aesGcm").jsonObject
        val aes = AesGcmParams(
            nonceSizeBytes = positive(aesJson.getValue("nonceSizeBytes").jsonPrimitive.int, "nonceSizeBytes"),
            tagSizeBytes = positive(aesJson.getValue("tagSizeBytes").jsonPrimitive.int, "tagSizeBytes"),
            keySizeBytes = positive(aesJson.getValue("keySizeBytes").jsonPrimitive.int, "keySizeBytes"),
        )
        chunking = ChunkingFloor(
            plaintextChunkSizeBytes = positive(chunk.getValue("plaintextChunkSizeBytes").jsonPrimitive.int, "plaintextChunkSizeBytes"),
            envelopeVersion = byteSized(envelope.getValue("version").jsonPrimitive.int, "envelope version"),
            headerSizeBytes = positive(envelope.getValue("headerSizeBytes").jsonPrimitive.int, "headerSizeBytes"),
            saltSizeBytes = positive(envelope.getValue("saltSizeBytes").jsonPrimitive.int, "saltSizeBytes"),
            kdfProfile = byteSized(envelope.getValue("kdfProfile").jsonPrimitive.int, "kdfProfile"),
            accountKeyType = byteSized(keyTypes.getValue("account").jsonPrimitive.int, "account key type"),
            customKeyType = byteSized(keyTypes.getValue("custom").jsonPrimitive.int, "custom key type"),
            aes = aes,
        )
        if (chunking.saltSizeBytes != NativeLengths.ARGON2_SALT) {
            throw IllegalStateException("saltSizeBytes ${chunking.saltSizeBytes} does not match the native Argon2 salt length ${NativeLengths.ARGON2_SALT}")
        }
        if (chunking.aes.keySizeBytes != argon2.keyLength) {
            throw IllegalStateException("AES key size does not match the Argon2 key length")
        }
        if (chunking.headerSizeBytes != OWNER_ENVELOPE_PREFIX_BYTES + chunking.saltSizeBytes) {
            throw IllegalStateException("envelope header size does not fit the version, key type, KDF profile, and salt")
        }
        if (chunking.accountKeyType == chunking.customKeyType) {
            throw IllegalStateException("account and custom key types are the same")
        }
        val tags = json.parseToJsonElement(readResource("file-tags-params.json")).jsonObject
        fileTags = FileTagsParams(
            maxTagsPerFile = positive(tags.getValue("maxTagsPerFile").jsonPrimitive.int, "maxTagsPerFile"),
            maxTagLength = positive(tags.getValue("maxTagLength").jsonPrimitive.int, "maxTagLength"),
            maxTagsPerFilterQuery = positive(tags.getValue("maxTagsPerFilterQuery").jsonPrimitive.int, "maxTagsPerFilterQuery"),
        )
    }

    private fun positive(value: Int, name: String): Int {
        if (value <= 0) {
            throw IllegalStateException("$name must be positive")
        }
        return value
    }

    private fun byteSized(value: Int, name: String): Int {
        if (value !in 0..255) {
            throw IllegalStateException("$name does not fit a single byte")
        }
        return value
    }

    fun resolveArgon2(server: Argon2Params?): Argon2Params {
        if (server == null) {
            return argon2
        }
        return Argon2Params(
            memoryCostKiB = maxOf(server.memoryCostKiB, argon2.memoryCostKiB),
            timeCost = maxOf(server.timeCost, argon2.timeCost),
            parallelism = maxOf(server.parallelism, argon2.parallelism),
            keyLength = maxOf(server.keyLength, argon2.keyLength),
            variant = argon2.variant,
        )
    }

    fun resolveSpecialCharacters(server: String?): String {
        if (server.isNullOrEmpty()) {
            return passwords.specialCharacters
        }
        for (ch in server) {
            if (!passwords.specialCharacters.contains(ch)) {
                return passwords.specialCharacters
            }
        }
        return server
    }

    private fun readResource(name: String): String {
        val stream = CryptoFloors::class.java.getResourceAsStream("/$name")
            ?: throw IllegalStateException("Missing embedded crypto parameter file $name")
        return stream.bufferedReader().use { it.readText() }
    }
}

fun deriveContextSalt(publicSalt: ByteArray, context: String): ByteArray {
    require(publicSalt.size == CryptoFloors.chunking.saltSizeBytes) { "public salt length" }
    require(context == "account" || context == "custom") { "password context" }
    return sha256(
        "arkfile-owner-kdf-v1".utf8(),
        byteArrayOf(0),
        context.utf8(),
        byteArrayOf(0),
        publicSalt,
    )
}

fun deriveArgon2id(password: ByteArray, salt: ByteArray, params: Argon2Params = CryptoFloors.argon2): ByteArray {
    if (password.isEmpty() || password.size > MAX_PASSWORD_BYTES) {
        throw IllegalArgumentException("password length")
    }
    if (salt.size != CryptoFloors.chunking.saltSizeBytes || params.keyLength != CryptoFloors.argon2.keyLength || params.variant != CryptoFloors.argon2.variant) {
        throw IllegalArgumentException("argon2 parameter length")
    }
    return ArkfileNative.argon2idHashRaw(
        password,
        salt,
        params.timeCost,
        params.memoryCostKiB,
        params.parallelism,
        params.keyLength,
    )
}

fun deriveAccountKey(password: ByteArray, publicSalt: ByteArray): ByteArray {
    val salt = deriveContextSalt(publicSalt, "account")
    return try {
        deriveArgon2id(password, salt)
    } finally {
        salt.scrub()
    }
}

fun deriveCustomKey(password: ByteArray, publicSalt: ByteArray): ByteArray {
    val salt = deriveContextSalt(publicSalt, "custom")
    return try {
        deriveArgon2id(password, salt)
    } finally {
        salt.scrub()
    }
}

fun deriveShareKey(password: ByteArray, salt: ByteArray): ByteArray {
    return deriveArgon2id(password, salt)
}
