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
)

data class PasswordRules(
    val minAccountPasswordLength: Int,
    val minCustomPasswordLength: Int,
    val minSharePasswordLength: Int,
    val maxPasswordLength: Int,
    val minCharacterClassesRequired: Int,
    val specialCharacters: String,
)

data class ChunkingFloor(
    val plaintextChunkSizeBytes: Int,
    val envelopeVersion: Int,
    val headerSizeBytes: Int,
    val saltSizeBytes: Int,
    val kdfProfile: Int,
    val accountKeyType: Int,
    val customKeyType: Int,
)

object CryptoFloors {
    private val json = Json { ignoreUnknownKeys = true }

    val argon2: Argon2Params
    val passwords: PasswordRules
    val chunking: ChunkingFloor

    init {
        val argon = json.parseToJsonElement(readResource("argon2id-params.json")).jsonObject
        argon2 = Argon2Params(
            memoryCostKiB = argon.getValue("memoryCostKiB").jsonPrimitive.int,
            timeCost = argon.getValue("timeCost").jsonPrimitive.int,
            parallelism = argon.getValue("parallelism").jsonPrimitive.int,
            keyLength = argon.getValue("keyLength").jsonPrimitive.int,
        )
        val passwordsJson = json.parseToJsonElement(readResource("password-requirements.json")).jsonObject
        passwords = PasswordRules(
            minAccountPasswordLength = passwordsJson.getValue("minAccountPasswordLength").jsonPrimitive.int,
            minCustomPasswordLength = passwordsJson.getValue("minCustomPasswordLength").jsonPrimitive.int,
            minSharePasswordLength = passwordsJson.getValue("minSharePasswordLength").jsonPrimitive.int,
            maxPasswordLength = passwordsJson.getValue("maxPasswordLength").jsonPrimitive.int,
            minCharacterClassesRequired = passwordsJson.getValue("minCharacterClassesRequired").jsonPrimitive.int,
            specialCharacters = passwordsJson.getValue("specialCharacters").jsonPrimitive.content,
        )
        val chunk = json.parseToJsonElement(readResource("chunking-params.json")).jsonObject
        val envelope = chunk.getValue("envelope").jsonObject
        val keyTypes = envelope.getValue("keyTypes").jsonObject
        chunking = ChunkingFloor(
            plaintextChunkSizeBytes = chunk.getValue("plaintextChunkSizeBytes").jsonPrimitive.int,
            envelopeVersion = envelope.getValue("version").jsonPrimitive.int,
            headerSizeBytes = envelope.getValue("headerSizeBytes").jsonPrimitive.int,
            saltSizeBytes = envelope.getValue("saltSizeBytes").jsonPrimitive.int,
            kdfProfile = envelope.getValue("kdfProfile").jsonPrimitive.int,
            accountKeyType = keyTypes.getValue("account").jsonPrimitive.int,
            customKeyType = keyTypes.getValue("custom").jsonPrimitive.int,
        )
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
    if (salt.size != NativeLengths.ARGON2_SALT || params.keyLength != NativeLengths.ARGON2_OUT) {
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
