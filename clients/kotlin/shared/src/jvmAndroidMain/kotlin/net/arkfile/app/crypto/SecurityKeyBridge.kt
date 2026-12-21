package net.arkfile.app.crypto

import kotlinx.serialization.json.JsonObject

interface SecurityKeyCeremony {
    fun register(options: JsonObject, origin: String): JsonObject
    fun authenticate(options: JsonObject, origin: String): JsonObject
}

object SecurityKeys {
    @Volatile
    var ceremony: SecurityKeyCeremony? = null

    fun available(): Boolean = ceremony != null

    fun register(options: JsonObject, origin: String): JsonObject {
        val active = ceremony ?: throw IllegalStateException(
            "This device cannot use a security key. Sign in with a backup code, or add an authenticator app.",
        )
        return active.register(options, origin)
    }

    fun authenticate(options: JsonObject, origin: String): JsonObject {
        val active = ceremony ?: throw IllegalStateException(
            "This device cannot use a security key. Sign in with a backup code, or add an authenticator app.",
        )
        return active.authenticate(options, origin)
    }
}
