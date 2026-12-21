package net.arkfile.app.crypto

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

object DesktopSecurityKeys : SecurityKeyCeremony {
    override fun register(options: JsonObject, origin: String): JsonObject {
        val challenge = options.webAuthnText("challenge")
        val rp = options["rp"]?.jsonObject
        val user = options["user"]?.jsonObject
        val rpId = rp?.webAuthnText("id").orEmpty()
        if (challenge.isEmpty() || rpId.isEmpty() || user == null) {
            throw IllegalArgumentException("registration options missing required fields")
        }
        var userId = user.webAuthnText("id").orEmpty().utf8()
        if (userId.isEmpty()) {
            userId = user.webAuthnText("name").orEmpty().utf8()
        }
        if (userId.isEmpty()) {
            throw IllegalArgumentException("registration options missing user id")
        }
        val clientData = webAuthnClientData("webauthn.create", challenge, origin)
        val hash = webAuthnSha256(clientData)
        val device = SecurityKeyNative.listDevices().first()
        val display = user.webAuthnText("displayName").orEmpty().ifEmpty { user.webAuthnText("name").orEmpty() }
        val made = SecurityKeyNative.makeCredential(
            device,
            hash,
            rpId,
            rp?.webAuthnText("name").orEmpty(),
            userId,
            user.webAuthnText("name").orEmpty(),
            display,
            residentKeyOption(options),
            userVerificationOption(selectionUv(options)),
        )
        val credId = made[1]
        val attestation = webAuthnNoneAttestation(made[0])
        return buildJsonObject {
            put("id", JsonPrimitive(credId.toUrlBase64()))
            put("rawId", JsonPrimitive(credId.toUrlBase64()))
            put("type", JsonPrimitive("public-key"))
            put("response", buildJsonObject {
                put("clientDataJSON", JsonPrimitive(clientData.toUrlBase64()))
                put("attestationObject", JsonPrimitive(attestation.toUrlBase64()))
            })
        }
    }

    override fun authenticate(options: JsonObject, origin: String): JsonObject {
        val challenge = options.webAuthnText("challenge")
        val rpId = options.webAuthnText("rpId")
        if (challenge.isEmpty() || rpId.isEmpty()) {
            throw IllegalArgumentException("authentication options missing required fields")
        }
        val clientData = webAuthnClientData("webauthn.get", challenge, origin)
        val hash = webAuthnSha256(clientData)
        val allow = options["allowCredentials"]?.jsonArray ?: JsonArray(emptyList())
        val ids = ArrayList<ByteArray>()
        for (item in allow) {
            val obj = item.jsonObject
            val type = obj.webAuthnText("type").orEmpty()
            if (type.isNotEmpty() && type != "public-key") {
                continue
            }
            ids += decodeUrlBase64(obj.webAuthnText("id").orEmpty())
        }
        val device = SecurityKeyNative.listDevices().first()
        val assertion = SecurityKeyNative.getAssertion(
            device,
            hash,
            rpId,
            ids.toTypedArray(),
            userVerificationOption(options.webAuthnText("userVerification").orEmpty()),
        )
        val credId = assertion[2]
        return buildJsonObject {
            put("id", JsonPrimitive(credId.toUrlBase64()))
            put("rawId", JsonPrimitive(credId.toUrlBase64()))
            put("type", JsonPrimitive("public-key"))
            put("response", buildJsonObject {
                put("clientDataJSON", JsonPrimitive(clientData.toUrlBase64()))
                put("authenticatorData", JsonPrimitive(assertion[0].toUrlBase64()))
                put("signature", JsonPrimitive(assertion[1].toUrlBase64()))
            })
        }
    }
}

private fun selectionUv(options: JsonObject): String {
    val selection = options["authenticatorSelection"]?.jsonObject ?: return "discouraged"
    return selection.webAuthnText("userVerification").orEmpty().ifEmpty { "discouraged" }
}

private fun residentKeyOption(options: JsonObject): Int {
    val selection = options["authenticatorSelection"]?.jsonObject ?: return SecurityKeyNative.OPT_FALSE
    val resident = selection.webAuthnText("residentKey").orEmpty()
    if (resident == "required" || resident == "preferred") {
        return SecurityKeyNative.OPT_TRUE
    }
    val required = selection["requireResidentKey"]?.jsonPrimitive?.content
    if (required == "true") {
        return SecurityKeyNative.OPT_TRUE
    }
    return SecurityKeyNative.OPT_FALSE
}

private fun userVerificationOption(value: String): Int {
    return if (value.trim().equals("required", ignoreCase = true)) {
        SecurityKeyNative.OPT_TRUE
    } else {
        SecurityKeyNative.OPT_FALSE
    }
}
