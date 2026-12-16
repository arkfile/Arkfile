package net.arkfile.app.crypto

import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

fun webAuthnOrigin(serverUrl: String): String = serverUrl.trim().trimEnd('/')

fun webAuthnClientData(type: String, challenge: String, origin: String): ByteArray {
    fun escape(value: String): String = value.replace("\\", "\\\\").replace("\"", "\\\"")
    val json = "{\"challenge\":\"${escape(challenge)}\",\"origin\":\"${escape(origin)}\",\"type\":\"${escape(type)}\"}"
    return json.utf8()
}

fun webAuthnNoneAttestation(authData: ByteArray): ByteArray {
    val out = ArrayList<Byte>(authData.size + 64)
    out += 0xa3.toByte()
    cborText(out, "fmt")
    cborText(out, "none")
    cborText(out, "attStmt")
    out += 0xa0.toByte()
    cborText(out, "authData")
    cborBytes(out, authData)
    return out.toByteArray()
}

fun webAuthnLabelError(label: String): String? {
    val trimmed = label.trim()
    if (trimmed.isEmpty()) {
        return null
    }
    if (trimmed.length > 64) {
        return "Label must be at most 64 characters."
    }
    for (ch in trimmed) {
        val code = ch.code
        if (code < 0x20 || code > 0x7e) {
            return "Label must use ASCII printable characters only."
        }
    }
    return null
}

fun registerSecurityKey(options: JsonObject, origin: String): JsonObject {
    val challenge = options.text("challenge")
    val rp = options["rp"]?.jsonObject
    val user = options["user"]?.jsonObject
    val rpId = rp?.text("id").orEmpty()
    if (challenge.isEmpty() || rpId.isEmpty() || user == null) {
        throw IllegalArgumentException("registration options missing required fields")
    }
    var userId = user.text("id").orEmpty().utf8()
    if (userId.isEmpty()) {
        userId = user.text("name").orEmpty().utf8()
    }
    if (userId.isEmpty()) {
        throw IllegalArgumentException("registration options missing user id")
    }
    val clientData = webAuthnClientData("webauthn.create", challenge, origin)
    val hash = sha256(clientData)
    val device = SecurityKeyNative.listDevices().first()
    val display = user.text("displayName").orEmpty().ifEmpty { user.text("name").orEmpty() }
    val made = SecurityKeyNative.makeCredential(
        device,
        hash,
        rpId,
        rp?.text("name").orEmpty(),
        userId,
        user.text("name").orEmpty(),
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

fun authenticateSecurityKey(options: JsonObject, origin: String): JsonObject {
    val challenge = options.text("challenge")
    val rpId = options.text("rpId")
    if (challenge.isEmpty() || rpId.isEmpty()) {
        throw IllegalArgumentException("authentication options missing required fields")
    }
    val clientData = webAuthnClientData("webauthn.get", challenge, origin)
    val hash = sha256(clientData)
    val allow = options["allowCredentials"]?.jsonArray ?: JsonArray(emptyList())
    val ids = ArrayList<ByteArray>()
    for (item in allow) {
        val obj = item.jsonObject
        val type = obj.text("type").orEmpty()
        if (type.isNotEmpty() && type != "public-key") {
            continue
        }
        ids += decodeUrlBase64(obj.text("id").orEmpty())
    }
    val device = SecurityKeyNative.listDevices().first()
    val assertion = SecurityKeyNative.getAssertion(
        device,
        hash,
        rpId,
        ids.toTypedArray(),
        userVerificationOption(options.text("userVerification").orEmpty()),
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

private fun selectionUv(options: JsonObject): String {
    val selection = options["authenticatorSelection"]?.jsonObject ?: return "discouraged"
    return selection.text("userVerification").orEmpty().ifEmpty { "discouraged" }
}

private fun residentKeyOption(options: JsonObject): Int {
    val selection = options["authenticatorSelection"]?.jsonObject ?: return SecurityKeyNative.OPT_FALSE
    val resident = selection.text("residentKey").orEmpty()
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

private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

private fun JsonObject.text(name: String): String {
    val value = this[name] ?: return ""
    val primitive = value as? JsonPrimitive ?: return ""
    return primitive.content
}

private fun cborText(out: MutableList<Byte>, text: String) {
    val bytes = text.utf8()
    out += (0x60 + bytes.size).toByte()
    for (b in bytes) {
        out += b
    }
}

private fun cborBytes(out: MutableList<Byte>, data: ByteArray) {
    when {
        data.size < 24 -> out += (0x40 + data.size).toByte()
        data.size < 256 -> {
            out += 0x58
            out += data.size.toByte()
        }
        else -> {
            out += 0x59
            out += (data.size shr 8).toByte()
            out += data.size.toByte()
        }
    }
    for (b in data) {
        out += b
    }
}

private fun ByteArray.toUrlBase64(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)

private fun decodeUrlBase64(value: String): ByteArray {
    val pad = when (value.length % 4) {
        2 -> "$value=="
        3 -> "$value="
        else -> value
    }
    return Base64.getUrlDecoder().decode(pad)
}
