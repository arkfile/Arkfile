package net.arkfile.app.auth

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.AAD_FIELD_TAGS
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.NativeCryptoException
import net.arkfile.app.crypto.OpaqueSession
import net.arkfile.app.crypto.base64ToBytes
import net.arkfile.app.crypto.buildMetadataFieldAad
import net.arkfile.app.crypto.decryptMetadataField
import net.arkfile.app.crypto.applyServerCrypto
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.authenticateSecurityKey
import net.arkfile.app.crypto.registerSecurityKey
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.parseAndCanonicalizeTags
import net.arkfile.app.crypto.toBase64
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.validateAccountPassword
import net.arkfile.app.crypto.validateUsername
import net.arkfile.app.http.ApiException
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.http.string

data class VaultFile(
    val fileId: String,
    val name: String,
    val sizeLabel: String,
    val passwordType: String,
    val sha256: String = "",
    val tags: List<String> = emptyList(),
    val tagsRevision: Long = 0,
    val sizeBytes: Long = 0,
    val chunkCount: Long = 0,
)

data class VaultListing(
    val files: List<VaultFile>,
    val storageLabel: String,
)

data class SignedIn(
    val http: ArkfileHttp,
    val username: String,
    val approved: Boolean,
    var accountKey: ByteArray?,
    val files: List<VaultFile>,
    val storageLabel: String = "",
)

sealed class LoginResult {
    data class Ready(val session: SignedIn) : LoginResult()
    data class NeedTotp(
        val http: ArkfileHttp,
        val username: String,
        val tempToken: String,
        val password: ByteArray,
        val methods: List<MfaMethod>,
        val setup: Boolean,
    ) : LoginResult()
}

data class MfaMethod(
    val type: String,
    val credentialId: String = "",
    val label: String = "",
)

private val rejectedCode = Regex("invalid totp code|invalid backup code", RegexOption.IGNORE_CASE)

class LoginService {
    suspend fun serverId(http: ArkfileHttp): String {
        val body = http.get("/api/config/opaque")
        val id = body.string("server_id")?.trim().orEmpty()
        if (id.isEmpty()) {
            throw IllegalStateException("The server did not provide an OPAQUE server identity")
        }
        return id
    }

    suspend fun refreshPolicy(http: ArkfileHttp) {
        suspend fun text(path: String): String? {
            return try {
                http.get(path).toString()
            } catch (_: Exception) {
                null
            }
        }
        applyServerCrypto(
            text("/api/config/argon2"),
            text("/api/config/password-requirements"),
            text("/api/config/chunking"),
            text("/api/config/file-tags"),
        )
    }

    suspend fun login(http: ArkfileHttp, username: String, password: String): LoginResult {
        refreshPolicy(http)
        validateUsername(username)?.let { throw IllegalArgumentException(it) }
        val passwordCheck = validateAccountPassword(password)
        if (!passwordCheck.meetsRequirement) {
            throw IllegalArgumentException(passwordCheck.reasons.joinToString(" "))
        }
        val passwordBytes = password.utf8()
        var sec: ByteArray? = null
        var pub: ByteArray? = null
        var keepPassword = false
        try {
            val serverId = serverId(http)
            val opaque = OpaqueSession(serverId)
            val request = opaque.credentialRequest(passwordBytes)
            sec = request.first
            val publicBytes = request.second
            pub = publicBytes
            val step1 = try {
                ArkfileHttp.unwrap(http.post(
                    "/api/opaque/login/response",
                    buildJsonObject {
                        put("username", JsonPrimitive(username))
                        put("credential_request", JsonPrimitive(publicBytes.toBase64()))
                    },
                ))
            } catch (err: ApiException) {
                if (err.status == 409 && err.errorCode == "account_requires_reregistration") {
                    val data = err.data ?: throw IllegalStateException("Re-registration was required but the server sent no handoff")
                    val finished = reregister(http, serverId, username, passwordBytes, data)
                    val result = routeAfterOpaque(http, username, passwordBytes, finished)
                    keepPassword = result is LoginResult.NeedTotp
                    return result
                }
                throw err
            }
            publicBytes.scrub()
            pub = null
            val credential = step1.string("credential_response")
                ?: throw IllegalStateException("Login response did not include a credential")
            val sessionId = step1.string("session_id")
                ?: throw IllegalStateException("Login response did not include a session")
            val authU = opaque.recoverCredentials(sec, base64ToBytes(credential), username)
            sec = null
            val step2 = ArkfileHttp.unwrap(http.post(
                "/api/opaque/login/finalize",
                buildJsonObject {
                    put("session_id", JsonPrimitive(sessionId))
                    put("username", JsonPrimitive(username))
                    put("auth_u", JsonPrimitive(authU.toBase64()))
                },
            ))
            authU.scrub()
            val result = routeAfterOpaque(http, username, passwordBytes, step2)
            keepPassword = result is LoginResult.NeedTotp
            return result
        } catch (err: NativeCryptoException) {
            throw IllegalArgumentException("The password was not accepted")
        } finally {
            sec?.scrub()
            pub?.scrub()
            if (!keepPassword) {
                passwordBytes.scrub()
            }
        }
    }

    suspend fun register(http: ArkfileHttp, username: String, password: String): LoginResult {
        refreshPolicy(http)
        validateUsername(username)?.let { throw IllegalArgumentException(it) }
        val passwordCheck = validateAccountPassword(password)
        if (!passwordCheck.meetsRequirement) {
            throw IllegalArgumentException(passwordCheck.reasons.joinToString(" "))
        }
        val passwordBytes = password.utf8()
        val salt = ByteArray(CryptoFloors.chunking.saltSizeBytes).also { java.security.SecureRandom().nextBytes(it) }
        var usrCtx: ByteArray? = null
        var requestBytes: ByteArray? = null
        var keepPassword = false
        try {
            val serverId = serverId(http)
            val opaque = OpaqueSession(serverId)
            val request = opaque.registrationRequest(passwordBytes)
            val context = request.first
            usrCtx = context
            val blinded = request.second
            requestBytes = blinded
            val step1 = ArkfileHttp.unwrap(http.post(
                "/api/opaque/register/response",
                buildJsonObject {
                    put("username", JsonPrimitive(username))
                    put("registration_request", JsonPrimitive(blinded.toBase64()))
                },
            ))
            blinded.scrub()
            requestBytes = null
            val response = step1.string("registration_response")
                ?: throw IllegalStateException("Registration response was incomplete")
            val sessionId = step1.string("session_id")
                ?: throw IllegalStateException("Registration response was incomplete")
            val record = opaque.finalizeRegistration(context, base64ToBytes(response), username)
            usrCtx = null
            val step2 = ArkfileHttp.unwrap(http.post(
                "/api/opaque/register/finalize",
                buildJsonObject {
                    put("session_id", JsonPrimitive(sessionId))
                    put("username", JsonPrimitive(username))
                    put("registration_record", JsonPrimitive(record.toBase64()))
                    put("account_kdf_salt", JsonPrimitive(salt.toBase64()))
                    put("account_kdf_profile", JsonPrimitive(CryptoFloors.chunking.kdfProfile))
                },
            ))
            record.scrub()
            val result = routeAfterOpaque(http, username, passwordBytes, step2)
            keepPassword = result is LoginResult.NeedTotp
            return result
        } finally {
            usrCtx?.scrub()
            requestBytes?.scrub()
            salt.scrub()
            if (!keepPassword) {
                passwordBytes.scrub()
            }
        }
    }

    suspend fun submitCode(pending: LoginResult.NeedTotp, code: String, backup: Boolean): SignedIn {
        try {
            val body = ArkfileHttp.unwrap(pending.http.post(
                "/api/mfa/auth",
                buildJsonObject {
                    put("code", JsonPrimitive(code.trim()))
                    put("is_backup", JsonPrimitive(backup))
                },
                bearer = pending.tempToken,
            ))
            return openSession(pending.http, pending.username, pending.password, body)
        } catch (err: ApiException) {
            if (err.status == 401 && !rejectedCode.containsMatchIn(err.message.orEmpty())) {
                pending.password.scrub()
            }
            throw err
        }
    }

    suspend fun beginTotpSetup(pending: LoginResult.NeedTotp): TotpSetup {
        val body = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/setup",
            buildJsonObject {},
            bearer = pending.tempToken,
        ))
        val codes = body["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return TotpSetup(
            secret = body.string("secret").orEmpty(),
            manualEntry = body.string("manual_entry").orEmpty(),
            qrCodeImage = body.string("qr_code_image").orEmpty(),
            backupCodes = codes,
        )
    }

    suspend fun beginSecurityKeySetup(pending: LoginResult.NeedTotp): SecurityKeyBegin {
        val body = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/webauthn/register/begin",
            buildJsonObject {},
            bearer = pending.tempToken,
        ))
        val options = body["options"]?.jsonObject
            ?: throw IllegalStateException("missing options in server response")
        val codes = body["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return SecurityKeyBegin(
            options = options,
            credentialId = body.string("credential_id").orEmpty(),
            backupCodes = codes,
            resume = (body["resume"] as? JsonPrimitive)?.booleanOrNull == true,
        )
    }

    suspend fun finishSecurityKeySetup(pending: LoginResult.NeedTotp, credential: JsonObject, label: String): SignedIn {
        val body = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/webauthn/register/finish",
            buildJsonObject {
                put("credential", credential)
                if (label.isNotBlank()) {
                    put("label", JsonPrimitive(label))
                }
            },
            bearer = pending.tempToken,
        ))
        return openSession(pending.http, pending.username, pending.password, body)
    }

    suspend fun finishSecurityKeyLogin(pending: LoginResult.NeedTotp, method: MfaMethod): SignedIn {
        val begin = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/webauthn/auth/begin",
            buildJsonObject {
                if (method.credentialId.isNotEmpty()) {
                    put("credential_id", JsonPrimitive(method.credentialId))
                }
            },
            bearer = pending.tempToken,
        ))
        val options = begin["options"]?.jsonObject
            ?: throw IllegalStateException("missing options in server response")
        val credential = authenticateSecurityKey(options, pending.http.origin)
        val body = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/webauthn/auth/finish",
            buildJsonObject {
                put("credential", credential)
                if (method.credentialId.isNotEmpty()) {
                    put("credential_id", JsonPrimitive(method.credentialId))
                }
            },
            bearer = pending.tempToken,
        ))
        return openSession(pending.http, pending.username, pending.password, body)
    }

    suspend fun finishTotpSetup(pending: LoginResult.NeedTotp, code: String): SignedIn {
        try {
            val body = ArkfileHttp.unwrap(pending.http.post(
                "/api/mfa/verify",
                buildJsonObject { put("code", JsonPrimitive(code.trim())) },
                bearer = pending.tempToken,
            ))
            return openSession(pending.http, pending.username, pending.password, body)
        } catch (err: ApiException) {
            if (err.status == 401 && !rejectedCode.containsMatchIn(err.message.orEmpty())) {
                pending.password.scrub()
            }
            throw err
        }
    }

    fun rejectedMfaCode(err: ApiException): Boolean {
        return err.status == 401 && rejectedCode.containsMatchIn(err.message.orEmpty())
    }

    suspend fun replaceLostFactor(pending: LoginResult.NeedTotp, backupCode: String, methodType: String): FactorReplacement {
        val code = backupCode.trim()
        if (code.length != 10) {
            throw IllegalArgumentException("A backup code is 10 characters")
        }
        val method = if (methodType == "webauthn") "webauthn" else "totp"
        val recovered = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/recover-with-backup-code",
            buildJsonObject { put("backup_code", JsonPrimitive(code)) },
            bearer = pending.tempToken,
        ))
        val resetToken = recovered.string("reset_token").orEmpty()
        if (resetToken.isEmpty()) {
            throw IllegalStateException("Backup-code recovery did not return a reset token")
        }
        val reset = ArkfileHttp.unwrap(pending.http.post(
            "/api/mfa/reset",
            buildJsonObject {
                put("backup_code", JsonPrimitive(""))
                put("method_type", JsonPrimitive(method))
            },
            bearer = resetToken,
        ))
        val nextToken = reset.string("temp_token").orEmpty()
        if (nextToken.isEmpty()) {
            throw IllegalStateException("Factor reset did not return a session")
        }
        val codes = reset["backup_codes"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        return FactorReplacement(
            pending = pending.copy(tempToken = nextToken, methods = emptyList(), setup = true),
            setup = TotpSetup(
                secret = reset.string("secret").orEmpty(),
                manualEntry = reset.string("manual_entry").orEmpty(),
                qrCodeImage = reset.string("qr_code_image").orEmpty(),
                backupCodes = codes,
            ),
            methodType = method,
        )
    }

    private suspend fun routeAfterOpaque(
        http: ArkfileHttp,
        username: String,
        password: ByteArray,
        body: JsonObject,
    ): LoginResult {
        val token = body.string("token")
        val refresh = body.string("refresh_token")
        if (!token.isNullOrEmpty() && !refresh.isNullOrEmpty()) {
            http.accessToken = token
            http.refreshToken = refresh
            return LoginResult.Ready(loadVault(http, username, password))
        }
        val temp = body.string("temp_token")
            ?: throw IllegalStateException("Login did not return a session")
        val methods = (body["mfa_methods"] as? JsonArray)?.mapNotNull { element ->
            val obj = element as? JsonObject ?: return@mapNotNull null
            val type = obj.string("type").orEmpty()
            if (type.isEmpty()) {
                null
            } else {
                MfaMethod(type, obj.string("credential_id").orEmpty(), obj.string("label").orEmpty())
            }
        }.orEmpty()
        val setup = (body["requires_mfa_setup"] as? JsonPrimitive)?.booleanOrNull == true
        return LoginResult.NeedTotp(http, username, temp, password, methods, setup)
    }

    private suspend fun openSession(
        http: ArkfileHttp,
        username: String,
        password: ByteArray,
        body: JsonObject,
    ): SignedIn {
        http.accessToken = body.string("token")
        http.refreshToken = body.string("refresh_token")
        if (http.accessToken.isNullOrEmpty() || http.refreshToken.isNullOrEmpty()) {
            throw IllegalStateException("Second factor did not return a session")
        }
        return loadVault(http, username, password)
    }

    private suspend fun loadVault(http: ArkfileHttp, username: String, password: ByteArray): SignedIn {
        try {
            val meta = ArkfileHttp.unwrap(http.get("/api/auth/crypto-metadata", authenticated = true))
            if (meta.string("username") != username) {
                throw IllegalStateException("Account metadata did not match this login")
            }
            val profile = meta.string("account_kdf_profile")?.toIntOrNull()
            if (profile != CryptoFloors.chunking.kdfProfile) {
                throw IllegalStateException("Unsupported Account Key profile")
            }
            val salt = base64ToBytes(meta.string("account_kdf_salt").orEmpty())
            val key = try {
                deriveAccountKey(password, salt)
            } finally {
                salt.scrub()
            }
            val approved = true
            val listing = try {
                listOwnedFiles(http, key, username)
            } catch (err: ApiException) {
                if (err.status == 403) {
                    return SignedIn(http, username, approved = false, accountKey = key, files = emptyList())
                }
                key.scrub()
                throw err
            }
            return SignedIn(http, username, approved, key, listing.files, listing.storageLabel)
        } finally {
            password.scrub()
        }
    }

    suspend fun listOwnedFiles(http: ArkfileHttp, key: ByteArray, username: String): VaultListing {
        val files = mutableListOf<VaultFile>()
        var cursor: String? = null
        val seenCursors = HashSet<String>()
        var storageLabel = ""
        while (files.size < 1_000_000) {
            val path = if (cursor == null) {
                "/api/files?limit=100"
            } else {
                "/api/files?limit=100&cursor=${java.net.URLEncoder.encode(cursor, Charsets.UTF_8)}"
            }
            val page = http.get(path, authenticated = true)
            if (storageLabel.isEmpty()) {
                val storage = page["storage"] as? JsonObject
                val used = storage?.string("total_readable").orEmpty()
                val limit = storage?.string("limit_readable").orEmpty()
                if (used.isNotEmpty() && limit.isNotEmpty()) {
                    storageLabel = "$used of $limit"
                }
            }
            val rows = page["files"]?.jsonArray ?: ArkfileHttp.unwrap(page)["files"]?.jsonArray
            if (rows != null) {
                for (row in rows) {
                    val obj = row.jsonObject
                    val fileId = obj.string("file_id").orEmpty()
                    val owner = obj.string("owner_username") ?: username
                    val name = decryptName(key, fileId, owner, obj)
                    files += VaultFile(
                        fileId = fileId,
                        name = name,
                        sizeLabel = obj.string("size_readable") ?: "",
                        passwordType = obj.string("password_type") ?: "",
                        sha256 = decryptOptional(key, fileId, owner, obj, "encrypted_sha256sum", "sha256sum_nonce", AAD_FIELD_SHA256),
                        tags = decryptTags(key, fileId, owner, obj),
                        tagsRevision = obj.longOrZero("tags_revision"),
                        sizeBytes = obj.longOrZero("size_bytes"),
                        chunkCount = obj.longOrZero("chunk_count"),
                    )
                }
            }
            val next = page.string("next_cursor")
            val hasMore = page["has_more"] as? JsonPrimitive
            if (next.isNullOrEmpty() || hasMore?.booleanOrNull == false || !seenCursors.add(next)) {
                break
            }
            cursor = next
        }
        return VaultListing(files, storageLabel)
    }

    private suspend fun reregister(
        http: ArkfileHttp,
        serverId: String,
        username: String,
        password: ByteArray,
        data: JsonObject,
    ): JsonObject {
        confirmReregistrationPassword(password, username, data)
        val token = data.string("reregistration_token").orEmpty()
        if (token.isEmpty()) {
            throw IllegalStateException("Re-registration was required but the server sent no handoff token")
        }
        val opaque = OpaqueSession(serverId)
        val request = opaque.registrationRequest(password)
        val context = request.first
        val blinded = request.second
        try {
            val step1 = ArkfileHttp.unwrap(http.post(
                "/api/opaque/reregister/response",
                buildJsonObject { put("registration_request", JsonPrimitive(blinded.toBase64())) },
                bearer = token,
            ))
            val response = step1.string("registration_response")
                ?: throw IllegalStateException("Re-registration response was incomplete")
            val sessionId = step1.string("session_id")
                ?: throw IllegalStateException("Re-registration response was incomplete")
            val record = opaque.finalizeRegistration(context, base64ToBytes(response), username)
            return ArkfileHttp.unwrap(http.post(
                "/api/opaque/reregister/finalize",
                buildJsonObject {
                    put("session_id", JsonPrimitive(sessionId))
                    put("registration_record", JsonPrimitive(record.toBase64()))
                },
                bearer = token,
            ))
        } finally {
            context.scrub()
            blinded.scrub()
        }
    }

    private fun confirmReregistrationPassword(password: ByteArray, username: String, data: JsonObject) {
        if (data.longOrZero("file_count") <= 0L) {
            return
        }
        val verifier = data["verifier"] as? JsonObject
            ?: throw IllegalArgumentException("The server reported existing files but provided no verifier sample. Re-registration was aborted and nothing was changed.")
        val fileId = verifier.string("file_id").orEmpty()
        val owner = verifier.string("owner_username").orEmpty().ifEmpty { username }
        val cipher = verifier.string("encrypted_filename").orEmpty()
        val nonce = verifier.string("filename_nonce").orEmpty()
        if (fileId.isEmpty() || cipher.isEmpty() || nonce.isEmpty()) {
            throw IllegalArgumentException("The server verifier sample is incomplete. Re-registration was aborted and nothing was changed.")
        }
        val profile = data.longOrZero("account_kdf_profile").toInt()
        if (profile != CryptoFloors.chunking.kdfProfile) {
            throw IllegalArgumentException("The server did not provide valid Account Key metadata. Re-registration was aborted and nothing was changed.")
        }
        val salt = base64ToBytes(data.string("account_kdf_salt").orEmpty())
        if (salt.size != CryptoFloors.chunking.saltSizeBytes) {
            salt.scrub()
            throw IllegalArgumentException("The server provided an invalid Account Key salt. Re-registration was aborted and nothing was changed.")
        }
        val key = try {
            deriveAccountKey(password, salt)
        } finally {
            salt.scrub()
        }
        try {
            decryptMetadataField(
                key,
                base64ToBytes(nonce),
                base64ToBytes(cipher),
                buildMetadataFieldAad(fileId, AAD_FIELD_FILENAME, owner),
            ).scrub()
        } catch (_: Exception) {
            throw IllegalArgumentException("The password does not match this account's existing files. Re-registration was aborted and nothing was changed.")
        } finally {
            key.scrub()
        }
    }

    private fun decryptTags(key: ByteArray, fileId: String, owner: String, obj: JsonObject): List<String> {
        val plain = decryptOptional(key, fileId, owner, obj, "encrypted_tags", "tags_nonce", AAD_FIELD_TAGS)
        if (plain.isEmpty()) {
            return emptyList()
        }
        return try {
            parseAndCanonicalizeTags(plain)
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun decryptOptional(
        key: ByteArray,
        fileId: String,
        owner: String,
        obj: JsonObject,
        cipherKey: String,
        nonceKey: String,
        field: String,
    ): String {
        val nonce = obj.string(nonceKey)
        val ciphertext = obj.string(cipherKey)
        if (nonce.isNullOrEmpty() || ciphertext.isNullOrEmpty()) {
            return ""
        }
        return try {
            decryptMetadataField(
                key,
                base64ToBytes(nonce),
                base64ToBytes(ciphertext),
                buildMetadataFieldAad(fileId, field, owner),
            ).toString(Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }

    private fun decryptName(key: ByteArray, fileId: String, owner: String, obj: JsonObject): String {
        val nonce = obj.string("filename_nonce")
        val ciphertext = obj.string("encrypted_filename")
        if (nonce.isNullOrEmpty() || ciphertext.isNullOrEmpty()) {
            return "(unnamed file)"
        }
        return try {
            val plain = decryptMetadataField(
                key,
                base64ToBytes(nonce),
                base64ToBytes(ciphertext),
                buildMetadataFieldAad(fileId, AAD_FIELD_FILENAME, owner),
            )
            plain.toString(Charsets.UTF_8)
        } catch (_: Exception) {
            "(encrypted name)"
        }
    }
}

data class FactorReplacement(
    val pending: LoginResult.NeedTotp,
    val setup: TotpSetup,
    val methodType: String,
)

data class TotpSetup(
    val secret: String,
    val manualEntry: String,
    val qrCodeImage: String,
    val backupCodes: List<String>,
)

private fun JsonObject.longOrZero(key: String): Long {
    val value = this[key] as? JsonPrimitive ?: return 0L
    return value.content.substringBefore('.').toLongOrNull() ?: 0L
}

data class SecurityKeyBegin(
    val options: JsonObject,
    val credentialId: String,
    val backupCodes: List<String>,
    val resume: Boolean,
)
