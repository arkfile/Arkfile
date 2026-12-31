package net.arkfile.app.vault

import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.coroutines.delay
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.long
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.base64ToBytes
import net.arkfile.app.crypto.chunkCountFor
import net.arkfile.app.crypto.decryptChunk
import net.arkfile.app.crypto.decryptMetadataField
import net.arkfile.app.crypto.ActiveCrypto
import net.arkfile.app.crypto.deriveCustomKey
import net.arkfile.app.crypto.deriveShareKey
import net.arkfile.app.crypto.privateCopy
import net.arkfile.app.crypto.streamUnlessFailed
import net.arkfile.app.crypto.encryptChunk
import net.arkfile.app.crypto.encryptMetadataField
import net.arkfile.app.crypto.hashDownloadToken
import net.arkfile.app.crypto.newFileId
import net.arkfile.app.crypto.newShareId
import net.arkfile.app.crypto.parseShareEnvelope
import net.arkfile.app.crypto.passwordTypeOfHeader
import net.arkfile.app.crypto.randomBytes
import net.arkfile.app.crypto.reserveDownloadName
import net.arkfile.app.crypto.saltOfHeader
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.sha256Hex
import net.arkfile.app.crypto.shareEnvelopeAad
import net.arkfile.app.crypto.toBase64
import net.arkfile.app.crypto.toHex
import net.arkfile.app.crypto.totalEncryptedSize
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.validateShareKdf
import net.arkfile.app.crypto.wrapFek
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_PASSWORD_HINT
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.AAD_FIELD_TAGS
import net.arkfile.app.crypto.applyServerCrypto
import net.arkfile.app.crypto.canonicalizeTags
import net.arkfile.app.crypto.parseAndCanonicalizeTags
import net.arkfile.app.crypto.serializeTags
import net.arkfile.app.crypto.AesGcm
import net.arkfile.app.http.ApiException
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.http.string

data class ShareRow(
    val shareId: String,
    val fileId: String,
    val url: String,
    val created: String,
    val expires: String,
    val active: Boolean,
    val downloads: String,
    val sizeBytes: Long = 0,
)

data class CreatedShare(
    val url: String,
    val password: String,
)

class VaultService(
    private val http: ArkfileHttp,
    private val username: String,
) {
    suspend fun upload(
        file: File,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        hint: String?,
        tags: List<String> = emptyList(),
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ) {
        upload(file.asSource(), accountKey, customPassword, hint, tags, onStatus, stop)
    }

    suspend fun upload(
        source: PickedSource,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        hint: String?,
        tags: List<String> = emptyList(),
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ) {
        val length = source.length
        if (length <= 0L) {
            throw IllegalArgumentException("Empty files are not uploaded")
        }
        val account = accountKey.privateCopy()
        val chunkSize = ActiveCrypto.chunkBytes.toLong()
        try {
        uploadWithKey(source, account, length, chunkSize, customPassword, hint, tags, onStatus, stop)
        } finally {
            account.scrub()
        }
    }

    private suspend fun uploadWithKey(
        source: PickedSource,
        accountKey: ByteArray,
        length: Long,
        chunkSize: Long,
        customPassword: ByteArray?,
        hint: String?,
        tags: List<String>,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean,
    ) {
        if (stop()) {
            throw TransferStopped()
        }
        onStatus("Hashing the file...")
        val (digest, counted) = hashSource(source, chunkSize)
        if (stop()) {
            throw TransferStopped()
        }
        if (counted != length) {
            throw IllegalStateException("The file changed while it was being read")
        }
        var attempt = 0
        var lastConflict: ApiException? = null
        while (attempt < 3) {
            val fileId = newFileId()
            val fek = randomBytes(CryptoFloors.chunking.aes.keySizeBytes)
            val passwordType = if (customPassword == null) "account" else "custom"
            val salt = if (customPassword == null) {
                accountSalt(http)
            } else {
                randomBytes(CryptoFloors.chunking.saltSizeBytes)
            }
            val kek = if (customPassword == null) {
                accountKey.copyOf()
            } else {
                deriveCustomKey(customPassword, salt)
            }
            try {
                val filename = encryptMetadataField(source.name, accountKey, fileId, AAD_FIELD_FILENAME, username)
                val sha = encryptMetadataField(digest, accountKey, fileId, AAD_FIELD_SHA256, username)
                val hintPair = if (passwordType == "custom" && !hint.isNullOrBlank()) {
                    encryptMetadataField(hint, accountKey, fileId, AAD_FIELD_PASSWORD_HINT, username)
                } else {
                    null
                }
                val canonicalTags = canonicalizeTags(tags)
                val tagPair = if (canonicalTags.isEmpty()) {
                    null
                } else {
                    encryptMetadataField(serializeTags(canonicalTags), accountKey, fileId, AAD_FIELD_TAGS, username)
                }
                val envelope = wrapFek(fek, kek, salt, passwordType, fileId)
                val body = buildJsonObject {
                    put("file_id", JsonPrimitive(fileId))
                    put("encrypted_filename", JsonPrimitive(filename.first))
                    put("filename_nonce", JsonPrimitive(filename.second))
                    put("encrypted_sha256sum", JsonPrimitive(sha.first))
                    put("sha256sum_nonce", JsonPrimitive(sha.second))
                    put("encrypted_fek", JsonPrimitive(envelope))
                    put("total_size", JsonPrimitive(totalEncryptedSize(length, chunkSize)))
                    put("chunk_size", JsonPrimitive(chunkSize))
                    put("password_type", JsonPrimitive(passwordType))
                    if (hintPair != null) {
                        put("encrypted_password_hint", JsonPrimitive(hintPair.first))
                        put("password_hint_nonce", JsonPrimitive(hintPair.second))
                    }
                    if (tagPair != null) {
                        put("encrypted_tags", JsonPrimitive(tagPair.first))
                        put("tags_nonce", JsonPrimitive(tagPair.second))
                    }
                }
                try {
                    val init = ArkfileHttp.unwrap(http.post("/api/uploads/init", body, authenticated = true))
                    val sessionId = init.string("session_id")
                        ?: throw IllegalStateException("Upload did not return a session")
                    try {
                        streamUpload(source, chunkSize, length, fek, fileId, sessionId, onStatus, stop)
                    } catch (err: Exception) {
                        try {
                            http.delete("/api/uploads/$sessionId")
                        } catch (_: Exception) {
                            // The server expires an abandoned upload session on its own.
                        }
                        throw err
                    }
                    return
                } catch (err: ApiException) {
                    if (err.status == 409 && err.errorCode == "file_id_conflict") {
                        lastConflict = err
                        attempt += 1
                        continue
                    }
                    throw err
                }
            } finally {
                fek.scrub()
                kek.scrub()
                salt.scrub()
            }
        }
        throw lastConflict ?: IllegalStateException("Could not choose a file id")
    }

    suspend fun download(
        fileId: String,
        directory: File,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ) {
        download(fileId, directory.asFolder(), accountKey, customPassword, onStatus, stop)
    }

    suspend fun download(
        fileId: String,
        folder: LocalFolder,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ) {
        val account = accountKey.privateCopy()
        try {
            downloadWithKey(fileId, folder, account, customPassword, onStatus, stop)
        } finally {
            account.scrub()
        }
    }

    private suspend fun downloadWithKey(
        fileId: String,
        folder: LocalFolder,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean,
    ) {
        val meta = fileMeta(fileId)
        val header = base64ToBytes(meta.string("encrypted_fek").orEmpty())
        val headerBytes = header.copyOfRange(0, CryptoFloors.chunking.headerSizeBytes)
        val passwordType = meta.string("password_type") ?: passwordTypeOfHeader(headerBytes)
        val kek = if (passwordType == "custom") {
            val password = customPassword ?: throw IllegalArgumentException("This file needs its custom password")
            deriveCustomKey(password, saltOfHeader(headerBytes))
        } else {
            accountKey.copyOf()
        }
        val fek = try {
            net.arkfile.app.crypto.decryptOwnerFek(kek, header, fileId)
        } finally {
            kek.scrub()
            header.scrub()
        }
        try {
            val name = decryptField(meta, "encrypted_filename", "filename_nonce", AAD_FIELD_FILENAME, accountKey, fileId)
                ?: fileId
            val expected = decryptField(meta, "encrypted_sha256sum", "sha256sum_nonce", AAD_FIELD_SHA256, accountKey, fileId)
            val chunks = meta.longValue("chunk_count") ?: meta.longValue("total_chunks") ?: 1L
            val dest = folder.reserve(name)
            dest.write { out ->
                val digest = MessageDigest.getInstance("SHA-256")
                var chunkBuf: ByteArray? = null
                try {
                    for (index in 0 until chunks) {
                        if (stop()) {
                            throw TransferStopped()
                        }
                        onStatus("Downloading chunk ${index + 1} of $chunks...")
                        http.refreshIfExpiring()
                        val (buf, encLen) = retryTransfer("chunk $index") {
                            http.getOctetInto("/api/files/$fileId/chunks/$index", chunkBuf)
                        }
                        chunkBuf = buf
                        val plain = decryptChunk(buf, encLen, fek, fileId, index, chunks)
                        buf.fill(0, 0, encLen)
                        out.write(plain)
                        digest.update(plain)
                        plain.scrub()
                    }
                } finally {
                    chunkBuf?.fill(0)
                }
                val actual = digest.digest().toHex()
                if (expected != null && !actual.equals(expected, ignoreCase = true)) {
                    throw IllegalStateException("The downloaded file does not match its stored SHA-256")
                }
            }
        } finally {
            fek.scrub()
        }
    }

    suspend fun accountKeyUnlocks(fileId: String, accountKey: ByteArray): Boolean {
        val meta = fileMeta(fileId)
        decryptField(meta, "encrypted_filename", "filename_nonce", AAD_FIELD_FILENAME, accountKey, fileId)
            ?: throw IllegalArgumentException("The file is missing its encrypted name")
        return true
    }

    suspend fun sha256Of(file: File): String {
        return sha256Of(file.asSource())
    }

    suspend fun sha256Of(source: PickedSource): String {
        return hashSource(source, CryptoFloors.chunking.plaintextChunkSizeBytes.toLong()).first
    }

    suspend fun delete(fileId: String) {
        http.delete("/api/files/$fileId")
    }

    suspend fun exportBackup(
        fileId: String,
        directory: File,
        suggestedName: String,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ): File {
        val saved = exportBackup(fileId, directory.asFolder(), suggestedName, onStatus, stop)
        return File(directory, saved)
    }

    suspend fun exportBackup(
        fileId: String,
        folder: LocalFolder,
        suggestedName: String,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ): String {
        onStatus("Exporting $suggestedName...")
        val dest = folder.reserve(suggestedName)
        try {
            dest.write { out ->
                http.getOctetToStream("/api/files/$fileId/export", out, stop = stop)
            }
        } catch (err: Exception) {
            dest.discard()
            throw err
        }
        return dest.name
    }

    suspend fun changeTags(
        fileId: String,
        accountKey: ByteArray,
        tags: List<String>,
        revision: Long,
        op: (List<String>) -> List<String>,
    ): Pair<List<String>, Long> {
        val key = accountKey.privateCopy()
        try {
            return changeTagsWithKey(fileId, key, tags, revision, op)
        } finally {
            key.scrub()
        }
    }

    private suspend fun changeTagsWithKey(
        fileId: String,
        accountKey: ByteArray,
        tags: List<String>,
        revision: Long,
        op: (List<String>) -> List<String>,
    ): Pair<List<String>, Long> {
        var currentTags = tags
        var currentRevision = revision
        var attempt = 0
        while (attempt < 2) {
            val next = op(currentTags)
            try {
                val response = ArkfileHttp.unwrap(http.put(
                    "/api/files/$fileId/tags",
                    tagPayload(fileId, accountKey, next, currentRevision),
                ))
                val saved = response.longValue("tags_revision") ?: (currentRevision + 1)
                return next to saved
            } catch (err: ApiException) {
                if (err.status != 409 || err.errorCode != "tags_revision_conflict" || attempt == 1) {
                    throw err
                }
                val meta = fileMeta(fileId)
                currentRevision = meta.longValue("tags_revision") ?: currentRevision
                currentTags = decryptTags(meta, accountKey, fileId)
                attempt += 1
            }
        }
        throw IllegalStateException("Tags changed while they were being saved")
    }

    suspend fun revokeAll() {
        http.post("/api/auth/revoke-all", buildJsonObject {}, authenticated = true)
        http.clearSession()
    }

    suspend fun hint(fileId: String, accountKey: ByteArray): String? {
        val key = accountKey.privateCopy()
        try {
            val meta = fileMeta(fileId)
            return decryptField(meta, "encrypted_password_hint", "password_hint_nonce", AAD_FIELD_PASSWORD_HINT, key, fileId)
        } finally {
            key.scrub()
        }
    }

    suspend fun passwordType(fileId: String): String {
        return fileMeta(fileId).string("password_type") ?: "account"
    }

    suspend fun createShare(
        fileId: String,
        sharePassword: String,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        expiresAfterMinutes: Int?,
        maxAccesses: Int?,
        onStatus: suspend (String) -> Unit,
    ): CreatedShare {
        val account = accountKey.privateCopy()
        try {
            return createShareWithKey(fileId, sharePassword, account, customPassword, expiresAfterMinutes, maxAccesses, onStatus)
        } finally {
            account.scrub()
        }
    }

    private suspend fun createShareWithKey(
        fileId: String,
        sharePassword: String,
        accountKey: ByteArray,
        customPassword: ByteArray?,
        expiresAfterMinutes: Int?,
        maxAccesses: Int?,
        onStatus: suspend (String) -> Unit,
    ): CreatedShare {
        onStatus("Deriving the share key...")
        val meta = fileMeta(fileId)
        val header = base64ToBytes(meta.string("encrypted_fek").orEmpty())
        val type = meta.string("password_type") ?: "account"
        val kek = if (type == "custom") {
            val password = customPassword ?: throw IllegalArgumentException("Enter the custom password for this file")
            deriveCustomKey(password, saltOfHeader(header))
        } else {
            accountKey.copyOf()
        }
        val fek = try {
            net.arkfile.app.crypto.decryptOwnerFek(kek, header, fileId)
        } finally {
            kek.scrub()
            header.scrub()
        }
        val sharePasswordBytes = sharePassword.utf8()
        val salt = randomBytes(CryptoFloors.chunking.saltSizeBytes)
            val shareParams = ActiveCrypto.argon2
            val shareKey = try {
            deriveShareKey(sharePasswordBytes, salt, shareParams)
        } finally {
            sharePasswordBytes.scrub()
        }
        val token = randomBytes(32)
        try {
            val filename = decryptField(meta, "encrypted_filename", "filename_nonce", AAD_FIELD_FILENAME, accountKey, fileId) ?: "download"
            val sha = decryptField(meta, "encrypted_sha256sum", "sha256sum_nonce", AAD_FIELD_SHA256, accountKey, fileId).orEmpty()
            val size = meta.longValue("size_bytes") ?: 0L
            val shareId = newShareId()
            val plain = buildJsonObject {
                put("fek", JsonPrimitive(fek.toBase64()))
                put("download_token", JsonPrimitive(token.toBase64()))
                put("filename", JsonPrimitive(filename))
                put("size_bytes", JsonPrimitive(size))
                put("sha256", JsonPrimitive(sha))
                put("kdf_params", buildJsonObject {
                    put("algorithm", JsonPrimitive(shareParams.shareAlgorithm))
                    put("m_kib", JsonPrimitive(shareParams.memoryCostKiB))
                    put("t", JsonPrimitive(shareParams.timeCost))
                    put("p", JsonPrimitive(shareParams.parallelism))
                    put("dk", JsonPrimitive(shareParams.keyLength))
                })
            }.toString().utf8()
            validateShareKdf(
                net.arkfile.app.crypto.ShareKdfParams(
                    shareParams.shareAlgorithm,
                    shareParams.memoryCostKiB,
                    shareParams.timeCost,
                    shareParams.parallelism,
                    shareParams.keyLength,
                ),
            )
            val encrypted = AesGcm.encryptPrefixed(shareKey, plain, shareEnvelopeAad(shareId, fileId))
            plain.scrub()
            val tokenB64 = token.toBase64()
            val payload = buildJsonObject {
                put("share_id", JsonPrimitive(shareId))
                put("file_id", JsonPrimitive(fileId))
                put("salt", JsonPrimitive(salt.toBase64()))
                put("encrypted_envelope", JsonPrimitive(encrypted.toBase64()))
                put("download_token_hash", JsonPrimitive(hashDownloadToken(tokenB64)))
                if (expiresAfterMinutes != null && expiresAfterMinutes > 0) {
                    put("expires_after_minutes", JsonPrimitive(expiresAfterMinutes))
                }
                if (maxAccesses != null && maxAccesses > 0) {
                    put("max_accesses", JsonPrimitive(maxAccesses))
                }
            }
            val created = ArkfileHttp.unwrap(http.post("/api/shares", payload, authenticated = true))
            val url = created.string("share_url") ?: "${http.origin}/shared/$shareId"
            return CreatedShare(url, sharePassword)
        } finally {
            fek.scrub()
            shareKey.scrub()
            salt.scrub()
            token.scrub()
        }
    }

    suspend fun listShares(): List<ShareRow> {
        val rows = mutableListOf<ShareRow>()
        var offset = 0
        while (offset < 10_000) {
            val page = http.get("/api/shares?limit=100&offset=$offset", authenticated = true)
            val shares = page["shares"]?.jsonArray ?: break
            for (item in shares) {
                val obj = item.jsonObject
                val expires = obj["expires_at"]?.let { element ->
                    if (element is JsonPrimitive && element.content != "null") element.content else "Never expires"
                } ?: "Never expires"
                val count = obj.string("access_count") ?: "0"
                val max = obj.string("max_accesses")
                rows += ShareRow(
                    shareId = obj.string("share_id").orEmpty(),
                    fileId = obj.string("file_id").orEmpty(),
                    url = obj.string("share_url").orEmpty(),
                    created = obj.string("created_at").orEmpty(),
                    expires = expires,
                    active = obj["is_active"]?.toString() == "true",
                    downloads = if (max.isNullOrEmpty() || max == "null") count else "$count / $max",
                    sizeBytes = obj.longValue("size_bytes") ?: 0L,
                )
            }
            if (page["has_more"]?.toString() != "true" || shares.isEmpty()) {
                break
            }
            offset += shares.size
        }
        return rows
    }

    suspend fun revokeShare(shareId: String) {
        http.post("/api/shares/$shareId/revoke", buildJsonObject {}, authenticated = true)
    }

    suspend fun receiveShare(
        rawInput: String,
        password: String,
        directory: File,
        allowOtherHost: Boolean,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ): File {
        val saved = receiveShare(rawInput, password, directory.asFolder(), allowOtherHost, onStatus, stop)
        return File(directory, saved)
    }

    suspend fun receiveShare(
        rawInput: String,
        password: String,
        folder: LocalFolder,
        allowOtherHost: Boolean,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean = { false },
    ): String {
        val parsed = parseShareTarget(rawInput, http.origin)
        if (parsed.hostDiffers && !allowOtherHost) {
            throw HostMismatch(parsed.host ?: "another server")
        }
        onStatus("Reading the share...")
        try {
            val argon = http.get("/api/config/argon2").toString()
            applyServerCrypto(argon, null, null, null)
        } catch (_: Exception) {
            // Keep the compiled floor or last known server policy when offline/unreachable.
        }
        val envelope = try {
            http.get("/api/public/shares/${parsed.id}/envelope")
        } catch (err: ApiException) {
            if (err.status == 403 || err.status == 404) {
                throw ShareGone()
            }
            throw err
        }
        val fileId = envelope.string("file_id") ?: throw IllegalStateException("Share is missing a file")
        val salt = base64ToBytes(envelope.string("salt").orEmpty())
        val passwordBytes = password.utf8()
        val shareKey = try {
            deriveShareKey(passwordBytes, salt)
        } finally {
            passwordBytes.scrub()
            salt.scrub()
        }
        val opened = try {
            val blob = base64ToBytes(envelope.string("encrypted_envelope").orEmpty())
            AesGcm.decryptPrefixed(shareKey, blob, shareEnvelopeAad(parsed.id, fileId))
        } finally {
            shareKey.scrub()
        }
        val contents = parseShareEnvelope(opened)
        opened.scrub()
        val fek = base64ToBytes(contents.fek)
        try {
            var ticket = issueTicket(parsed.id, contents.downloadToken)
            val meta = retryShare {
                http.getOctetJson("/api/public/shares/${parsed.id}/metadata", mapOf("X-Share-Ticket" to ticket))
            }
            val chunks = meta.longValue("chunk_count") ?: 1L
            val dest = folder.reserve(contents.filename.ifBlank { "download" })
            var started = false
            dest.write { out ->
                val digest = MessageDigest.getInstance("SHA-256")
                var chunkBuf: ByteArray? = null
                try {
                    for (index in 0 until chunks) {
                        if (stop()) {
                            throw TransferStopped()
                        }
                        onStatus("Downloading shared chunk ${index + 1} of $chunks...")
                        val (buf, encLen) = readShareChunk(parsed.id, index, ticket, started, contents.downloadToken, chunkBuf) { refreshed ->
                            ticket = refreshed
                        }
                        chunkBuf = buf
                        started = true
                        val plain = decryptChunk(buf, encLen, fek, fileId, index, chunks)
                        buf.fill(0, 0, encLen)
                        out.write(plain)
                        digest.update(plain)
                        plain.scrub()
                    }
                } finally {
                    chunkBuf?.fill(0)
                }
                val actual = digest.digest().toHex()
                if (contents.sha256.isNotEmpty() && !actual.equals(contents.sha256, ignoreCase = true)) {
                    throw IllegalStateException("The shared file does not match its stored SHA-256")
                }
            }
            return dest.name
        } finally {
            fek.scrub()
        }
    }

    private suspend fun issueTicket(shareId: String, downloadToken: String): String {
        val body = retryShare {
            http.post(
                "/api/public/shares/$shareId/ticket",
                buildJsonObject { put("download_token", JsonPrimitive(downloadToken)) },
            )
        }
        return ArkfileHttp.unwrap(body).string("ticket")
            ?: throw IllegalStateException("Share ticket was not issued")
    }

    private suspend fun readShareChunk(
        shareId: String,
        index: Long,
        ticket: String,
        started: Boolean,
        downloadToken: String,
        reuseBuf: ByteArray?,
        onTicket: (String) -> Unit,
    ): Pair<ByteArray, Int> {
        return retryShare {
            try {
                http.getOctetInto("/api/public/shares/$shareId/chunks/$index", reuseBuf, mapOf("X-Share-Ticket" to ticket), authenticated = false)
            } catch (err: ApiException) {
                if (err.status == 403 && (started || index > 0L)) {
                    val refreshed = issueTicket(shareId, downloadToken)
                    onTicket(refreshed)
                    http.getOctetInto(
                        "/api/public/shares/$shareId/chunks/$index",
                        reuseBuf,
                        mapOf("X-Share-Ticket" to refreshed),
                        authenticated = false,
                    )
                } else {
                    throw err
                }
            }
        }
    }

    private suspend fun streamUpload(
        source: PickedSource,
        chunkSize: Long,
        length: Long,
        fek: ByteArray,
        fileId: String,
        sessionId: String,
        onStatus: suspend (String) -> Unit,
        stop: () -> Boolean,
    ) {
        val total = chunkCountFor(length, chunkSize)
        var seen = 0L
        var index = 0L
        val plainBuf = ByteArray(minOf(chunkSize, length).toInt())
        try {
            source.open().use { input ->
                while (seen < length) {
                    if (stop()) {
                        throw TransferStopped()
                    }
                    val want = minOf(chunkSize, length - seen).toInt()
                    readExactInto(input, plainBuf, want)
                    seen += want
                    onStatus("Uploading chunk ${index + 1} of $total...")
                    http.refreshIfExpiring()
                    val encrypted = encryptChunk(plainBuf, 0, want, fek, fileId, index, total)
                    plainBuf.fill(0, 0, want)
                    val hash = sha256Hex(encrypted)
                    try {
                        retryTransfer("chunk $index") {
                            http.postOctet(
                                "/api/uploads/$sessionId/chunks/$index",
                                encrypted,
                                mapOf("X-Chunk-Hash" to hash),
                            )
                        }
                    } finally {
                        encrypted.fill(0)
                    }
                    index += 1
                }
            }
        } finally {
            plainBuf.scrub()
        }
        if (seen != length || index != total) {
            throw IllegalStateException("The file changed while it was being uploaded")
        }
        if (stop()) {
            throw TransferStopped()
        }
        http.post(
            "/api/uploads/$sessionId/complete",
            buildJsonObject {
                put("upload_id", JsonPrimitive(sessionId))
                put("total_chunks", JsonPrimitive(index))
            },
            authenticated = true,
        )
    }

    private suspend fun fileMeta(fileId: String): JsonObject {
        return http.get("/api/files/$fileId/meta", authenticated = true).let { ArkfileHttp.unwrap(it) }
    }

    private fun decryptField(meta: JsonObject, cipherKey: String, nonceKey: String, field: String, key: ByteArray, fileId: String): String? {
        val cipher = meta.string(cipherKey)
        val nonce = meta.string(nonceKey)
        if (cipher.isNullOrEmpty() || nonce.isNullOrEmpty()) {
            return null
        }
        return decryptMetadataField(key, base64ToBytes(nonce), base64ToBytes(cipher), buildFieldAad(fileId, field)).toString(Charsets.UTF_8)
    }

    private fun buildFieldAad(fileId: String, field: String) =
        net.arkfile.app.crypto.buildMetadataFieldAad(fileId, field, username)

    private fun tagPayload(fileId: String, accountKey: ByteArray, tags: List<String>, revision: Long): JsonObject {
        val pair = if (tags.isEmpty()) {
            "" to ""
        } else {
            encryptMetadataField(serializeTags(tags), accountKey, fileId, AAD_FIELD_TAGS, username)
        }
        return buildJsonObject {
            put("encrypted_tags", JsonPrimitive(pair.first))
            put("tags_nonce", JsonPrimitive(pair.second))
            put("expected_revision", JsonPrimitive(revision))
        }
    }

    private fun decryptTags(meta: JsonObject, accountKey: ByteArray, fileId: String): List<String> {
        val plain = decryptField(meta, "encrypted_tags", "tags_nonce", AAD_FIELD_TAGS, accountKey, fileId).orEmpty()
        if (plain.isEmpty()) {
            return emptyList()
        }
        return parseAndCanonicalizeTags(plain)
    }
}

class TransferStopped : Exception("Transfer cancelled")

class ShareGone : IllegalStateException("This share is no longer valid.")

private suspend fun hashSource(source: PickedSource, chunkSize: Long): Pair<String, Long> {
    val digest = MessageDigest.getInstance("SHA-256")
    var counted = 0L
    val bufSize = minOf(chunkSize, 1024L * 1024L).toInt()
    val buf = ByteArray(bufSize)
    try {
        source.open().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) {
                    break
                }
                digest.update(buf, 0, n)
                counted += n
                buf.fill(0, 0, n)
            }
        }
    } finally {
        buf.fill(0)
    }
    return digest.digest().toHex() to counted
}

private suspend fun accountSalt(http: ArkfileHttp): ByteArray {
    val meta = ArkfileHttp.unwrap(http.get("/api/auth/crypto-metadata", authenticated = true))
    return base64ToBytes(meta.string("account_kdf_salt").orEmpty())
}

private fun readExactInto(input: InputStream, buf: ByteArray, size: Int) {
    var off = 0
    while (off < size) {
        val n = input.read(buf, off, size - off)
        if (n < 0) {
            throw IllegalStateException("The file ended early")
        }
        off += n
    }
}

private fun JsonObject.longValue(key: String): Long? {
    val value = this[key] ?: return null
    val primitive = value as? JsonPrimitive ?: return null
    return primitive.content.toLongOrNull() ?: primitive.long
}

private suspend fun <T> retryTransfer(label: String, block: suspend () -> T): T {
    var delayMs = 400L
    var last: Exception? = null
    repeat(4) { attempt ->
        try {
            return block()
        } catch (err: ApiException) {
            last = err
            val retry = err.status == 408 || err.status == 429 || err.status >= 500
            val fatal = err.status == 401 || err.status == 409
            if (fatal || !retry || attempt == 3) {
                throw err
            }
        } catch (err: java.io.IOException) {
            last = err
            if (attempt == 3) {
                throw err
            }
        }
        delay(delayMs)
        delayMs *= 2
    }
    throw last ?: IllegalStateException("Transfer failed at $label")
}

private suspend fun <T> retryShare(block: suspend () -> T): T {
    var delayMs = 400L
    var last: Exception? = null
    repeat(4) { attempt ->
        try {
            return block()
        } catch (err: ApiException) {
            if (err.status != 503 || attempt == 3) {
                throw err
            }
            last = err
        }
        delay(delayMs)
        delayMs *= 2
    }
    throw last ?: IllegalStateException("Share request failed")
}

data class ShareTarget(val id: String, val host: String?, val hostDiffers: Boolean)

class HostMismatch(val host: String) : IllegalArgumentException("This share link is for $host")

fun parseShareTarget(raw: String, origin: String): ShareTarget {
    val text = raw.trim()
    val id = if (text.contains("/shared/")) {
        text.substringAfter("/shared/").substringBefore('?').substringBefore('#').trim('/')
    } else {
        text.substringBefore('?').substringBefore('#').trim()
    }
    if (id.isEmpty() || id.contains('/')) {
        throw IllegalArgumentException("Enter a share link or a share id")
    }
    val linkHost = if (text.startsWith("http://") || text.startsWith("https://")) {
        java.net.URI(text).host
    } else {
        null
    }
    val ourHost = java.net.URI(origin).host
    val differs = linkHost != null && !linkHost.equals(ourHost, ignoreCase = true)
    return ShareTarget(id, linkHost ?: ourHost.orEmpty(), differs)
}

private suspend fun ArkfileHttp.getOctetJson(path: String, headers: Map<String, String>): JsonObject {
    val bytes = getOctet(path, headers, authenticated = false)
    val text = bytes.toString(Charsets.UTF_8)
    return ArkfileHttp.unwrap(kotlinx.serialization.json.Json.parseToJsonElement(text).jsonObject)
}
