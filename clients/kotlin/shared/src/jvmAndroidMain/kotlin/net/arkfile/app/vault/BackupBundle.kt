package net.arkfile.app.vault

import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.base64ToBytes
import net.arkfile.app.crypto.buildMetadataFieldAad
import net.arkfile.app.crypto.decryptChunk
import net.arkfile.app.crypto.decryptMetadataField
import net.arkfile.app.crypto.decryptOwnerFek
import net.arkfile.app.crypto.deriveCustomKey
import net.arkfile.app.crypto.passwordTypeOfHeader
import net.arkfile.app.crypto.reserveDownloadName
import net.arkfile.app.crypto.saltOfHeader
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.streamUnlessFailed
import net.arkfile.app.crypto.toHex
import net.arkfile.app.http.string

private const val BUNDLE_MAGIC = "ARKB"
private const val BUNDLE_VERSION = 2
private const val HEADER_FIXED = 10
private const val MAX_HEADER = 1024 * 1024
const val MANIFEST_NAME = "arkbackup-manifest.json"
private const val MANIFEST_FORMAT = "arkbackup-integrity-manifest"
private const val MANIFEST_VERSION = 1

private val manifestJson = Json { ignoreUnknownKeys = false; prettyPrint = true }

data class BundleHead(
    val version: Int,
    val fileId: String,
    val owner: String,
    val passwordType: String,
    val accountSalt: String,
    val sizeBytes: Long,
    val chunkCount: Long,
    val chunkSize: Long,
    val headerBytes: Int,
)

data class ManifestProblem(val name: String, val reason: String, val detail: String = "") {
    override fun toString(): String {
        return if (detail.isEmpty()) "$reason: $name" else "$reason: $name ($detail)"
    }
}

fun sha256File(file: File): String = sha256Source(file.asSource())

fun sha256Source(source: PickedSource): String {
    val digest = MessageDigest.getInstance("SHA-256")
    source.open().use { input ->
        val buf = ByteArray(1024 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) {
                break
            }
            digest.update(buf, 0, n)
        }
    }
    return digest.digest().toHex()
}

fun readBundleHead(file: File): BundleHead = readBundleHead(file.asSource())

fun readBundleHead(source: PickedSource): BundleHead {
    source.open().use { input ->
        val fixed = readExact(input, HEADER_FIXED)
        val magic = fixed.copyOfRange(0, 4).toString(Charsets.US_ASCII)
        if (magic != BUNDLE_MAGIC) {
            throw IllegalArgumentException("${source.name} is not an Arkfile backup")
        }
        val version = ((fixed[4].toInt() and 0xff) shl 8) or (fixed[5].toInt() and 0xff)
        if (version != BUNDLE_VERSION) {
            throw IllegalArgumentException("${source.name} uses backup version $version")
        }
        val jsonLength = ((fixed[6].toInt() and 0xff) shl 24) or
            ((fixed[7].toInt() and 0xff) shl 16) or
            ((fixed[8].toInt() and 0xff) shl 8) or
            (fixed[9].toInt() and 0xff)
        if (jsonLength <= 0 || jsonLength > MAX_HEADER) {
            throw IllegalArgumentException("${source.name} has a bad backup header")
        }
        val meta = manifestJson.parseToJsonElement(readExact(input, jsonLength).toString(Charsets.UTF_8)).let {
            it as? JsonObject ?: throw IllegalArgumentException("${source.name} has a bad backup header")
        }
        val metaVersion = meta.longish("version").toInt()
        if (metaVersion != version) {
            throw IllegalArgumentException("${source.name} has a mismatched backup version")
        }
        val fileId = meta.string("file_id").orEmpty()
        if (fileId.isEmpty() || fileId.contains('/') || fileId.contains('\\')) {
            throw IllegalArgumentException("${source.name} is missing a file id")
        }
        val sizeBytes = meta.longish("size_bytes")
        val chunkCount = meta.longish("chunk_count")
        if (sizeBytes <= 0L || chunkCount <= 0L) {
            throw IllegalArgumentException("${source.name} has an incomplete backup header")
        }
        val headerBytes = HEADER_FIXED + jsonLength
        val padded = meta.longish("padded_size")
        val payload = if (padded > 0L) padded else sizeBytes
        if (source.length >= 0L && source.length < headerBytes + payload) {
            throw IllegalArgumentException("${source.name} is shorter than its header declares")
        }
        if (padded > 0L && (padded < sizeBytes || (source.length >= 0L && source.length != headerBytes + padded))) {
            throw IllegalArgumentException("${source.name} length does not match its header")
        }
        validateBundleMeta(source.name, meta, sizeBytes, chunkCount)
        return BundleHead(
            version = version,
            fileId = fileId,
            owner = meta.string("owner_username").orEmpty(),
            passwordType = meta.string("password_type").orEmpty(),
            accountSalt = meta.string("account_kdf_salt").orEmpty(),
            sizeBytes = sizeBytes,
            chunkCount = chunkCount,
            chunkSize = meta.longish("chunk_size_bytes"),
            headerBytes = headerBytes,
        )
    }
}

fun bundleMetaObject(file: File): JsonObject = bundleMetaObject(file.asSource())

fun bundleMetaObject(source: PickedSource): JsonObject {
    source.open().use { input ->
        val fixed = readExact(input, HEADER_FIXED)
        val jsonLength = ((fixed[6].toInt() and 0xff) shl 24) or
            ((fixed[7].toInt() and 0xff) shl 16) or
            ((fixed[8].toInt() and 0xff) shl 8) or
            (fixed[9].toInt() and 0xff)
        return manifestJson.parseToJsonElement(readExact(input, jsonLength).toString(Charsets.UTF_8)) as JsonObject
    }
}

suspend fun decryptBackup(
    file: File,
    directory: File,
    accountKey: ByteArray,
    customPassword: ByteArray?,
    onStatus: suspend (String) -> Unit,
): File {
    val saved = decryptBackup(file.asSource(), directory.asFolder(), accountKey, customPassword, onStatus)
    return File(directory, saved)
}

suspend fun decryptBackup(
    source: PickedSource,
    folder: LocalFolder,
    accountKey: ByteArray,
    customPassword: ByteArray?,
    onStatus: suspend (String) -> Unit,
): String {
    val head = readBundleHead(source)
    val meta = bundleMetaObject(source)
    if (head.owner.isEmpty()) {
        throw IllegalArgumentException("${source.name} is missing its owner")
    }
    if (head.passwordType != "account" && head.passwordType != "custom") {
        throw IllegalArgumentException("${source.name} uses an unknown password type")
    }
    val envelope = base64ToBytes(meta.string("encrypted_fek").orEmpty())
    val kek = if (head.passwordType == "custom") {
        val password = customPassword ?: throw IllegalArgumentException("This backup needs its custom password")
        val header = envelope.copyOfRange(0, CryptoFloors.chunking.headerSizeBytes)
        try {
            deriveCustomKey(password, saltOfHeader(header))
        } finally {
            header.scrub()
        }
    } else {
        accountKey.copyOf()
    }
    val fek = try {
        decryptOwnerFek(kek, envelope, head.fileId)
    } catch (_: Exception) {
        throw IllegalArgumentException(
            if (head.passwordType == "custom") "The custom password was not accepted" else "The account password was not accepted",
        )
    } finally {
        kek.scrub()
        envelope.scrub()
    }
    try {
        val name = decryptMeta(meta, accountKey, head, "encrypted_filename", "filename_nonce", AAD_FIELD_FILENAME)
            ?: head.fileId
        val expected = decryptMeta(meta, accountKey, head, "encrypted_sha256sum", "sha256sum_nonce", AAD_FIELD_SHA256)
            ?: throw IllegalArgumentException("${source.name} is missing its SHA-256")
        val dest = folder.reserve(name)
        val chunkSize = if (head.chunkSize > 0L) head.chunkSize else CryptoFloors.chunking.plaintextChunkSizeBytes.toLong()
        val overhead = CryptoFloors.chunking.aes.overheadBytes.toLong()
        val full = chunkSize + overhead
        dest.write { out ->
            val digest = MessageDigest.getInstance("SHA-256")
            val encBuf = ByteArray(minOf(full, head.sizeBytes).toInt())
            try {
                source.open().use { input ->
                    skipFully(input, head.headerBytes.toLong())
                    var remaining = head.sizeBytes
                    for (index in 0L until head.chunkCount) {
                        onStatus("Decrypting ${source.name} chunk ${index + 1} of ${head.chunkCount}...")
                        val encLen = if (index == head.chunkCount - 1L) remaining else full
                        if (encLen <= 0L || encLen > encBuf.size.toLong()) {
                            throw IllegalArgumentException("${source.name} has a bad chunk layout")
                        }
                        remaining -= encLen
                        val lenInt = encLen.toInt()
                        readExactInto(input, encBuf, lenInt)
                        val plain = try {
                            decryptChunk(encBuf, lenInt, fek, head.fileId, index, head.chunkCount)
                        } finally {
                            encBuf.fill(0, 0, lenInt)
                        }
                        out.write(plain)
                        digest.update(plain)
                        plain.scrub()
                    }
                }
            } finally {
                encBuf.fill(0)
            }
            val actual = digest.digest().toHex()
            if (!actual.equals(expected, ignoreCase = true)) {
                throw IllegalStateException("The backup does not match its stored SHA-256")
            }
        }
        return dest.name
    } finally {
        fek.scrub()
    }
}

fun createBackupManifest(directory: File): List<ManifestProblem> {
    requireRealDirectory(directory)
    return createBackupManifest(directory.asFolder())
}

fun createBackupManifest(folder: LocalFolder): List<ManifestProblem> {
    val problems = mutableListOf<ManifestProblem>()
    val entries = mutableListOf<JsonObject>()
    for (source in folder.listBackupSources()) {
        val head = try {
            readBundleHead(source)
        } catch (err: Exception) {
            problems += ManifestProblem(source.name, "malformed_bundle", err.message ?: "unreadable")
            continue
        }
        entries += buildJsonObject {
            put("bundle_name", source.name)
            put("file_id", head.fileId)
            put("bundle_version", head.version)
            put("bundle_size_bytes", source.length)
            put("sha256", sha256Source(source))
        }
    }
    if (problems.isNotEmpty()) {
        return problems
    }
    val body = buildJsonObject {
        put("format", MANIFEST_FORMAT)
        put("version", MANIFEST_VERSION)
        putJsonArray("entries") {
            entries.sortedBy { it.string("bundle_name").orEmpty() }.forEach { add(it) }
        }
    }
    folder.writeText(MANIFEST_NAME, manifestJson.encodeToString(JsonObject.serializer(), body))
    return emptyList()
}

fun checkBackupManifest(directory: File): List<ManifestProblem> {
    requireRealDirectory(directory)
    return checkBackupManifest(directory.asFolder())
}

fun checkBackupManifest(folder: LocalFolder): List<ManifestProblem> {
    val manifestText = folder.readText(MANIFEST_NAME)
        ?: throw IllegalArgumentException("No $MANIFEST_NAME in this folder")
    val root = manifestJson.parseToJsonElement(manifestText) as? JsonObject
        ?: throw IllegalArgumentException("Manifest is not valid JSON")
    if (root.string("format") != MANIFEST_FORMAT || root.longish("version").toInt() != MANIFEST_VERSION) {
        throw IllegalArgumentException("Unsupported manifest format")
    }
    val listed = root["entries"] as? kotlinx.serialization.json.JsonArray
        ?: throw IllegalArgumentException("Manifest has no entries")
    val problems = mutableListOf<ManifestProblem>()
    val names = mutableSetOf<String>()
    for (element in listed) {
        val entry = element as? JsonObject ?: throw IllegalArgumentException("Manifest entry is not an object")
        val name = entry.string("bundle_name").orEmpty()
        if (name.isEmpty() || name == "." || name == ".." || name.contains('/') || name.contains('\\')) {
            throw IllegalArgumentException("Manifest entry has an unsafe name")
        }
        if (!names.add(name)) {
            throw IllegalArgumentException("Manifest lists $name more than once")
        }
        val source = folder.source(name)
        if (source == null) {
            problems += ManifestProblem(name, "missing_bundle")
            continue
        }
        if (source.length >= 0L && source.length != entry.longish("bundle_size_bytes")) {
            problems += ManifestProblem(name, "changed_bundle", "length differs")
            continue
        }
        val head = try {
            readBundleHead(source)
        } catch (err: Exception) {
            problems += ManifestProblem(name, "malformed_bundle", err.message ?: "unreadable")
            continue
        }
        if (head.fileId != entry.string("file_id").orEmpty() || head.version != entry.longish("bundle_version").toInt()) {
            problems += ManifestProblem(name, "changed_bundle", "file id or version differs")
            continue
        }
        val digest = sha256Source(source)
        if (!digest.equals(entry.string("sha256").orEmpty(), ignoreCase = true)) {
            problems += ManifestProblem(name, "changed_bundle", "SHA-256 differs")
        }
    }
    for (source in folder.listBackupSources()) {
        if (source.name !in names) {
            val readable = try {
                readBundleHead(source)
                true
            } catch (_: Exception) {
                false
            }
            problems += if (readable) {
                ManifestProblem(source.name, "unlisted_bundle")
            } else {
                ManifestProblem(source.name, "malformed_bundle")
            }
        }
    }
    return problems
}

private fun bundleCandidates(directory: File): List<File> {
    return directory.listFiles()?.filter { file ->
        file.isFile && !java.nio.file.Files.isSymbolicLink(file.toPath()) &&
            (file.name.endsWith(".arkbackup", ignoreCase = true) || hasMagic(file))
    }?.sortedBy { it.name }.orEmpty()
}

private fun hasMagic(file: File): Boolean {
    return try {
        file.inputStream().use { input ->
            val magic = ByteArray(4)
            input.read(magic) == 4 && magic.toString(Charsets.US_ASCII) == BUNDLE_MAGIC
        }
    } catch (_: Exception) {
        false
    }
}

private fun requireRealDirectory(directory: File) {
    val path = directory.toPath()
    if (java.nio.file.Files.isSymbolicLink(path) || !java.nio.file.Files.isDirectory(path)) {
        throw IllegalArgumentException("Choose a real folder")
    }
}

private fun validateBundleMeta(name: String, meta: JsonObject, sizeBytes: Long, chunkCount: Long) {
    fun bad(reason: String): Nothing = throw IllegalArgumentException("$name $reason")
    if (meta.string("owner_username").isNullOrBlank()) {
        bad("is missing its owner")
    }
    val profile = meta.longish("account_kdf_profile").toInt()
    if (profile != CryptoFloors.chunking.kdfProfile) {
        bad("uses an unsupported Account Key profile")
    }
    val passwordType = meta.string("password_type").orEmpty()
    if (passwordType != "account" && passwordType != "custom") {
        bad("uses an unknown password type")
    }
    val accountSalt = try {
        base64ToBytes(meta.string("account_kdf_salt").orEmpty())
    } catch (_: Exception) {
        bad("has a malformed account salt")
    }
    if (accountSalt.size != CryptoFloors.chunking.saltSizeBytes) {
        bad("has a malformed account salt")
    }
    val envelope = try {
        base64ToBytes(meta.string("encrypted_fek").orEmpty())
    } catch (_: Exception) {
        bad("has a malformed file key envelope")
    }
    val aes = CryptoFloors.chunking.aes
    val expectedEnvelope = CryptoFloors.chunking.headerSizeBytes + aes.nonceSizeBytes + aes.keySizeBytes + aes.tagSizeBytes
    if (envelope.size != expectedEnvelope) {
        bad("has a malformed file key envelope")
    }
    val header = envelope.copyOfRange(0, CryptoFloors.chunking.headerSizeBytes)
    if ((header[0].toInt() and 0xff) != CryptoFloors.chunking.envelopeVersion) {
        bad("uses an unsupported file key envelope")
    }
    val declaredEnvelope = meta.longish("envelope_version").toInt()
    if (declaredEnvelope != 0 && declaredEnvelope != (header[0].toInt() and 0xff)) {
        bad("has an envelope version that does not match its file key")
    }
    if ((header[2].toInt() and 0xff) != CryptoFloors.chunking.kdfProfile) {
        bad("uses an unsupported Account Key profile")
    }
    val headerType = try {
        passwordTypeOfHeader(header)
    } catch (_: Exception) {
        bad("has a malformed file key envelope")
    }
    if (headerType != passwordType) {
        bad("has a file key that does not match its password type")
    }
    if (passwordType == "account" && !saltOfHeader(header).contentEquals(accountSalt)) {
        bad("has an account salt that does not match its file key")
    }
    requireCipherField(name, meta, "encrypted_filename", "filename_nonce", required = true)
    requireCipherField(name, meta, "encrypted_sha256sum", "sha256sum_nonce", required = true)
    requireCipherField(name, meta, "encrypted_tags", "tags_nonce", required = false)
    requireCipherField(name, meta, "encrypted_password_hint", "password_hint_nonce", required = false)
    val chunkSize = meta.longish("chunk_size_bytes").let { declared ->
        if (declared > 0L) declared else CryptoFloors.chunking.plaintextChunkSizeBytes.toLong()
    }
    val maxChunk = 256L * 1024L * 1024L
    if (chunkSize <= 0L || chunkSize > maxChunk || sizeBytes <= 0L || sizeBytes > (1L shl 50)) {
        bad("has a bad chunk layout")
    }
    val overhead = aes.overheadBytes.toLong()
    val full = chunkSize + overhead
    if (chunkCount <= 0L || chunkCount > (1L shl 50) / full + 1L) {
        bad("has a bad chunk layout")
    }
    val minSize = (chunkCount - 1L) * full + overhead
    val maxSize = chunkCount * full
    if (sizeBytes < minSize || sizeBytes > maxSize) {
        bad("has a size that does not match its chunks")
    }
}

private fun requireCipherField(name: String, meta: JsonObject, cipherKey: String, nonceKey: String, required: Boolean) {
    val cipher = meta.string(cipherKey).orEmpty()
    val nonce = meta.string(nonceKey).orEmpty()
    if (cipher.isEmpty() && nonce.isEmpty()) {
        if (required) {
            throw IllegalArgumentException("$name is missing $cipherKey")
        }
        return
    }
    if (cipher.isEmpty() || nonce.isEmpty()) {
        throw IllegalArgumentException("$name has an incomplete $cipherKey")
    }
    val nonceBytes = try {
        base64ToBytes(nonce)
    } catch (_: Exception) {
        throw IllegalArgumentException("$name has a malformed $cipherKey")
    }
    val body = try {
        base64ToBytes(cipher)
    } catch (_: Exception) {
        throw IllegalArgumentException("$name has a malformed $cipherKey")
    }
    if (nonceBytes.size != CryptoFloors.chunking.aes.nonceSizeBytes || body.size < CryptoFloors.chunking.aes.tagSizeBytes) {
        throw IllegalArgumentException("$name has a malformed $cipherKey")
    }
}

private fun decryptMeta(
    meta: JsonObject,
    key: ByteArray,
    head: BundleHead,
    cipherKey: String,
    nonceKey: String,
    field: String,
): String? {
    val cipher = meta.string(cipherKey)
    val nonce = meta.string(nonceKey)
    if (cipher.isNullOrEmpty() || nonce.isNullOrEmpty()) {
        return null
    }
    return decryptMetadataField(
        key,
        base64ToBytes(nonce),
        base64ToBytes(cipher),
        buildMetadataFieldAad(head.fileId, field, head.owner),
    ).toString(Charsets.UTF_8)
}

private fun readExact(input: InputStream, size: Int): ByteArray {
    val buf = ByteArray(size)
    readExactInto(input, buf, size)
    return buf
}

private fun readExactInto(input: InputStream, buf: ByteArray, size: Int) {
    var off = 0
    while (off < size) {
        val n = input.read(buf, off, size - off)
        if (n < 0) {
            throw IllegalArgumentException("The backup ended early")
        }
        off += n
    }
}

private fun skipFully(input: InputStream, count: Long) {
    var left = count
    while (left > 0) {
        val skipped = input.skip(left)
        if (skipped <= 0) {
            if (input.read() < 0) {
                throw IllegalArgumentException("The backup ended early")
            }
            left -= 1
        } else {
            left -= skipped
        }
    }
}

private fun JsonObject.longish(key: String): Long {
    val value = this[key] ?: return 0L
    val primitive = value as? kotlinx.serialization.json.JsonPrimitive ?: return 0L
    return primitive.content.substringBefore('.').toLongOrNull() ?: 0L
}
