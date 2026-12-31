package net.arkfile.app

import java.io.File
import java.util.Random
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import net.arkfile.app.auth.LoginResult
import net.arkfile.app.auth.LoginService
import net.arkfile.app.crypto.addTag
import net.arkfile.app.crypto.utf8
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.vault.TransferStopped
import net.arkfile.app.vault.VaultService
import net.arkfile.app.vault.decryptBackup
import net.arkfile.app.vault.sha256File

class LiveInteropTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun liveCrossClientPhase() {
        val phase = System.getProperty("arkfile.live.phase").orEmpty()
        if (phase.isEmpty()) {
            return
        }
        Platform.bridge = DesktopPlatform()
        val dir = File(System.getProperty("arkfile.live.dir") ?: error("arkfile.live.dir is required"))
        dir.mkdirs()
        when (phase) {
            "setup" -> runBlocking { setupPhase(dir) }
            "download-cli" -> runBlocking { downloadCliPhase(dir) }
            else -> error("unknown live phase $phase")
        }
    }

    private suspend fun setupPhase(dir: File) {
        val server = required("arkfile.live.server")
        val username = required("arkfile.live.username")
        val password = required("arkfile.live.password")
        val customPassword = required("arkfile.live.custom.password")
        val sharePassword = required("arkfile.live.share.password")
        val hint = "kotlin-hint-$username"
        val login = LoginService()
        val http = ArkfileHttp(server)
        val registered = login.register(http, username, password)
        val pending = registered as? LoginResult.NeedTotp ?: error("registration did not require TOTP setup")
        val setup = login.beginTotpSetup(pending)
        File(dir, "totp-secret").writeText(setup.secret)
        val session = login.finishTotpSetup(pending, totpCode(setup.secret))
        val key = session.accountKey ?: error("Account Key missing after TOTP setup")
        val vault = VaultService(session.http, username)

        val accountPlain = File(dir, "kotlin-account-$username.bin")
        accountPlain.writeText("kotlin-account-payload-$username")
        vault.upload(accountPlain, key, null, null, listOf("kotlin", "interop"), {})

        val customPlain = File(dir, "kotlin-custom-$username.bin")
        customPlain.writeText("kotlin-custom-payload-$username")
        vault.upload(customPlain, key, customPassword.utf8(), hint, listOf("kotlin"), {})

        // Multi-chunk file (18 MiB) crossing the 16 MiB chunk boundary.
        val multiPlain = File(dir, "kotlin-multi-$username.bin")
        writeMultiChunkFixture(multiPlain, "kotlin-multi-payload-$username\n", 18 * 1024 * 1024)
        vault.upload(multiPlain, key, null, null, listOf("kotlin", "multichunk"), {})

        val listing = login.listOwnedFiles(session.http, key, username)
        val accountFile = listing.files.first { it.name == accountPlain.name }
        val customFile = listing.files.first { it.name == customPlain.name }
        val multiFile = listing.files.first { it.name == multiPlain.name }
        assertTrue(multiFile.sizeBytes > 18L * 1024L * 1024L, "multi-chunk listing size_bytes should include AEAD overhead")
        val multiMeta = ArkfileHttp.unwrap(session.http.get("/api/files/${multiFile.fileId}/meta", authenticated = true))
        val multiChunkCount = multiMeta["chunk_count"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L
        assertTrue(multiChunkCount >= 2L, "multi-chunk upload should span at least 2 chunks (got $multiChunkCount)")

        // Exercise live encrypted tags update (optimistic concurrency revision bump).
        val (updatedTags, updatedRev) = vault.changeTags(
            accountFile.fileId,
            key,
            accountFile.tags,
            accountFile.tagsRevision,
        ) { current -> addTag(current, "updated") }
        assertEquals(listOf("kotlin", "interop", "updated"), updatedTags)
        assertTrue(updatedRev > accountFile.tagsRevision)

        val downDir = File(dir, "kotlin-download").apply { mkdirs() }
        vault.download(accountFile.fileId, downDir, key, null, {})
        vault.download(customFile.fileId, downDir, key, customPassword.utf8(), {})
        vault.download(multiFile.fileId, downDir, key, null, {})
        assertEquals(accountPlain.readText(), File(downDir, accountPlain.name).readText())
        assertEquals(customPlain.readText(), File(downDir, customPlain.name).readText())
        assertEquals(sha256File(multiPlain), sha256File(File(downDir, multiPlain.name)))
        assertEquals(hint, vault.hint(customFile.fileId, key))

        // Exercise upload cancellation cleanup (TransferStopped must abort cleanly and delete session).
        val cancelSource = File(dir, "kotlin-cancel-$username.bin")
        writeMultiChunkFixture(cancelSource, "kotlin-cancel-payload-$username\n", 18 * 1024 * 1024)
        val statusCalls = AtomicInteger(0)
        val cancelErr = runCatching {
            vault.upload(
                cancelSource,
                key,
                null,
                null,
                emptyList(),
                onStatus = { statusCalls.incrementAndGet() },
                stop = { statusCalls.get() >= 2 },
            )
        }.exceptionOrNull()
        assertTrue(cancelErr is TransferStopped, "expected TransferStopped on cancelled upload, got $cancelErr")
        val afterCancel = login.listOwnedFiles(session.http, key, username)
        assertTrue(afterCancel.files.none { it.name == cancelSource.name }, "cancelled upload must not leave a file row")

        val share = vault.createShare(accountFile.fileId, sharePassword, key, null, null, null, {})
        val exportDir = File(dir, "kotlin-export").apply { mkdirs() }
        val bundle = vault.exportBackup(accountFile.fileId, exportDir, accountPlain.name + ".arkbackup", {})
        assertTrue(bundle.isFile)

        val state = buildJsonObject {
            put("username", username)
            put("account_file_id", accountFile.fileId)
            put("custom_file_id", customFile.fileId)
            put("multi_file_id", multiFile.fileId)
            put("account_sha256", sha256File(accountPlain))
            put("custom_sha256", sha256File(customPlain))
            put("multi_sha256", sha256File(multiPlain))
            put("account_filename", accountPlain.name)
            put("custom_filename", customPlain.name)
            put("custom_hint", hint)
            put("share_url", share.url)
            put("share_password", share.password)
            put("kotlin_bundle", bundle.absolutePath)
            put("totp_secret", setup.secret)
        }
        File(dir, "kotlin-state.json").writeText(state.toString())
        key.fill(0)
    }

    private suspend fun downloadCliPhase(dir: File) {
        val server = required("arkfile.live.server")
        val username = required("arkfile.live.username")
        val password = required("arkfile.live.password")
        val customPassword = required("arkfile.live.custom.password")
        val sharePassword = required("arkfile.live.share.password")
        val state = json.parseToJsonElement(File(dir, "cli-state.json").readText()).jsonObject

        // 1. Anonymous share reception (before login) against CLI-created share + wrong-password rejection.
        val anonVault = VaultService(ArkfileHttp(server), "anonymous")
        val shareOutDir = File(dir, "kotlin-from-cli-share").apply { mkdirs() }
        val cliShareUrl = state.primitive("cli_share_url")
        assertFails {
            anonVault.receiveShare(cliShareUrl, "WrongSharePassword-2026!", shareOutDir, allowOtherHost = false, onStatus = {})
        }
        assertEquals(0, shareOutDir.listFiles()?.size ?: 0, "wrong share password must not leave output files")
        val shareSaved = anonVault.receiveShare(cliShareUrl, sharePassword, shareOutDir, allowOtherHost = false, onStatus = {})
        assertEquals(state.primitive("cli_sha256"), sha256File(shareSaved))

        // 2. Authenticated download of CLI account file, CLI custom file + hint, tags, and both .arkbackup bundles.
        val login = LoginService()
        val http = ArkfileHttp(server)
        val pending = login.login(http, username, password) as? LoginResult.NeedTotp
            ?: error("login did not require TOTP")
        val secret = File(dir, "totp-secret").readText().trim()
        val session = login.submitCode(pending, totpCode(secret), false)
        val key = session.accountKey ?: error("Account Key missing after login")
        val vault = VaultService(session.http, username)

        val cliFileId = state.primitive("cli_file_id")
        val cliCustomFileId = state.primitive("cli_custom_file_id")
        val listing = login.listOwnedFiles(session.http, key, username)
        val cliListed = listing.files.firstOrNull { it.fileId == cliFileId }
            ?: error("Kotlin listing did not contain CLI account file")
        assertEquals(listOf("cli", "from-go"), cliListed.tags)
        assertEquals(state.primitive("cli_custom_hint"), vault.hint(cliCustomFileId, key))

        val downDir = File(dir, "kotlin-from-cli").apply { mkdirs() }
        vault.download(cliFileId, downDir, key, null, {})
        val downloaded = File(downDir, cliListed.name)
        assertTrue(downloaded.isFile, "Kotlin did not download CLI account file")
        assertEquals(state.primitive("cli_sha256"), sha256File(downloaded))

        val customDownDir = File(dir, "kotlin-from-cli-custom").apply { mkdirs() }
        val customPassBytes = customPassword.utf8()
        vault.download(cliCustomFileId, customDownDir, key, customPassBytes, {})
        val customDownloaded = customDownDir.listFiles()?.firstOrNull { it.isFile }
            ?: error("Kotlin did not download CLI custom file")
        assertEquals(state.primitive("cli_custom_sha256"), sha256File(customDownloaded))

        val cliBundle = File(state.primitive("cli_bundle"))
        val bundleOut = File(dir, "kotlin-from-cli-bundle").apply { mkdirs() }
        val saved = decryptBackup(cliBundle, bundleOut, key, null) { }
        assertEquals(state.primitive("cli_sha256"), sha256File(saved))

        val cliCustomBundle = File(state.primitive("cli_custom_bundle"))
        val customBundleOut = File(dir, "kotlin-from-cli-custom-bundle").apply { mkdirs() }
        val savedCustom = decryptBackup(cliCustomBundle, customBundleOut, key, customPassword.utf8()) { }
        assertEquals(state.primitive("cli_custom_sha256"), sha256File(savedCustom))

        customPassBytes.fill(0)
        key.fill(0)
    }

    private fun writeMultiChunkFixture(file: File, header: String, totalSize: Int) {
        val rng = Random(20260401L)
        val buf = ByteArray(1024 * 1024)
        var remaining = totalSize
        file.outputStream().use { out ->
            val prefix = header.toByteArray(Charsets.UTF_8)
            out.write(prefix)
            remaining -= prefix.size
            while (remaining > 0) {
                val n = minOf(buf.size, remaining)
                rng.nextBytes(buf)
                out.write(buf, 0, n)
                remaining -= n
            }
        }
    }

    private fun required(name: String): String {
        val value = System.getProperty(name).orEmpty()
        if (value.isEmpty()) {
            error("$name is required")
        }
        return value
    }

    private fun JsonObject.primitive(name: String) = getValue(name).jsonPrimitive.content

    private fun totpCode(secret: String): String {
        val key = base32Decode(secret)
        val counter = System.currentTimeMillis() / 1000L / 30L
        val msg = ByteArray(8)
        var value = counter
        for (i in 7 downTo 0) {
            msg[i] = (value and 0xff).toByte()
            value = value shr 8
        }
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        val hmac = mac.doFinal(msg)
        val offset = hmac.last().toInt() and 0x0f
        val binary = ((hmac[offset].toInt() and 0x7f) shl 24) or
            ((hmac[offset + 1].toInt() and 0xff) shl 16) or
            ((hmac[offset + 2].toInt() and 0xff) shl 8) or
            (hmac[offset + 3].toInt() and 0xff)
        return (binary % 1_000_000).toString().padStart(6, '0')
    }

    private fun base32Decode(secret: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val clean = secret.trim().uppercase().replace("=", "").replace(" ", "")
        var buffer = 0
        var bits = 0
        val out = ArrayList<Byte>()
        for (ch in clean) {
            val idx = alphabet.indexOf(ch)
            require(idx >= 0) { "invalid TOTP secret" }
            buffer = (buffer shl 5) or idx
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((buffer shr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }
}
