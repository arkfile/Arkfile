package net.arkfile.app

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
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
import net.arkfile.app.crypto.sha256Hex
import net.arkfile.app.crypto.utf8
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.vault.VaultService
import net.arkfile.app.vault.decryptBackup
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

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
        val login = LoginService()
        val http = ArkfileHttp(server)
        val registered = login.register(http, username, password)
        val pending = registered as? LoginResult.NeedTotp ?: error("registration did not require TOTP setup")
        val setup = login.beginTotpSetup(pending)
        File(dir, "totp-secret").writeText(setup.secret)
        val session = login.finishTotpSetup(pending, totpCode(setup.secret))
        val key = session.accountKey ?: error("Account Key missing after TOTP setup")
        val vault = VaultService(session.http, username)

        val accountPlain = File(dir, "kotlin-account.bin")
        accountPlain.writeText("kotlin-account-payload-$username")
        vault.upload(accountPlain, key, null, null, listOf("kotlin", "interop"), {})
        val customPlain = File(dir, "kotlin-custom.bin")
        customPlain.writeText("kotlin-custom-payload-$username")
        vault.upload(customPlain, key, customPassword.utf8(), "kotlin-hint", listOf("kotlin"), {})

        val listing = login.listOwnedFiles(session.http, key, username)
        val accountFile = listing.files.first { it.name == accountPlain.name }
        val customFile = listing.files.first { it.name == customPlain.name }
        val downDir = File(dir, "kotlin-download").apply { mkdirs() }
        vault.download(accountFile.fileId, downDir, key, null, {})
        vault.download(customFile.fileId, downDir, key, customPassword.utf8(), {})
        assertEquals(accountPlain.readText(), File(downDir, accountPlain.name).readText())
        assertEquals(customPlain.readText(), File(downDir, customPlain.name).readText())

        val share = vault.createShare(accountFile.fileId, sharePassword, key, null, null, null, {})
        val exportDir = File(dir, "kotlin-export").apply { mkdirs() }
        val bundle = vault.exportBackup(accountFile.fileId, exportDir, accountPlain.name + ".arkbackup", {})
        assertTrue(bundle.isFile)

        val state = buildJsonObject {
            put("username", username)
            put("account_file_id", accountFile.fileId)
            put("custom_file_id", customFile.fileId)
            put("account_sha256", sha256Hex(accountPlain.readBytes()))
            put("custom_sha256", sha256Hex(customPlain.readBytes()))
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
        val state = json.parseToJsonElement(File(dir, "cli-state.json").readText()).jsonObject
        val login = LoginService()
        val http = ArkfileHttp(server)
        val pending = login.login(http, username, password) as? LoginResult.NeedTotp
            ?: error("login did not require TOTP")
        val secret = File(dir, "totp-secret").readText().trim()
        val session = login.submitCode(pending, totpCode(secret), false)
        val key = session.accountKey ?: error("Account Key missing after login")
        val vault = VaultService(session.http, username)
        val cliFileId = state.primitive("cli_file_id")
        val downDir = File(dir, "kotlin-from-cli").apply { mkdirs() }
        vault.download(cliFileId, downDir, key, null, {})
        val downloaded = downDir.listFiles()?.firstOrNull { it.isFile } ?: error("Kotlin did not download the CLI file")
        assertEquals(state.primitive("cli_sha256"), sha256Hex(downloaded.readBytes()))

        val cliBundle = File(state.primitive("cli_bundle"))
        val bundleOut = File(dir, "kotlin-from-cli-bundle").apply { mkdirs() }
        val saved = decryptBackup(cliBundle, bundleOut, key, null) { }
        assertEquals(state.primitive("cli_sha256"), sha256Hex(saved.readBytes()))
        key.fill(0)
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
