package net.arkfile.app

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetSocketAddress
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import net.arkfile.app.auth.LoginService
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AesGcm
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.deriveShareKey
import net.arkfile.app.crypto.encryptChunk
import net.arkfile.app.crypto.encryptMetadataField
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.randomBytes
import net.arkfile.app.crypto.sha256Hex
import net.arkfile.app.crypto.shareEnvelopeAad
import net.arkfile.app.crypto.toBase64
import net.arkfile.app.crypto.utf8
import net.arkfile.app.http.ApiException
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.vault.VaultService

class ClientSecurityFlowTest {
    private fun startLoopbackHttps(handler: (HttpExchange) -> Unit): Pair<HttpsServer, String> {
        val keystoreFile = File.createTempFile("arkfile-test-tls", ".p12")
        keystoreFile.delete()
        val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
        val proc = ProcessBuilder(
            keytool,
            "-genkeypair",
            "-alias", "test",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-storetype", "PKCS12",
            "-keystore", keystoreFile.absolutePath,
            "-storepass", "changeit",
            "-keypass", "changeit",
            "-dname", "CN=127.0.0.1",
            "-ext", "SAN=IP:127.0.0.1,DNS:localhost",
            "-validity", "1",
        ).redirectErrorStream(true).start()
        val output = proc.inputStream.bufferedReader().readText()
        check(proc.waitFor() == 0) { "keytool failed: $output" }

        val ks = KeyStore.getInstance("PKCS12")
        keystoreFile.inputStream().use { ks.load(it, "changeit".toCharArray()) }
        keystoreFile.delete()

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, "changeit".toCharArray())
        val ssl = SSLContext.getInstance("TLSv1.3")
        ssl.init(kmf.keyManagers, null, null)

        val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.httpsConfigurator = HttpsConfigurator(ssl)
        server.executor = Executors.newFixedThreadPool(4)
        server.createContext("/") { ex ->
            try {
                handler(ex)
            } finally {
                ex.close()
            }
        }
        server.start()
        return server to "https://127.0.0.1:${server.address.port}"
    }

    private fun respondJson(ex: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.write(bytes)
    }

    private fun respondBytes(ex: HttpExchange, status: Int, body: ByteArray) {
        ex.responseHeaders.add("Content-Type", "application/octet-stream")
        ex.sendResponseHeaders(status, body.size.toLong())
        ex.responseBody.write(body)
    }

    @Test
    fun singleFlightRefreshHandlesConcurrent401sOnce() = runBlocking {
        Platform.bridge = DesktopPlatform()
        val refreshCalls = AtomicInteger(0)
        val (server, origin) = startLoopbackHttps { ex ->
            when (ex.requestURI.path) {
                "/api/refresh" -> {
                    refreshCalls.incrementAndGet()
                    Thread.sleep(80)
                    respondJson(ex, 200, """{"success":true,"data":{"token":"fresh-access","refresh_token":"fresh-refresh"}}""")
                }
                "/api/files" -> {
                    if (ex.requestHeaders.getFirst("Authorization") == "Bearer fresh-access") {
                        respondJson(ex, 200, """{"files":[],"has_more":false}""")
                    } else {
                        respondJson(ex, 401, """{"error":"token_expired","message":"expired"}""")
                    }
                }
                else -> respondJson(ex, 404, """{"error":"not_found"}""")
            }
        }
        try {
            val http = ArkfileHttp(origin)
            http.accessToken = "stale-access"
            http.refreshToken = "old-refresh"
            val results = listOf(
                async { http.get("/api/files", authenticated = true) },
                async { http.get("/api/files", authenticated = true) },
            ).awaitAll()
            assertEquals(2, results.size)
            assertEquals(1, refreshCalls.get())
            assertEquals("fresh-access", http.accessToken)
            assertEquals("fresh-refresh", http.refreshToken)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun sessionEndedCodesClearSessionWithoutRefreshing() = runBlocking {
        Platform.bridge = DesktopPlatform()
        for (code in listOf("session_idle", "session_absolute")) {
            val refreshCalls = AtomicInteger(0)
            val endedCode = AtomicReference<String?>(null)
            val (server, origin) = startLoopbackHttps { ex ->
                when (ex.requestURI.path) {
                    "/api/refresh" -> {
                        refreshCalls.incrementAndGet()
                        respondJson(ex, 200, """{"success":true,"data":{"token":"x","refresh_token":"y"}}""")
                    }
                    else -> respondJson(ex, 401, """{"error":"$code","message":"ended"}""")
                }
            }
            try {
                val http = ArkfileHttp(origin)
                http.accessToken = "tok"
                http.refreshToken = "ref"
                http.onSessionEnded = { err -> endedCode.set(err.errorCode) }
                val err = assertFailsWith<ApiException> {
                    http.get("/api/files", authenticated = true)
                }
                assertEquals(code, err.errorCode)
                assertEquals(code, endedCode.get())
                assertEquals(0, refreshCalls.get())
                assertNull(http.accessToken)
                assertNull(http.refreshToken)
            } finally {
                server.stop(0)
            }
        }
    }

    @Test
    fun reregistrationVerifierAbortsOnMissingOrWrongPasswordAndProceedsOnMatch() = runBlocking {
        Platform.bridge = DesktopPlatform()
        val username = "rereguser2026"
        val realPassword = "CorrectReregPassword-2026!"
        val wrongPassword = "WrongReregPassword-2026!"
        val salt = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val realKey = deriveAccountKey(realPassword.utf8(), salt)
        val fileId = "00112233-4455-6677-8899-aabbccddeeff"
        val (encName, nameNonce) = encryptMetadataField("important.pdf", realKey, fileId, AAD_FIELD_FILENAME, username)
        realKey.fill(0)

        var mode = "missing_verifier"
        val reregisterCalls = AtomicInteger(0)
        val (server, origin) = startLoopbackHttps { ex ->
            when (ex.requestURI.path) {
                "/api/config/opaque" -> respondJson(ex, 200, """{"server_id":"localhost"}""")
                "/api/config/argon2", "/api/config/password-requirements", "/api/config/chunking", "/api/config/file-tags" ->
                    respondJson(ex, 404, """{}""")
                "/api/opaque/login/response" -> {
                    val body = when (mode) {
                        "missing_verifier" -> """{"error":"account_requires_reregistration","message":"rereg","data":{"file_count":1,"reregistration_token":"tok"}}"""
                        else -> """{"error":"account_requires_reregistration","message":"rereg","data":{"file_count":1,"reregistration_token":"tok","account_kdf_profile":1,"account_kdf_salt":"${salt.toBase64()}","verifier":{"file_id":"$fileId","owner_username":"$username","encrypted_filename":"$encName","filename_nonce":"$nameNonce"}}}"""
                    }
                    respondJson(ex, 409, body)
                }
                "/api/opaque/reregister/response" -> {
                    reregisterCalls.incrementAndGet()
                    respondJson(ex, 500, """{"error":"stop_after_verify","message":"verifier passed"}""")
                }
                else -> respondJson(ex, 404, """{}""")
            }
        }
        try {
            val login = LoginService()
            val http = ArkfileHttp(origin)

            // 1. Missing verifier must abort before touching /api/opaque/reregister/response.
            mode = "missing_verifier"
            assertFailsWith<IllegalArgumentException> {
                login.login(http, username, realPassword)
            }
            assertEquals(0, reregisterCalls.get())

            // 2. Wrong password fails verifier decryption and aborts before re-registration.
            mode = "valid_verifier"
            assertFailsWith<IllegalArgumentException> {
                login.login(http, username, wrongPassword)
            }
            assertEquals(0, reregisterCalls.get())

            // 3. Matching password unlocks the verifier and proceeds to /api/opaque/reregister/response.
            val stopErr = assertFailsWith<ApiException> {
                login.login(http, username, realPassword)
            }
            assertEquals("stop_after_verify", stopErr.errorCode)
            assertEquals(1, reregisterCalls.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun receiveShareRefreshesPolicyAndTicketAndDeletesCorruptOutput() = runBlocking {
        Platform.bridge = DesktopPlatform()
        val shareId = "ShareOfflineFlowTestId000000000000000000001"
        val fileId = "22334455-6677-4888-9999-aabbccddeeff"
        val sharePassword = "OfflineSharePassword-2026!"
        val salt = randomBytes(32)
        val fek = randomBytes(32)
        val downloadToken = randomBytes(32).toBase64()
        val chunk0Plain = "chunk-zero-content-".toByteArray()
        val chunk1Plain = "chunk-one-content".toByteArray()
        val fullPlain = chunk0Plain + chunk1Plain
        val fullSha = sha256Hex(fullPlain)
        val encChunk0 = encryptChunk(chunk0Plain, fek, fileId, 0, 2)
        val encChunk1 = encryptChunk(chunk1Plain, fek, fileId, 1, 2)
        val badChunk1 = encryptChunk("corrupted-chunk-1".toByteArray(), fek, fileId, 1, 2)

        val shareKey = deriveShareKey(sharePassword.utf8(), salt)
        val plainEnvelope = buildJsonObject {
            put("fek", JsonPrimitive(fek.toBase64()))
            put("download_token", JsonPrimitive(downloadToken))
            put("filename", JsonPrimitive("shared-doc.txt"))
            put("size_bytes", JsonPrimitive((encChunk0.size + encChunk1.size).toLong()))
            put("sha256", JsonPrimitive(fullSha))
            put("kdf_params", buildJsonObject {
                put("algorithm", JsonPrimitive("argon2id"))
                put("m_kib", JsonPrimitive(CryptoFloors.argon2.memoryCostKiB))
                put("t", JsonPrimitive(CryptoFloors.argon2.timeCost))
                put("p", JsonPrimitive(CryptoFloors.argon2.parallelism))
                put("dk", JsonPrimitive(CryptoFloors.argon2.keyLength))
            })
        }.toString().utf8()
        val encryptedEnvelope = AesGcm.encryptPrefixed(shareKey, plainEnvelope, shareEnvelopeAad(shareId, fileId)).toBase64()
        shareKey.fill(0)
        fek.fill(0)

        val argonPolicyCalls = AtomicInteger(0)
        val ticketCalls = AtomicInteger(0)
        var serveCorruptSecondChunk = false
        val (server, origin) = startLoopbackHttps { ex ->
            when (ex.requestURI.path) {
                "/api/config/argon2" -> {
                    argonPolicyCalls.incrementAndGet()
                    respondJson(ex, 200, """{"memoryCostKiB":65536,"timeCost":3,"parallelism":1,"keyLength":32,"variant":"Argon2id"}""")
                }
                "/api/public/shares/$shareId/envelope" ->
                    respondJson(ex, 200, """{"file_id":"$fileId","salt":"${salt.toBase64()}","encrypted_envelope":"$encryptedEnvelope"}""")
                "/api/public/shares/$shareId/ticket" -> {
                    val count = ticketCalls.incrementAndGet()
                    respondJson(ex, 200, """{"success":true,"data":{"ticket":"ticket-$count"}}""")
                }
                "/api/public/shares/$shareId/metadata" ->
                    respondJson(ex, 200, """{"success":true,"data":{"chunk_count":2}}""")
                "/api/public/shares/$shareId/chunks/0" ->
                    respondBytes(ex, 200, encChunk0)
                "/api/public/shares/$shareId/chunks/1" -> {
                    val ticket = ex.requestHeaders.getFirst("X-Share-Ticket")
                    if (ticket == "ticket-1") {
                        respondJson(ex, 403, """{"error":"ticket_expired","message":"expired"}""")
                    } else if (serveCorruptSecondChunk) {
                        respondBytes(ex, 200, badChunk1)
                    } else {
                        respondBytes(ex, 200, encChunk1)
                    }
                }
                else -> respondJson(ex, 404, """{}""")
            }
        }
        val outDir = File.createTempFile("arkfile-share-flow", "").apply {
            delete()
            mkdirs()
        }
        try {
            val vault = VaultService(ArkfileHttp(origin), "anonymous")
            val saved = vault.receiveShare("$origin/shared/$shareId", sharePassword, outDir, allowOtherHost = false, onStatus = { })
            assertEquals("shared-doc.txt", saved.name)
            assertEquals(fullPlain.decodeToString(), saved.readText())
            assertTrue(argonPolicyCalls.get() >= 1, "receiveShare must refresh /api/config/argon2")
            assertEquals(2, ticketCalls.get(), "receiveShare must refresh share ticket on chunk 403")

            // Corrupted plaintext failing SHA-256 verification must not leave a file behind.
            val corruptDir = File(outDir, "corrupt").apply { mkdirs() }
            serveCorruptSecondChunk = true
            assertFailsWith<IllegalStateException> {
                vault.receiveShare("$origin/shared/$shareId", sharePassword, corruptDir, allowOtherHost = false, onStatus = { })
            }
            assertEquals(0, corruptDir.listFiles()?.size ?: 0, "failed SHA-256 share download must delete partial file")

            // Verify getOctetInto reuses the same ByteArray when Content-Length fits.
            val directHttp = ArkfileHttp(origin)
            val (buf0, len0) = directHttp.getOctetInto("/api/public/shares/$shareId/chunks/0", null, authenticated = false)
            assertEquals(encChunk0.size, len0)
            val (buf1, len1) = directHttp.getOctetInto("/api/public/shares/$shareId/chunks/0", buf0, authenticated = false)
            assertEquals(encChunk0.size, len1)
            assertTrue(buf0 === buf1, "getOctetInto must reuse caller buffer when capacity fits")
        } finally {
            server.stop(0)
            outDir.deleteRecursively()
        }
    }
}
