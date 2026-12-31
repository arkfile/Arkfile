package net.arkfile.app.http

import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.utils.io.readAvailable
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.contentType
import java.io.File
import java.net.InetAddress
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class ApiException(
    val status: Int,
    val errorCode: String?,
    message: String,
    val data: JsonObject? = null,
) : Exception(message)

class ArkfileHttp(rawOrigin: String) {
    val origin: String = rawOrigin.trim().trimEnd('/')
    private val host: String
    private val loopback: Boolean
    private val client: HttpClient
    private val refreshMutex = Mutex()
    private var generation = 0

    var accessToken: String? = null
    var refreshToken: String? = null
    var onSessionEnded: ((ApiException) -> Unit)? = null

    init {
        val uri = try {
            URI(origin)
        } catch (err: Exception) {
            throw IllegalArgumentException("Server URL is not valid")
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) {
            throw IllegalArgumentException("The server URL must use https")
        }
        val parsedHost = uri.host?.trim().orEmpty()
        if (parsedHost.isEmpty()) {
            throw IllegalArgumentException("The server URL is missing a host")
        }
        host = parsedHost
        AlphaGuards.refuseProduction(parsedHost)
        loopback = isLoopback(parsedHost)
        client = buildClient()
    }

    fun clearSession() {
        accessToken = null
        refreshToken = null
    }

    suspend fun get(path: String, authenticated: Boolean = false): JsonObject {
        return exchange(HttpMethod.Get, path, null, authenticated)
    }

    suspend fun post(path: String, body: JsonObject, bearer: String? = null, authenticated: Boolean = false): JsonObject {
        return exchange(HttpMethod.Post, path, body, authenticated, bearer)
    }

    suspend fun put(path: String, body: JsonObject, bearer: String? = null, authenticated: Boolean = true): JsonObject {
        return exchange(HttpMethod.Put, path, body, authenticated, bearer)
    }

    suspend fun delete(path: String) {
        exchange(HttpMethod.Delete, path, null, authenticated = true)
    }

    suspend fun refreshIfExpiring(thresholdMs: Long = 5L * 60L * 1000L) {
        val token = accessToken ?: return
        val exp = jwtExpiryMillis(token) ?: return
        if (exp - System.currentTimeMillis() > thresholdMs) {
            return
        }
        refreshMutex.withLock {
            val current = accessToken ?: return@withLock
            val still = jwtExpiryMillis(current) ?: return@withLock
            if (still - System.currentTimeMillis() <= thresholdMs) {
                when (val outcome = doRefresh()) {
                    RefreshOutcome.Ok -> generation += 1
                    is RefreshOutcome.Ended -> {
                        finishSession(outcome.error)
                        throw outcome.error
                    }
                    is RefreshOutcome.Transient -> throw outcome.error
                }
            }
        }
    }

    suspend fun postOctet(path: String, bytes: ByteArray, extraHeaders: Map<String, String> = emptyMap()): JsonObject {
        val response = sendRaw(HttpMethod.Post, path, bytes, extraHeaders, authenticated = true, longTransfer = true)
        if (response.status.value !in 200..299) {
            throw parse(response)
        }
        return parseOk(response)
    }

    suspend fun getOctet(path: String, extraHeaders: Map<String, String> = emptyMap(), authenticated: Boolean = true): ByteArray {
        val (buf, len) = getOctetInto(path, null, extraHeaders, authenticated)
        return if (buf.size == len) buf else buf.copyOf(len)
    }

    /**
     * Downloads a binary response into a Content-Length-sized ByteArray (reusing
     * [reuseBuf] when its capacity suffices) to avoid Ktor's growing-buffer
     * power-of-two doubling on 16 MiB + 28 B encrypted chunks.
     */
    suspend fun getOctetInto(
        path: String,
        reuseBuf: ByteArray?,
        extraHeaders: Map<String, String> = emptyMap(),
        authenticated: Boolean = true,
    ): Pair<ByteArray, Int> {
        val response = sendRaw(HttpMethod.Get, path, null, extraHeaders, authenticated, longTransfer = true)
        if (response.status.value !in 200..299) {
            throw parse(response)
        }
        return readResponseBytes(response, reuseBuf)
    }

    private suspend fun readResponseBytes(response: HttpResponse, reuseBuf: ByteArray?): Pair<ByteArray, Int> {
        val maxChunkBytes = 256L * 1024L * 1024L + 1024L
        val declared = response.headers["Content-Length"]?.toLongOrNull()
        if (declared != null && declared in 0L..maxChunkBytes) {
            val size = declared.toInt()
            val buf = if (reuseBuf != null && reuseBuf.size >= size) reuseBuf else ByteArray(size)
            val channel = response.bodyAsChannel()
            var offset = 0
            while (offset < size) {
                val n = channel.readAvailable(buf, offset, size - offset)
                if (n < 0) {
                    throw java.io.EOFException("Response ended early after $offset of $size bytes")
                }
                offset += n
            }
            val extra = ByteArray(1)
            if (channel.readAvailable(extra, 0, 1) > 0) {
                throw IllegalStateException("Response exceeded declared Content-Length $size")
            }
            return buf to size
        }
        val bytes = response.bodyAsBytes()
        return bytes to bytes.size
    }

    suspend fun getOctetToFile(path: String, dest: File, authenticated: Boolean = true) {
        try {
            dest.outputStream().use { out ->
                getOctetToStream(path, out, authenticated)
            }
        } catch (err: Exception) {
            dest.delete()
            throw err
        }
    }

    suspend fun getOctetToStream(
        path: String,
        dest: java.io.OutputStream,
        authenticated: Boolean = true,
        stop: () -> Boolean = { false },
    ) {
        val response = sendRaw(HttpMethod.Get, path, null, emptyMap(), authenticated, longTransfer = true)
        if (response.status.value !in 200..299) {
            throw parse(response)
        }
        val channel = response.bodyAsChannel()
        val buffer = ByteArray(1024 * 1024)
        while (!channel.isClosedForRead) {
            if (stop()) {
                throw net.arkfile.app.vault.TransferStopped()
            }
            val n = channel.readAvailable(buffer)
            if (n == -1) {
                break
            }
            if (n > 0) {
                dest.write(buffer, 0, n)
            }
        }
    }

    suspend fun logout() {
        val refresh = refreshToken
        val access = accessToken
        clearSession()
        if (access.isNullOrEmpty() || refresh.isNullOrEmpty()) {
            return
        }
        try {
            post(
                "/api/logout",
                buildJsonObject { put("refresh_token", JsonPrimitive(refresh)) },
                bearer = access,
            )
        } catch (_: Exception) {
            // Local session is already gone. A failed logout must not keep the token.
        }
    }

    private suspend fun exchange(
        method: HttpMethod,
        path: String,
        body: JsonObject?,
        authenticated: Boolean,
        bearer: String? = null,
    ): JsonObject {
        val seen = generation
        val first = send(method, path, body, bearer ?: if (authenticated) accessToken else null)
        if (authenticated && first.status.value == 401) {
            val failure = parse(first)
            if (isSessionEnded(failure.errorCode)) {
                finishSession(failure)
                throw failure
            }
            val outcome = refreshMutex.withLock {
                if (generation != seen) {
                    RefreshOutcome.Ok
                } else {
                    val refreshed = doRefresh()
                    if (refreshed is RefreshOutcome.Ok) {
                        generation += 1
                    }
                    refreshed
                }
            }
            when (outcome) {
                RefreshOutcome.Ok -> {
                    if (accessToken.isNullOrEmpty()) {
                        finishSession(failure)
                        throw failure
                    }
                    val second = send(method, path, body, accessToken)
                    if (second.status.value in 200..299) {
                        return parseOk(second)
                    }
                    val secondFailure = parse(second)
                    if (second.status.value == 401) {
                        finishSession(secondFailure)
                    }
                    throw secondFailure
                }
                is RefreshOutcome.Ended -> {
                    finishSession(outcome.error)
                    throw outcome.error
                }
                is RefreshOutcome.Transient -> throw outcome.error
            }
        }
        if (first.status.value !in 200..299) {
            throw parse(first)
        }
        return parseOk(first)
    }

    private fun finishSession(error: ApiException) {
        clearSession()
        val notice = if (isSessionEnded(error.errorCode)) {
            error
        } else {
            ApiException(error.status, "session_logged_out", sessionEndedMessage("session_logged_out"), error.data)
        }
        onSessionEnded?.invoke(notice)
    }

    private suspend fun doRefresh(): RefreshOutcome {
        val refresh = refreshToken ?: return RefreshOutcome.Ended(
            ApiException(401, "session_logged_out", sessionEndedMessage("session_logged_out")),
        )
        val response = try {
            send(
                HttpMethod.Post,
                "/api/refresh",
                buildJsonObject { put("refresh_token", JsonPrimitive(refresh)) },
                bearer = null,
            )
        } catch (err: Exception) {
            return RefreshOutcome.Transient(err)
        }
        if (response.status.value == 401) {
            val failure = parse(response)
            val ended = if (isSessionEnded(failure.errorCode)) {
                failure
            } else {
                ApiException(401, "session_logged_out", sessionEndedMessage("session_logged_out"), failure.data)
            }
            return RefreshOutcome.Ended(ended)
        }
        if (response.status.value !in 200..299) {
            return RefreshOutcome.Transient(parse(response))
        }
        val data = unwrap(parseOk(response))
        val nextAccess = data.string("token")
        val nextRefresh = data.string("refresh_token")
        if (nextAccess.isNullOrEmpty() || nextRefresh.isNullOrEmpty()) {
            return RefreshOutcome.Transient(ApiException(response.status.value, null, "The session refresh was incomplete"))
        }
        accessToken = nextAccess
        refreshToken = nextRefresh
        return RefreshOutcome.Ok
    }

    private suspend fun sendRaw(
        method: HttpMethod,
        path: String,
        bytes: ByteArray?,
        extraHeaders: Map<String, String>,
        authenticated: Boolean,
        longTransfer: Boolean,
    ): HttpResponse {
        val seen = generation
        var bearer = if (authenticated) accessToken else null
        var response = sendBytes(method, path, bytes, extraHeaders, bearer, longTransfer)
        if (authenticated && response.status.value == 401) {
            val failure = parse(response)
            if (isSessionEnded(failure.errorCode)) {
                finishSession(failure)
                throw failure
            }
            val outcome = refreshMutex.withLock {
                if (generation != seen) {
                    RefreshOutcome.Ok
                } else {
                    val refreshed = doRefresh()
                    if (refreshed is RefreshOutcome.Ok) {
                        generation += 1
                    }
                    refreshed
                }
            }
            when (outcome) {
                RefreshOutcome.Ok -> {
                    if (accessToken.isNullOrEmpty()) {
                        finishSession(failure)
                        throw failure
                    }
                }
                is RefreshOutcome.Ended -> {
                    finishSession(outcome.error)
                    throw outcome.error
                }
                is RefreshOutcome.Transient -> throw outcome.error
            }
            bearer = accessToken
            response = sendBytes(method, path, bytes, extraHeaders, bearer, longTransfer)
            if (response.status.value == 401) {
                val again = parse(response)
                finishSession(again)
                throw again
            }
        }
        return response
    }

    private suspend fun sendBytes(
        method: HttpMethod,
        path: String,
        bytes: ByteArray?,
        extraHeaders: Map<String, String>,
        bearer: String?,
        longTransfer: Boolean,
    ): HttpResponse {
        return client.request("$origin$path") {
            this.method = method
            if (bearer != null) {
                header("Authorization", "Bearer $bearer")
            }
            extraHeaders.forEach { (name, value) -> header(name, value) }
            if (bytes != null) {
                contentType(ContentType.Application.OctetStream)
                setBody(bytes)
            }
            if (longTransfer) {
                timeout {
                    requestTimeoutMillis = 300_000
                    socketTimeoutMillis = 300_000
                }
            }
        }
    }

    private suspend fun send(method: HttpMethod, path: String, body: JsonObject?, bearer: String?): HttpResponse {
        return client.request("$origin$path") {
            this.method = method
            if (bearer != null) {
                header("Authorization", "Bearer $bearer")
            }
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body.toString())
            }
        }
    }

    private suspend fun parseOk(response: HttpResponse): JsonObject {
        val text = response.bodyAsText()
        if (text.isBlank()) {
            return JsonObject(emptyMap())
        }
        return json.parseToJsonElement(text).jsonObject
    }

    private suspend fun parse(response: HttpResponse): ApiException {
        val text = try {
            response.bodyAsText()
        } catch (_: Exception) {
            ""
        }
        var code: String? = null
        var data: JsonObject? = null
        var message = text.ifBlank { "Request failed (${response.status.value})" }
        try {
            val root = json.parseToJsonElement(text).jsonObject
            code = root.string("error")
            message = root.string("message") ?: message
            data = root["data"] as? JsonObject
        } catch (_: Exception) {
            // Non-JSON bodies stay as text.
        }
        return ApiException(response.status.value, code, message, data)
    }

    private fun buildClient(): HttpClient {
        val ssl = SSLContext.getInstance("TLSv1.3")
        if (loopback) {
            ssl.init(null, arrayOf<TrustManager>(LoopbackTrust), SecureRandom())
        } else {
            ssl.init(null, null, SecureRandom())
        }
        val params = SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
            cipherSuites = arrayOf(
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
            )
            endpointIdentificationAlgorithm = if (loopback) "" else "HTTPS"
        }
        applyNamedGroups(params)
        return net.arkfile.app.Platform.bridge.createHttpClient(ssl, params, loopback)
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        private val sessionEnded = setOf("session_idle", "session_absolute", "session_logged_out")

        fun isSessionEnded(code: String?): Boolean = code != null && code in sessionEnded

        fun sessionEndedMessage(code: String?): String = when (code) {
            "session_idle" -> "Your session ended after 6 hours without activity. Please log in again."
            "session_absolute" -> "Your session ended 24 hours after you signed in. Please log in again."
            else -> "This session is no longer valid. Please log in again."
        }

        fun browserHttpsUrl(raw: String): String {
            val uri = try {
                URI(raw.trim())
            } catch (_: Exception) {
                throw IllegalArgumentException("That link is not a valid https URL")
            }
            if (!uri.scheme.equals("https", ignoreCase = true) || uri.host.isNullOrBlank()) {
                throw IllegalArgumentException("Only https links can be opened in the browser")
            }
            return uri.toASCIIString()
        }

        fun unwrap(root: JsonObject): JsonObject = root["data"]?.jsonObject ?: root

        fun jwtExpiryMillis(token: String): Long? {
            val part = token.split('.').getOrNull(1) ?: return null
            val padded = part + "=".repeat((4 - part.length % 4) % 4)
            val payload = try {
                java.util.Base64.getUrlDecoder().decode(padded)
            } catch (_: Exception) {
                return null
            }
            val root = try {
                json.parseToJsonElement(payload.toString(Charsets.UTF_8)).jsonObject
            } catch (_: Exception) {
                return null
            }
            val exp = root["exp"]?.jsonPrimitive?.content?.toLongOrNull() ?: return null
            return exp * 1000L
        }

        fun isLoopback(host: String): Boolean {
            if (host.equals("localhost", ignoreCase = true) || host.equals("::1", ignoreCase = true)) {
                return true
            }
            return try {
                val address = InetAddress.getByName(host)
                address.isLoopbackAddress && host == address.hostAddress
            } catch (_: Exception) {
                false
            }
        }

        private fun applyNamedGroups(params: SSLParameters) {
            val method = try {
                SSLParameters::class.java.getMethod("setNamedGroups", Array<String>::class.java)
            } catch (_: NoSuchMethodException) {
                return
            }
            try {
                method.invoke(params, arrayOf("X25519MLKEM768", "secp384r1"))
            } catch (_: Exception) {
                try {
                    method.invoke(params, arrayOf("secp384r1"))
                } catch (_: Exception) {
                    // The JVM keeps its default TLS 1.3 groups.
                }
            }
        }
    }
}

private sealed class RefreshOutcome {
    object Ok : RefreshOutcome()
    data class Ended(val error: ApiException) : RefreshOutcome()
    data class Transient(val error: Exception) : RefreshOutcome()
}

fun JsonObject.string(key: String): String? {
    val value = this[key] ?: return null
    val primitive = value as? JsonPrimitive ?: return null
    return primitive.content
}

internal object LoopbackTrust : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}
