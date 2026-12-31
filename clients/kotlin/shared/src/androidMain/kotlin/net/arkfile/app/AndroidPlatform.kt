package net.arkfile.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.documentfile.provider.DocumentFile
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.HttpTimeout
import java.io.InputStream
import java.io.OutputStream
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.X509TrustManager
import net.arkfile.app.http.LoopbackTrust
import net.arkfile.app.vault.LocalFolder
import net.arkfile.app.vault.LocalSink
import net.arkfile.app.vault.PickedSource
import net.arkfile.app.vault.hasArkbackupMagic
import net.arkfile.app.vault.saveFolderSettingName
import net.arkfile.app.vault.uniqueName
import okhttp3.ConnectionSpec
import okhttp3.Protocol
import okhttp3.TlsVersion

class AndroidPlatform(
    private val context: Context,
    private val host: AndroidHost,
) : PlatformBridge {
    private val clipboardHandler = Handler(Looper.getMainLooper())
    private var clipboardClear: Runnable? = null
    private var lastFolderUri: Uri? = null

    override suspend fun chooseFiles(): List<PickedSource> {
        return host.openDocuments(multiple = true).map { uriSource(it) }
    }

    override suspend fun chooseFile(): PickedSource? {
        return host.openDocuments(multiple = false).firstOrNull()?.let { uriSource(it) }
    }

    override suspend fun chooseFolder(startInSuggestedSaveFolder: Boolean, serverUrl: String): LocalFolder? {
        val start = if (startInSuggestedSaveFolder) {
            readSetting(saveFolderSettingName(serverUrl))?.let { runCatching { Uri.parse(it) }.getOrNull() }
        } else {
            null
        }
        val uri = host.openFolder(start) ?: return null
        val folder = openPersistedFolder(uri) ?: return null
        lastFolderUri = uri
        return folder
    }

    override fun rememberSaveFolder(serverUrl: String) {
        val uri = lastFolderUri ?: return
        writeSetting(saveFolderSettingName(serverUrl), uri.toString())
    }

    override fun defaultSaveFolder(serverUrl: String): LocalFolder? {
        val saved = readSetting(saveFolderSettingName(serverUrl)) ?: return null
        return try {
            openPersistedFolder(Uri.parse(saved))
        } catch (_: Exception) {
            null
        }
    }

    private fun openPersistedFolder(uri: Uri): LocalFolder? {
        try {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        } catch (err: SecurityException) {
            throw IllegalStateException("This folder cannot be kept open. Choose it again, or pick another folder.", err)
        }
        val tree = DocumentFile.fromTreeUri(context, uri) ?: return null
        if (!tree.canWrite()) {
            return null
        }
        return SafFolder(context, tree)
    }

    override suspend fun createDocument(suggestedName: String): LocalSink? {
        val uri = host.createDocument(suggestedName) ?: return null
        return SafSink(context, uri, suggestedName)
    }

    override fun copyText(value: String, sensitive: Boolean) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Arkfile", value)
        if (sensitive && Build.VERSION.SDK_INT >= 33) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        clipboardClear?.let { clipboardHandler.removeCallbacks(it) }
        clipboardClear = null
        if (!sensitive) {
            return
        }
        val clear = Runnable {
            try {
                val current = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                if (current == value) {
                    clipboard.clearPrimaryClip()
                }
            } catch (_: Exception) {
                // Leaving the clipboard unchanged is safer than clearing a later copy.
            }
        }
        clipboardClear = clear
        clipboardHandler.postDelayed(clear, 120_000)
    }

    override fun openExternal(url: String) {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }

    override fun readSetting(name: String): String? {
        return context.getSharedPreferences("arkfile", Context.MODE_PRIVATE).getString(name, null)
    }

    override fun writeSetting(name: String, value: String) {
        context.getSharedPreferences("arkfile", Context.MODE_PRIVATE).edit().putString(name, value).apply()
    }

    override fun decodeQr(dataUri: String): ImageBitmap? {
        val encoded = dataUri.substringAfter("base64,", "")
        if (encoded.isEmpty()) {
            return null
        }
        return try {
            val bytes = Base64.getDecoder().decode(encoded)
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
        } catch (_: Exception) {
            null
        }
    }

    override fun createHttpClient(ssl: SSLContext, params: SSLParameters, loopback: Boolean): HttpClient {
        val trust = if (loopback) {
            LoopbackTrust
        } else {
            systemTrust()
        }
        return HttpClient(OkHttp) {
            expectSuccess = false
            install(HttpTimeout) {
                connectTimeoutMillis = 15_000
                requestTimeoutMillis = 30_000
                socketTimeoutMillis = 60_000
            }
            engine {
                config {
                    sslSocketFactory(ssl.socketFactory, trust)
                    if (loopback) {
                        hostnameVerifier { hostname, _ ->
                            hostname.equals("localhost", ignoreCase = true) ||
                                hostname == "127.0.0.1" ||
                                hostname == "::1"
                        }
                    }
                    protocols(listOf(Protocol.HTTP_1_1))
                    followRedirects(false)
                    followSslRedirects(false)
                    connectionSpecs(
                        listOf(
                            ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                                .tlsVersions(TlsVersion.TLS_1_3)
                                .cipherSuites(
                                    "TLS_AES_128_GCM_SHA256",
                                    "TLS_AES_256_GCM_SHA384",
                                    "TLS_CHACHA20_POLY1305_SHA256",
                                )
                                .build(),
                        ),
                    )
                }
            }
        }
    }

    override fun beginExternalHandoff(holdMs: Long) {
        host.beginHandoff(holdMs)
    }

    override fun endExternalHandoff() {
        host.endHandoff()
    }

    override fun beginTransferNotice() {
        host.requestNotificationPermission()
        host.startTransferNotice()
    }

    override fun updateTransferNotice(text: String) {
        host.updateTransferNotice(text)
    }

    override fun endTransferNotice() {
        host.stopTransferNotice()
    }

    private fun uriSource(uri: Uri): PickedSource {
        val resolver = context.contentResolver
        var name = "upload"
        var length = -1L
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIndex >= 0) {
                    name = cursor.getString(nameIndex) ?: name
                }
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) {
                    length = cursor.getLong(sizeIndex)
                }
            }
        }
        if (length < 0L) {
            length = resolver.openInputStream(uri)?.use { input -> countBytes(input) } ?: 0L
        }
        return PickedSource(name, length) {
            resolver.openInputStream(uri) ?: throw IllegalStateException("Could not open $name")
        }
    }
}

interface AndroidHost {
    fun beginHandoff(holdMs: Long)
    fun endHandoff()
    fun startTransferNotice()
    fun updateTransferNotice(text: String)
    fun stopTransferNotice()
    fun requestNotificationPermission()
    suspend fun openDocuments(multiple: Boolean): List<Uri>
    suspend fun openFolder(startAt: Uri? = null): Uri?
    suspend fun createDocument(suggestedName: String): Uri?
}

private class SafFolder(
    private val context: Context,
    private val tree: DocumentFile,
) : LocalFolder {
    override val label: String = tree.name ?: "folder"

    override fun listNames(): List<String> = tree.listFiles().mapNotNull { it.name }

    override fun source(name: String): PickedSource? {
        val file = tree.findFile(name) ?: return null
        if (!file.isFile) {
            return null
        }
        return documentSource(file)
    }

    override fun listBackupSources(): List<PickedSource> {
        return tree.listFiles().filter { file ->
            file.isFile && (
                file.name.orEmpty().endsWith(".arkbackup", ignoreCase = true) ||
                    hasArkbackupMagic(documentSource(file))
                )
        }.sortedBy { it.name }.map { documentSource(it) }
    }

    override fun reserve(filename: String): LocalSink {
        val name = uniqueName(listNames().toSet(), filename)
        val created = tree.createFile("application/octet-stream", name)
            ?: throw IllegalStateException("Could not create $name")
        return SafSink(context, created.uri, created.name ?: name)
    }

    override fun readText(name: String): String? {
        val file = tree.findFile(name) ?: return null
        return context.contentResolver.openInputStream(file.uri)?.bufferedReader()?.use { it.readText() }
    }

    override fun writeText(name: String, text: String) {
        tree.findFile(name)?.delete()
        val created = tree.createFile("application/json", name)
            ?: throw IllegalStateException("Could not write $name")
        context.contentResolver.openOutputStream(created.uri, "w")?.use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
        } ?: throw IllegalStateException("Could not write $name")
    }

    private fun documentSource(file: DocumentFile): PickedSource {
        val name = file.name ?: "file"
        val length = if (file.length() > 0L) file.length() else -1L
        return PickedSource(name, length) {
            context.contentResolver.openInputStream(file.uri) ?: throw IllegalStateException("Could not open $name")
        }
    }
}

private class SafSink(
    private val context: Context,
    private val uri: Uri,
    override val name: String,
) : LocalSink {
    override suspend fun write(block: suspend (OutputStream) -> Unit) {
        var ok = false
        try {
            context.contentResolver.openOutputStream(uri, "w")?.use { out -> block(out) }
                ?: throw IllegalStateException("Could not write $name")
            ok = true
        } finally {
            if (!ok) {
                discard()
            }
        }
    }

    override fun discard() {
        DocumentFile.fromSingleUri(context, uri)?.delete()
    }
}

private fun countBytes(input: InputStream): Long {
    val buf = ByteArray(64 * 1024)
    var total = 0L
    while (true) {
        val n = input.read(buf)
        if (n < 0) {
            break
        }
        total += n
    }
    return total
}

private fun systemTrust(): X509TrustManager {
    val factory = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm())
    factory.init(null as java.security.KeyStore?)
    return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
}

@Suppress("unused")
private fun unusedCert(chain: Array<out X509Certificate>?) = chain
