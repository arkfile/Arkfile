package net.arkfile.app

import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import io.ktor.client.HttpClient
import io.ktor.client.engine.java.Java
import io.ktor.client.plugins.HttpTimeout
import java.awt.Desktop
import java.awt.GraphicsEnvironment
import java.awt.Toolkit
import javax.swing.JFrame
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.io.ByteArrayInputStream
import java.io.File
import java.net.URI
import java.time.Duration
import java.util.Base64
import javax.imageio.ImageIO
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.swing.JFileChooser
import javax.swing.SwingUtilities
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine
import net.arkfile.app.vault.LocalFolder
import net.arkfile.app.vault.LocalSink
import net.arkfile.app.vault.PickedSource
import net.arkfile.app.vault.asFolder
import net.arkfile.app.vault.asSource

class DesktopPlatform : PlatformBridge {
    private var frame: JFrame? = null
    private var fittedHomeHeightPx = 0

    fun attach(window: JFrame) {
        frame = window
    }
    override suspend fun chooseFiles(): List<PickedSource> = suspendCancellableCoroutine { cont ->
        SwingUtilities.invokeLater {
            val chooser = JFileChooser()
            chooser.isMultiSelectionEnabled = true
            chooser.fileSelectionMode = JFileChooser.FILES_ONLY
            val result = chooser.showOpenDialog(null)
            val chosen = if (result == JFileChooser.APPROVE_OPTION) {
                chooser.selectedFiles?.toList().orEmpty().ifEmpty { listOfNotNull(chooser.selectedFile) }
            } else {
                emptyList()
            }
            if (cont.isActive) {
                cont.resume(chosen.map { it.asSource() })
            }
        }
    }

    override suspend fun chooseFile(): PickedSource? = suspendCancellableCoroutine { cont ->
        SwingUtilities.invokeLater {
            val chooser = JFileChooser()
            chooser.fileSelectionMode = JFileChooser.FILES_ONLY
            val result = chooser.showOpenDialog(null)
            val chosen = if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
            if (cont.isActive) {
                cont.resume(chosen?.asSource())
            }
        }
    }

    override suspend fun chooseFolder(startInSuggestedSaveFolder: Boolean, serverUrl: String): LocalFolder? = suspendCancellableCoroutine { cont ->
        SwingUtilities.invokeLater {
            val chooser = JFileChooser()
            chooser.fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
            if (startInSuggestedSaveFolder) {
                suggestedSaveDirectory(serverUrl)?.let { suggested ->
                    chooser.currentDirectory = suggested
                    chooser.selectedFile = suggested
                }
            }
            val result = chooser.showOpenDialog(null)
            val chosen = if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
            if (cont.isActive) {
                cont.resume(chosen?.asFolder())
            }
        }
    }

    override fun defaultSaveFolder(serverUrl: String): LocalFolder? {
        return suggestedSaveDirectory(serverUrl)?.asFolder()
    }

    private fun suggestedSaveDirectory(serverUrl: String): File? {
        return try {
            val downloads = File(System.getProperty("user.home"), "Downloads")
            val parent = if (downloads.isDirectory || downloads.mkdirs()) downloads else File(System.getProperty("user.home"))
            val dir = File(parent, net.arkfile.app.vault.hostSaveFolderName(serverUrl))
            if (!dir.exists() && !dir.mkdirs()) {
                return null
            }
            if (!dir.isDirectory) {
                return null
            }
            dir
        } catch (_: Exception) {
            null
        }
    }

    override fun rememberSaveFolder(serverUrl: String) {}

    override suspend fun createDocument(suggestedName: String): LocalSink? = suspendCancellableCoroutine { cont ->
        SwingUtilities.invokeLater {
            val chooser = JFileChooser()
            chooser.selectedFile = File(suggestedName)
            val result = chooser.showSaveDialog(null)
            val chosen = if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
            if (cont.isActive) {
                cont.resume(chosen?.let { FileDocumentSink(it) })
            }
        }
    }

    override fun copyText(value: String, sensitive: Boolean) {
        val clipboard = Toolkit.getDefaultToolkit().systemClipboard
        clipboard.setContents(StringSelection(value), null)
        if (!sensitive) {
            return
        }
        Thread {
            try {
                Thread.sleep(120_000)
                val current = clipboard.getData(DataFlavor.stringFlavor) as? String
                if (current == value) {
                    clipboard.setContents(StringSelection(""), null)
                }
            } catch (_: Exception) {
                // Leaving the clipboard unchanged is safer than clearing a later copy.
            }
        }.start()
    }

    override fun openExternal(url: String) {
        Thread {
            val commands = listOf(
                listOf("xdg-open", url),
                listOf("gio", "open", url),
            )
            for (command in commands) {
                val started = runCatching {
                    ProcessBuilder(command)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start()
                }.isSuccess
                if (started) {
                    return@Thread
                }
            }
            runCatching {
                Desktop.getDesktop().browse(URI(url))
            }
        }.start()
    }

    override fun readSetting(name: String): String? {
        return try {
            val file = File(settingsDir(), desktopSettingName(name))
            if (file.isFile) file.readText() else null
        } catch (_: Exception) {
            null
        }
    }

    override fun writeSetting(name: String, value: String) {
        try {
            val dir = settingsDir()
            dir.mkdirs()
            File(dir, desktopSettingName(name)).writeText(value)
        } catch (_: Exception) {
            // Remembering a non-secret setting is optional.
        }
    }

    override fun decodeQr(dataUri: String): ImageBitmap? {
        val encoded = dataUri.substringAfter("base64,", "")
        if (encoded.isEmpty()) {
            return null
        }
        return try {
            val image = ImageIO.read(ByteArrayInputStream(Base64.getDecoder().decode(encoded))) ?: return null
            image.toComposeImageBitmap()
        } catch (_: Exception) {
            null
        }
    }

    override fun createHttpClient(ssl: SSLContext, params: SSLParameters, loopback: Boolean): HttpClient {
        return HttpClient(Java) {
            expectSuccess = false
            install(HttpTimeout) {
                connectTimeoutMillis = 15_000
                requestTimeoutMillis = 30_000
                socketTimeoutMillis = 60_000
            }
            engine {
                protocolVersion = java.net.http.HttpClient.Version.HTTP_1_1
                config {
                    sslContext(ssl)
                    sslParameters(params)
                    connectTimeout(Duration.ofSeconds(15))
                    followRedirects(java.net.http.HttpClient.Redirect.NEVER)
                }
            }
        }
    }

    override fun beginExternalHandoff(holdMs: Long) {}

    override fun endExternalHandoff() {}

    override fun beginTransferNotice() {}

    override fun updateTransferNotice(text: String) {}

    override fun endTransferNotice() {}

    override fun fitHomeWindow(contentHeightPx: Int) {
        if (contentHeightPx <= 0 || contentHeightPx == fittedHomeHeightPx) {
            return
        }
        val window = frame ?: return
        SwingUtilities.invokeLater {
            val current = frame ?: return@invokeLater
            val decoration = (current.height - current.contentPane.height).coerceAtLeast(0)
            val area = usableDesktop()
            val height = (contentHeightPx + decoration).coerceAtMost(area.height).coerceAtLeast(current.minimumSize.height)
            val y = area.y + ((area.height - height) / 2).coerceAtLeast(0)
            current.setBounds(current.x, y, current.width, height)
            fittedHomeHeightPx = contentHeightPx
        }
    }

    private fun usableDesktop(): java.awt.Rectangle {
        val config = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
        val bounds = config.bounds
        val insets = Toolkit.getDefaultToolkit().getScreenInsets(config)
        return java.awt.Rectangle(
            bounds.x + insets.left,
            bounds.y + insets.top,
            (bounds.width - insets.left - insets.right).coerceAtLeast(1),
            (bounds.height - insets.top - insets.bottom).coerceAtLeast(1),
        )
    }

    private fun settingsDir(): File = File(System.getProperty("user.home"), ".config/arkfile")

    private fun desktopSettingName(name: String): String = when (name) {
        "server-url" -> "desktop-server-url"
        "account-key-hours" -> "desktop-account-key-hours"
        else -> name
    }
}

private class FileDocumentSink(private val file: File) : LocalSink {
    override val name: String = file.name

    override suspend fun write(block: suspend (java.io.OutputStream) -> Unit) {
        file.outputStream().use { out -> block(out) }
    }

    override fun discard() {
        if (file.exists()) {
            file.delete()
        }
    }
}
