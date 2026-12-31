package net.arkfile.app

import androidx.compose.ui.graphics.ImageBitmap
import io.ktor.client.HttpClient
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import net.arkfile.app.vault.LocalFolder
import net.arkfile.app.vault.LocalSink
import net.arkfile.app.vault.PickedSource

interface PlatformBridge {
    suspend fun chooseFiles(): List<PickedSource>
    suspend fun chooseFile(): PickedSource?
    suspend fun chooseFolder(startInSuggestedSaveFolder: Boolean = false, serverUrl: String = ""): LocalFolder?
    fun defaultSaveFolder(serverUrl: String): LocalFolder?
    fun rememberSaveFolder(serverUrl: String)
    suspend fun createDocument(suggestedName: String): LocalSink?
    fun copyText(value: String, sensitive: Boolean)
    fun openExternal(url: String)
    fun readSetting(name: String): String?
    fun writeSetting(name: String, value: String)
    fun decodeQr(dataUri: String): ImageBitmap?
    fun createHttpClient(ssl: SSLContext, params: SSLParameters, loopback: Boolean): HttpClient
    fun beginExternalHandoff(holdMs: Long = PICKER_HANDOFF_MS)
    fun endExternalHandoff()
    fun beginTransferNotice()
    fun updateTransferNotice(text: String)
    fun endTransferNotice()
    fun fitHomeWindow(contentHeightPx: Int) {}
}

const val PICKER_HANDOFF_MS = 15L * 60L * 1000L
const val PAYMENT_HANDOFF_MS = 2L * 60L * 60L * 1000L

object Platform {
    lateinit var bridge: PlatformBridge
}
