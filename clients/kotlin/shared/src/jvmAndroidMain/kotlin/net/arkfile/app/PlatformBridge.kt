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
    suspend fun chooseFolder(): LocalFolder?
    suspend fun createDocument(suggestedName: String): LocalSink?
    fun copyText(value: String, sensitive: Boolean)
    fun openExternal(url: String)
    fun readSetting(name: String): String?
    fun writeSetting(name: String, value: String)
    fun decodeQr(dataUri: String): ImageBitmap?
    fun createHttpClient(ssl: SSLContext, params: SSLParameters, loopback: Boolean): HttpClient
    fun beginExternalHandoff()
    fun endExternalHandoff()
    fun beginTransferNotice()
    fun endTransferNotice()
}

object Platform {
    lateinit var bridge: PlatformBridge
}
