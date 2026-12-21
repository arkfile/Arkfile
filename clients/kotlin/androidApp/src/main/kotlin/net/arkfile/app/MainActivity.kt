package net.arkfile.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.CompletableDeferred
import net.arkfile.app.ui.AppModel
import net.arkfile.app.ui.ArkfileApp

class MainActivity : ComponentActivity(), AndroidHost {
    override var handoff: Boolean = false
    private lateinit var model: AppModel
    private var documentsWait: CompletableDeferred<List<Uri>>? = null
    private var folderWait: CompletableDeferred<Uri?>? = null
    private var createWait: CompletableDeferred<Uri?>? = null

    private val openDocuments = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        documentsWait?.complete(uris)
        documentsWait = null
    }
    private val openOneDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        documentsWait?.complete(listOfNotNull(uri))
        documentsWait = null
    }
    private val openFolderTree = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        folderWait?.complete(uri)
        folderWait = null
    }
    private val createDocumentFile = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        createWait?.complete(uri)
        createWait = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        System.setProperty("arkfile.android", "true")
        Platform.bridge = AndroidPlatform(applicationContext, this)
        model = AppModel()
        setContent {
            ArkfileApp(model)
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !handoff && ::model.isInitialized) {
            model.lock()
        }
    }

    override suspend fun openDocuments(multiple: Boolean): List<Uri> {
        val wait = CompletableDeferred<List<Uri>>()
        documentsWait = wait
        if (multiple) {
            openDocuments.launch(arrayOf("*/*"))
        } else {
            openOneDocument.launch(arrayOf("*/*"))
        }
        return wait.await()
    }

    override suspend fun openFolder(): Uri? {
        val wait = CompletableDeferred<Uri?>()
        folderWait = wait
        openFolderTree.launch(null)
        return wait.await()
    }

    override suspend fun createDocument(suggestedName: String): Uri? {
        val wait = CompletableDeferred<Uri?>()
        createWait = wait
        createDocumentFile.launch(suggestedName)
        return wait.await()
    }

    fun startTransferNotice() {
        startForegroundService(Intent(this, TransferService::class.java))
    }

    fun stopTransferNotice() {
        stopService(Intent(this, TransferService::class.java))
    }
}
