package net.arkfile.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.CompletableDeferred
import net.arkfile.app.ui.AppModel
import net.arkfile.app.ui.ArkfileApp

class MainActivity : ComponentActivity(), AndroidHost {
    private lateinit var model: AppModel
    private var documentsWait: CompletableDeferred<List<android.net.Uri>>? = null
    private var folderWait: CompletableDeferred<android.net.Uri?>? = null
    private var createWait: CompletableDeferred<android.net.Uri?>? = null
    private var handoffUntil = 0L
    private val holdHandler = Handler(Looper.getMainLooper())
    private val lockAfterHold = Runnable {
        if (!isChangingConfigurations && ::model.isInitialized) {
            model.lock()
        }
    }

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
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        System.setProperty("arkfile.android", "true")
        Platform.bridge = AndroidPlatform(applicationContext, this)
        val app = application as ArkfileApplication
        model = app.model ?: AppModel().also { app.model = it }
        setContent {
            ArkfileApp(model)
        }
    }

    override fun onResume() {
        super.onResume()
        holdHandler.removeCallbacks(lockAfterHold)
        handoffUntil = 0L
    }

    override fun onStop() {
        super.onStop()
        if (isChangingConfigurations || !::model.isInitialized) {
            return
        }
        val remaining = handoffUntil - System.currentTimeMillis()
        if (remaining > 0L) {
            holdHandler.removeCallbacks(lockAfterHold)
            holdHandler.postDelayed(lockAfterHold, remaining)
            return
        }
        model.lock()
    }

    override fun onDestroy() {
        holdHandler.removeCallbacks(lockAfterHold)
        super.onDestroy()
    }

    override fun beginHandoff() {
        handoffUntil = System.currentTimeMillis() + HANDOFF_HOLD_MS
    }

    override fun endHandoff() {
        handoffUntil = 0L
        holdHandler.removeCallbacks(lockAfterHold)
    }

    override suspend fun openDocuments(multiple: Boolean): List<android.net.Uri> {
        val wait = CompletableDeferred<List<android.net.Uri>>()
        documentsWait = wait
        if (multiple) {
            openDocuments.launch(arrayOf("*/*"))
        } else {
            openOneDocument.launch(arrayOf("*/*"))
        }
        return wait.await()
    }

    override suspend fun openFolder(): android.net.Uri? {
        val wait = CompletableDeferred<android.net.Uri?>()
        folderWait = wait
        openFolderTree.launch(null)
        return wait.await()
    }

    override suspend fun createDocument(suggestedName: String): android.net.Uri? {
        val wait = CompletableDeferred<android.net.Uri?>()
        createWait = wait
        createDocumentFile.launch(suggestedName)
        return wait.await()
    }

    override fun startTransferNotice() {
        startForegroundService(android.content.Intent(this, TransferService::class.java))
    }

    override fun stopTransferNotice() {
        stopService(android.content.Intent(this, TransferService::class.java))
    }

    override fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < 33) {
            return
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
            return
        }
        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    companion object {
        private const val HANDOFF_HOLD_MS = 15L * 60L * 1000L
    }
}
