package net.arkfile.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.SubcomposeLayout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import net.arkfile.app.account.AccountDesk
import net.arkfile.app.account.ContactRow
import net.arkfile.app.account.FactorRow
import net.arkfile.app.account.PlanChoice
import net.arkfile.app.auth.LoginResult
import net.arkfile.app.auth.LoginService
import net.arkfile.app.auth.MfaMethod
import net.arkfile.app.auth.SecurityKeyBegin
import net.arkfile.app.auth.SignedIn
import net.arkfile.app.auth.TotpSetup
import net.arkfile.app.auth.VaultFile
import net.arkfile.app.crypto.base64ToBytes
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.fileHasAllTags
import net.arkfile.app.crypto.parseAndAddTags
import net.arkfile.app.crypto.parseAndCanonicalizeTags
import net.arkfile.app.crypto.parseFilterTags
import net.arkfile.app.crypto.plaintextLength
import net.arkfile.app.crypto.registerSecurityKey
import net.arkfile.app.crypto.removeTag
import net.arkfile.app.crypto.replaceTag
import net.arkfile.app.crypto.privateCopy
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.validateSharePassword
import net.arkfile.app.crypto.SecurityKeys
import net.arkfile.app.crypto.webAuthnLabelError
import net.arkfile.app.crypto.validateCustomPassword
import net.arkfile.app.vault.MANIFEST_NAME
import net.arkfile.app.vault.ShareGone
import net.arkfile.app.vault.TransferStopped
import net.arkfile.app.vault.checkBackupManifest
import net.arkfile.app.vault.createBackupManifest
import net.arkfile.app.vault.decryptBackup
import net.arkfile.app.vault.readBundleHead
import net.arkfile.app.vault.sha256Source
import net.arkfile.app.vault.CreatedShare
import net.arkfile.app.vault.HostMismatch
import net.arkfile.app.vault.ShareRow
import net.arkfile.app.vault.VaultService
import net.arkfile.app.vault.LocalFolder
import net.arkfile.app.vault.PickedSource
import net.arkfile.app.PAYMENT_HANDOFF_MS
import net.arkfile.app.PICKER_HANDOFF_MS
import net.arkfile.app.Platform
import net.arkfile.app.http.ApiException
import net.arkfile.app.vault.hostSaveFolderName
import net.arkfile.app.http.ArkfileHttp
import net.arkfile.app.http.string

private const val IDLE_LOCK_MS = 15L * 60L * 1000L

class AppModel {
    var serverUrl by mutableStateOf(readServerUrl())
    var username by mutableStateOf("")
    var password by mutableStateOf("")
    var code by mutableStateOf("")
    var busy by mutableStateOf(false)
    var status by mutableStateOf("")
    var error by mutableStateOf<String?>(null)
    var screen by mutableStateOf(Screen.Home)
    var registering by mutableStateOf(false)
    var documentPath by mutableStateOf("faq.html")
    var documentReturn by mutableStateOf(Screen.Home)
    var browserPrompt by mutableStateOf<String?>(null)
    var browserHoldMs by mutableStateOf(PICKER_HANDOFF_MS)

    fun openDocument(path: String) {
        documentReturn = if (screen == Screen.Document) documentReturn else screen
        documentPath = path
        screen = Screen.Document
    }
    var session by mutableStateOf<SignedIn?>(null)
    var pending by mutableStateOf<LoginResult.NeedTotp?>(null)
    var setup by mutableStateOf<TotpSetup?>(null)
    var keyEnrollment by mutableStateOf<SecurityKeyBegin?>(null)
    var keyLabel by mutableStateOf("")
    var codesSaved by mutableStateOf(false)
    var useCustom by mutableStateOf(false)
    var customPassword by mutableStateOf("")
    var hint by mutableStateOf("")
    var uploadTags by mutableStateOf("")
    var shares by mutableStateOf<List<ShareRow>>(emptyList())
    var shareTarget by mutableStateOf<VaultFile?>(null)
    var sharePassword by mutableStateOf("")
    var shareCustomPassword by mutableStateOf("")
    var createdShare by mutableStateOf<CreatedShare?>(null)
    var confirmDelete by mutableStateOf<VaultFile?>(null)
    var confirmDeleteSelected by mutableStateOf(false)
    var customDownload by mutableStateOf<VaultFile?>(null)
    var customDownloadPassword by mutableStateOf("")
    var customDownloadHint by mutableStateOf("")
    var receiveUrl by mutableStateOf("")
    var receivePassword by mutableStateOf("")
    var receiveBlocked by mutableStateOf(false)
    var hostWarning by mutableStateOf<String?>(null)
    var uploadAnyway by mutableStateOf(false)
    var shareExpiry by mutableStateOf("1440")
    var shareLimit by mutableStateOf("")
    var tagFilter by mutableStateOf("")
    var selectedIds by mutableStateOf(setOf<String>())
    var accountKeyHours by mutableStateOf(readAccountKeyHours())
    var transferring by mutableStateOf(false)
    var addingFactor by mutableStateOf(false)
    var factors by mutableStateOf<List<FactorRow>>(emptyList())
    var removeFactorId by mutableStateOf<String?>(null)
    var revealedCodes by mutableStateOf<List<String>>(emptyList())
    var contactName by mutableStateOf("")
    var contactNotes by mutableStateOf("")
    var contactRows by mutableStateOf(listOf(ContactRow("email", "", "")))
    var billingSummary by mutableStateOf("")
    var plans by mutableStateOf<List<PlanChoice>>(emptyList())
    var invoiceAmount by mutableStateOf("")
    var invoiceId by mutableStateOf("")
    var invoiceNote by mutableStateOf("")
    var confirmRevokeAll by mutableStateOf(false)
    var verifiedHash by mutableStateOf<String?>(null)
    var secretPrompt by mutableStateOf<String?>(null)
    var secretEntry by mutableStateOf("")
    var recoveryCode by mutableStateOf("")
    var replaceSecurityKey by mutableStateOf(false)
    var filesAnchor by mutableStateOf(0)
    var uploadAnchor by mutableStateOf(0)
    var sharesAnchor by mutableStateOf(0)
    private var lastActivity = System.currentTimeMillis()
    private var unlockedAt = 0L
    private val service = LoginService()
    private val stopTransfer = AtomicBoolean(false)
    private var secretWait: CompletableDeferred<String?>? = null
    private var downloadRest = listOf<VaultFile>()
    private var downloadDirectory: LocalFolder? = null
    private var exportRest = listOf<VaultFile>()
    private var exportDirectory: LocalFolder? = null
    private var uploadRest = listOf<PickedSource>()
    private var uploadCustom: ByteArray? = null
    private var uploadHint: String? = null
    private var uploadTagList: List<String> = emptyList()
    private val keyGuard = Any()
    private val workJob = SupervisorJob()
    val workScope = CoroutineScope(workJob + Dispatchers.Main.immediate)
    private var invoiceWatchStarted = false

    init {
        launch { watchIdle() }
    }

    fun launch(block: suspend () -> Unit) {
        workScope.launch { block() }
    }

    fun ensureInvoiceWatch() {
        if (invoiceId.isEmpty() || session == null || invoiceWatchStarted) {
            return
        }
        invoiceWatchStarted = true
        launch {
            try {
                watchInvoice()
            } finally {
                invoiceWatchStarted = false
            }
        }
    }

    fun noteActivity() {
        lastActivity = System.currentTimeMillis()
    }

    fun markUnlocked() {
        unlockedAt = System.currentTimeMillis()
        noteActivity()
    }

    suspend fun watchIdle() {
        while (true) {
            delay(15_000)
            val current = session
            val now = System.currentTimeMillis()
            val idle = now - lastActivity > IDLE_LOCK_MS
            val expired = unlockedAt > 0L && now - unlockedAt > accountKeyHours.coerceIn(1, 4) * 60L * 60L * 1000L
            if (current?.accountKey != null && (idle || expired)) {
                lock()
            }
        }
    }

    fun chooseAccountKeyHours(hours: Int) {
        val next = hours.coerceIn(1, 4)
        accountKeyHours = next
        writeAccountKeyHours(next)
        markUnlocked()
    }

    suspend fun login(registering: Boolean) {
        if (busy) {
            return
        }
        noteActivity()
        error = null
        busy = true
        status = if (registering) "Creating account..." else "Authenticating..."
        val url = serverUrl.trim()
        val name = username.trim()
        val secret = password
        password = ""
        try {
            val http = ArkfileHttp(url)
            http.onSessionEnded = { endLocalSession() }
            saveServerUrl(url)
            val result = withContext(Dispatchers.Default) {
                if (registering) service.register(http, name, secret) else service.login(http, name, secret)
            }
            apply(result)
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun submitTotp(backup: Boolean) {
        val current = pending ?: return
        if (busy) {
            return
        }
        noteActivity()
        error = null
        busy = true
        status = "Verifying..."
        val entered = code
        code = ""
        try {
            val signedIn = withContext(Dispatchers.Default) {
                service.submitCode(current, entered, backup)
            }
            pending = null
            session = signedIn
            screen = Screen.Vault
            status = ""
        } catch (err: ApiException) {
            if (!service.rejectedMfaCode(err)) {
                pending = null
                screen = Screen.Home
            }
            error = err.userMessage()
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun startSetup() {
        val current = pending ?: return
        if (busy) {
            return
        }
        busy = true
        status = "Preparing authenticator app setup..."
        error = null
        try {
            setup = withContext(Dispatchers.IO) { service.beginTotpSetup(current) }
            codesSaved = false
            screen = Screen.Setup
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun startSecurityKey() {
        val current = pending ?: return
        if (!SecurityKeys.available()) {
            error = "This device cannot use a security key. Use an authenticator app, or sign in with a backup code."
            return
        }
        if (busy) {
            return
        }
        busy = true
        status = "Preparing security key enrollment..."
        error = null
        try {
            keyEnrollment = withContext(Dispatchers.IO) { service.beginSecurityKeySetup(current) }
            keyLabel = ""
            codesSaved = false
            screen = Screen.SecurityKey
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun enrollSecurityKey() {
        if (addingFactor) {
            enrollAdditionalKey()
            return
        }
        val current = pending ?: return
        val begun = keyEnrollment ?: return
        val labelError = webAuthnLabelError(keyLabel)
        if (labelError != null) {
            error = labelError
            return
        }
        if (busy) {
            return
        }
        busy = true
        error = null
        status = "Touch your security key when prompted..."
        val label = keyLabel.trim()
        try {
            val signedIn = withContext(Dispatchers.IO) {
                val credential = registerSecurityKey(begun.options, current.http.origin)
                service.finishSecurityKeySetup(current, credential, label)
            }
            pending = null
            keyEnrollment = null
            session = signedIn
            screen = Screen.Vault
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    private suspend fun enrollAdditionalKey() {
        val current = session ?: return
        val begun = keyEnrollment ?: return
        val labelError = webAuthnLabelError(keyLabel)
        if (labelError != null) {
            error = labelError
            return
        }
        if (busy) return
        busy = true
        error = null
        status = "Touch your security key when prompted..."
        val label = keyLabel.trim()
        try {
            withContext(Dispatchers.IO) {
                val credential = registerSecurityKey(begun.options, current.http.origin)
                AccountDesk(current.http).finishAddSecurityKey(credential, label)
            }
            addingFactor = false
            keyEnrollment = null
            screen = Screen.Account
            status = "Security key enrolled."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    private suspend fun finishAdditionalTotp() {
        val current = session ?: return
        if (busy || !codesSaved) return
        busy = true
        status = "Verifying..."
        error = null
        val entered = code
        code = ""
        try {
            withContext(Dispatchers.IO) { AccountDesk(current.http).finishAddTotp(entered) }
            addingFactor = false
            setup = null
            screen = Screen.Account
            status = "Authenticator app enrolled."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun submitSecurityKey(method: MfaMethod) {
        val current = pending ?: return
        if (busy) {
            return
        }
        busy = true
        error = null
        status = "Touch your security key when prompted..."
        try {
            val signedIn = withContext(Dispatchers.IO) {
                service.finishSecurityKeyLogin(current, method)
            }
            pending = null
            session = signedIn
            screen = Screen.Vault
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun finishSetup() {
        if (addingFactor) {
            finishAdditionalTotp()
            return
        }
        val current = pending ?: return
        if (busy || !codesSaved) {
            return
        }
        busy = true
        status = "Verifying..."
        error = null
        val entered = code
        code = ""
        try {
            val signedIn = withContext(Dispatchers.Default) {
                service.finishTotpSetup(current, entered)
            }
            pending = null
            setup = null
            session = signedIn
            screen = Screen.Vault
            status = ""
        } catch (err: ApiException) {
            if (!service.rejectedMfaCode(err)) {
                pending = null
                setup = null
                screen = Screen.Home
            }
            error = err.userMessage()
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    fun lock() {
        synchronized(keyGuard) {
            session?.accountKey?.scrub()
            session = session?.copy(accountKey = null)
        }
        if (session != null && !transferring) {
            screen = Screen.Locked
            status = ""
        } else if (session != null) {
            status = "The account key locked. The file already in progress will finish."
        }
    }

    private fun copyAccountKey(): ByteArray? = synchronized(keyGuard) {
        val key = session?.accountKey ?: return null
        return try {
            key.privateCopy()
        } catch (_: Exception) {
            null
        }
    }

    private fun endLocalSession() {
        val current: SignedIn?
        val pendingLogin: LoginResult.NeedTotp?
        synchronized(keyGuard) {
            current = session
            pendingLogin = pending
            session = null
            pending = null
            current?.accountKey?.scrub()
            pendingLogin?.password?.scrub()
        }
        setup = null
        keyEnrollment = null
        uploadCustom?.scrub()
        uploadCustom = null
        uploadHint = null
        uploadTagList = emptyList()
        uploadRest = emptyList()
        downloadRest = emptyList()
        exportRest = emptyList()
        transferring = false
        invoiceId = ""
        invoiceNote = ""
        screen = Screen.Home
    }

    suspend fun unlock(secret: String) {
        val current = session ?: return
        if (busy) {
            return
        }
        busy = true
        status = "Deriving the account key..."
        error = null
        val bytes = secret.utf8()
        try {
            service.refreshPolicy(current.http)
            val key = withContext(Dispatchers.Default) {
                val meta = net.arkfile.app.http.ArkfileHttp.unwrap(
                    current.http.get("/api/auth/crypto-metadata", authenticated = true),
                )
                val salt = net.arkfile.app.crypto.base64ToBytes(meta.string("account_kdf_salt").orEmpty())
                try {
                    net.arkfile.app.crypto.deriveAccountKey(bytes, salt)
                } finally {
                    salt.scrub()
                }
            }
            if (!passwordOpensVault(current, key)) {
                key.scrub()
                error = "The password does not match this account's files. Nothing was changed."
                status = ""
                return
            }
            session = current.copy(accountKey = key)
            screen = Screen.Vault
            status = ""
            markUnlocked()
            reloadFiles()
            if (downloadRest.isNotEmpty()) {
                continueDownloads()
            } else if (uploadRest.isNotEmpty()) {
                continueUploads()
            }
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            bytes.scrub()
            busy = false
        }
    }

    suspend fun logout() {
        val current = session
        endLocalSession()
        status = ""
        try {
            current?.http?.logout()
        } catch (_: Exception) {
            current?.http?.clearSession()
        }
    }

    private suspend fun passwordOpensVault(current: SignedIn, key: ByteArray): Boolean {
        if (current.files.isEmpty()) {
            return true
        }
        var missing = 0
        for (file in current.files) {
            try {
                VaultService(current.http, current.username).accountKeyUnlocks(file.fileId, key)
                return true
            } catch (err: ApiException) {
                if (err.status == 404) {
                    missing += 1
                    continue
                }
                throw err
            } catch (_: IllegalArgumentException) {
                return false
            } catch (_: java.security.GeneralSecurityException) {
                return false
            }
        }
        return missing == current.files.size
    }

    suspend fun uploadFiles() {
        val current = session ?: return
        if (!current.approved) {
            error = "This account is waiting for approval. File uploads stay closed until then."
            return
        }
        if (copyAccountKey() == null) {
            error = "Unlock the account key before uploading."
            return
        }
        if (busy) return
        status = ""
        Platform.bridge.beginExternalHandoff()
        val chosen = try {
            Platform.bridge.chooseFiles()
        } finally {
            Platform.bridge.endExternalHandoff()
        }
        if (chosen.isEmpty()) return
        val custom = if (useCustom) customPassword else ""
        if (useCustom) {
            val check = validateCustomPassword(custom)
            if (!check.meetsRequirement) {
                error = check.reasons.joinToString(" ")
                return
            }
        }
        if (!uploadAnyway) {
            reloadFiles()
            val known = session?.files ?: current.files
            val duplicates = mutableListOf<String>()
            for (file in chosen) {
                val digest = withContext(Dispatchers.IO) {
                    VaultService(current.http, current.username).sha256Of(file)
                }
                if (known.any { it.sha256.equals(digest, ignoreCase = true) && it.sha256.isNotEmpty() }) {
                    duplicates += file.name
                }
            }
            if (duplicates.isNotEmpty()) {
                error = "Already in the vault: ${duplicates.joinToString(", ")}. Check Upload anyway to send another copy."
                return
            }
        }
        uploadCustom?.scrub()
        uploadCustom = if (useCustom) custom.utf8() else null
        customPassword = ""
        uploadHint = if (useCustom) hint else null
        hint = ""
        uploadTagList = if (uploadTags.isBlank()) {
            emptyList()
        } else {
            try {
                parseAndCanonicalizeTags(uploadTags)
            } catch (err: Exception) {
                error = err.message ?: "Those tags are not valid."
                return
            }
        }
        uploadTags = ""
        uploadRest = chosen
        stopTransfer.set(false)
        continueUploads()
    }

    private suspend fun continueUploads() {
        val current = session ?: return
        transferring = true
        busy = true
        error = null
        try {
            while (uploadRest.isNotEmpty()) {
                if (stopTransfer.get()) {
                    status = queueNote("Upload stopped.", uploadRest.map { it.name })
                    uploadRest = emptyList()
                    return
                }
                val key = copyAccountKey()
                if (key == null) {
                    screen = Screen.Locked
                    status = queueNote("The account key is locked. Unlock to continue.", uploadRest.map { it.name })
                    return
                }
                val file = uploadRest.first()
                val rest = uploadRest.drop(1)
                try {
                    withContext(Dispatchers.IO) {
                        VaultService(current.http, current.username).upload(
                            file,
                            key,
                            uploadCustom,
                            uploadHint,
                            uploadTagList,
                            { report(it) },
                            { stopTransfer.get() },
                        )
                    }
                    uploadRest = rest
                } catch (err: TransferStopped) {
                    uploadRest = emptyList()
                    status = queueNote("Upload cancelled.", rest.map { it.name })
                    return
                } catch (err: Exception) {
                    error = "${file.name}: ${err.userMessage()}"
                    if (session != null) {
                        uploadRest = rest
                        status = queueNote("Stopped.", rest.map { it.name })
                    }
                    return
                } finally {
                    key.scrub()
                }
            }
            reloadFiles()
            status = "Upload finished."
        } finally {
            if (uploadRest.isEmpty()) {
                uploadCustom?.scrub()
                uploadCustom = null
                uploadHint = null
                uploadTagList = emptyList()
                uploadTags = ""
            }
            busy = false
            transferring = uploadRest.isNotEmpty() || downloadRest.isNotEmpty() || customDownload != null || exportRest.isNotEmpty()
        }
    }

    fun requestStop() {
        stopTransfer.set(true)
    }

    suspend fun downloadFile(file: VaultFile) {
        val current = session ?: return
        if (!current.approved) {
            error = "This account is waiting for approval. File downloads stay closed until then."
            return
        }
        if (current.accountKey == null) {
            error = "Unlock the account key before downloading."
            return
        }
        if (busy) return
        status = ""
        val directory = chooseSaveFolder() ?: return
        downloadDirectory = directory
        downloadRest = listOf(file)
        stopTransfer.set(false)
        continueDownloads()
    }

    suspend fun downloadSelected() {
        val current = session ?: return
        val files = current.files.filter { it.fileId in selectedIds }
        if (files.isEmpty()) {
            error = "Select at least one file."
            return
        }
        if (!current.approved || current.accountKey == null) {
            error = "Unlock an approved account before downloading."
            return
        }
        if (busy) return
        status = ""
        val directory = chooseSaveFolder() ?: return
        downloadDirectory = directory
        downloadRest = files
        stopTransfer.set(false)
        continueDownloads()
    }

    private suspend fun continueDownloads() {
        val current = session ?: return
        val directory = downloadDirectory ?: return
        transferring = true
        try {
            while (downloadRest.isNotEmpty()) {
                if (stopTransfer.get()) {
                    status = queueNote("Download stopped.", downloadRest.map { it.name })
                    downloadRest = emptyList()
                    return
                }
                val key = copyAccountKey()
                if (key == null) {
                    screen = Screen.Locked
                    status = queueNote("The account key is locked. Unlock to continue.", downloadRest.map { it.name })
                    return
                }
                val file = downloadRest.first()
                val rest = downloadRest.drop(1)
                try {
                    if (file.passwordType == "custom") {
                        downloadRest = rest
                        status = ""
                        customDownload = file
                        customDownloadPassword = ""
                        customDownloadHint = withContext(Dispatchers.IO) {
                            runCatching { VaultService(current.http, current.username).hint(file.fileId, key).orEmpty() }.getOrDefault("")
                        }
                        return
                    }
                    busy = true
                    error = null
                    try {
                        withContext(Dispatchers.IO) {
                            VaultService(current.http, current.username).download(
                                file.fileId,
                                directory,
                                key,
                                null,
                                { report(it) },
                                { stopTransfer.get() },
                            )
                        }
                        downloadRest = rest
                    } catch (err: TransferStopped) {
                        downloadRest = emptyList()
                        status = "Download cancelled."
                        return
                    } catch (err: Exception) {
                        error = "${file.name}: ${err.userMessage()}"
                        if (session != null) {
                            status = queueNote("Stopped.", rest.map { it.name })
                            downloadRest = emptyList()
                        }
                        return
                    } finally {
                        busy = false
                    }
                } finally {
                    key.scrub()
                }
            }
            status = "Download finished."
            downloadDirectory = null
        } finally {
            transferring = downloadRest.isNotEmpty() || customDownload != null || exportRest.isNotEmpty()
        }
    }

    fun cancelQueuedTransfer() {
        stopTransfer.set(true)
        downloadRest = emptyList()
        exportRest = emptyList()
        uploadRest = emptyList()
        uploadCustom?.scrub()
        uploadCustom = null
        uploadHint = null
        uploadTagList = emptyList()
        customDownload = null
        if (!busy) {
            transferring = false
        }
        status = "Transfer cancelled."
    }

    suspend fun finishCustomDownload() {
        val current = session ?: return
        val file = customDownload ?: return
        val key = copyAccountKey() ?: run {
            error = "Unlock the account key before downloading."
            screen = Screen.Locked
            return
        }
        val directory = downloadDirectory ?: chooseSaveFolder() ?: run {
            key.scrub()
            return
        }
        downloadDirectory = directory
        val secret = customDownloadPassword
        customDownloadPassword = ""
        val bytes = secret.utf8()
        busy = true
        error = null
        status = ""
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).download(
                    file.fileId,
                    directory,
                    key,
                    bytes,
                    { report(it) },
                    { stopTransfer.get() },
                )
            }
            customDownload = null
            if (downloadRest.isNotEmpty()) {
                continueDownloads()
            } else {
                status = "Download finished."
                downloadDirectory = null
            }
        } catch (err: TransferStopped) {
            customDownload = null
            downloadRest = emptyList()
            status = "Download cancelled."
        } catch (err: Exception) {
            error = "${file.name}: ${err.userMessage()}"
            status = queueNote("Stopped.", downloadRest.map { it.name })
            downloadRest = emptyList()
        } finally {
            bytes.scrub()
            key.scrub()
            busy = false
        }
    }

    suspend fun deleteFile(file: VaultFile) {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).delete(file.fileId)
            }
            confirmDelete = null
            selectedIds = selectedIds - file.fileId
            reloadFiles()
            status = "File deleted."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun deleteSelected() {
        val current = session ?: return
        if (!current.approved) {
            error = "This account is waiting for approval. File deletes stay closed until then."
            return
        }
        val files = current.files.filter { it.fileId in selectedIds }
        if (files.isEmpty()) {
            error = "Select at least one file."
            return
        }
        if (busy) return
        busy = true
        error = null
        confirmDeleteSelected = false
        val deleted = mutableListOf<String>()
        try {
            for (file in files) {
                status = "Deleting ${file.name}..."
                withContext(Dispatchers.IO) {
                    VaultService(current.http, current.username).delete(file.fileId)
                }
                deleted += file.fileId
            }
            selectedIds = selectedIds - deleted.toSet()
            reloadFiles()
            status = if (deleted.size == 1) "File deleted." else "Deleted ${deleted.size} files."
        } catch (err: Exception) {
            selectedIds = selectedIds - deleted.toSet()
            reloadFiles()
            error = err.userMessage()
            status = if (deleted.isEmpty()) "" else "Deleted ${deleted.size} file(s) before the failure."
        } finally {
            busy = false
        }
    }

    suspend fun createShare() {
        val current = session ?: return
        val file = shareTarget ?: return
        val key = copyAccountKey() ?: run {
            error = "Unlock the account key before sharing."
            screen = Screen.Locked
            return
        }
        val check = validateSharePassword(sharePassword)
        if (!check.meetsRequirement) {
            key.scrub()
            error = check.reasons.joinToString(" ")
            return
        }
        val limitText = shareLimit.trim()
        val limit = if (limitText.isEmpty()) null else limitText.toIntOrNull()
        if (limitText.isNotEmpty() && (limit == null || limit <= 0)) {
            key.scrub()
            error = "Download limit must be a positive number, or left empty for no limit."
            return
        }
        if (busy) {
            key.scrub()
            return
        }
        busy = true
        error = null
        val password = sharePassword
        sharePassword = ""
        val custom = if (file.passwordType == "custom") shareCustomPassword.utf8() else null
        shareCustomPassword = ""
        try {
            val created = withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).createShare(
                    file.fileId,
                    password,
                    key,
                    custom,
                    expiresAfterMinutes = shareExpiry.toIntOrNull(),
                    maxAccesses = limit,
                ) { report(it) }
            }
            status = ""
            createdShare = created
            shareTarget = null
            shares = withContext(Dispatchers.IO) { VaultService(current.http, current.username).listShares() }
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            custom?.scrub()
            key.scrub()
            busy = false
        }
    }

    suspend fun revokeShare(row: ShareRow) {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).revokeShare(row.shareId)
                shares = VaultService(current.http, current.username).listShares()
            }
            status = "Share revoked."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun receiveShare(allowOtherHost: Boolean) {
        val directory = chooseSaveFolder() ?: return
        val http = session?.http ?: ArkfileHttp(serverUrl.trim())
        service.refreshPolicy(http)
        if (busy) return
        busy = true
        transferring = true
        stopTransfer.set(false)
        error = null
        val password = receivePassword
        receivePassword = ""
        try {
            val saved = withContext(Dispatchers.IO) {
                VaultService(http, session?.username ?: "").receiveShare(
                    receiveUrl,
                    password,
                    directory,
                    allowOtherHost,
                    { report(it) },
                    { stopTransfer.get() },
                )
            }
            hostWarning = null
            screen = if (session == null) Screen.Home else Screen.Vault
            status = "Saved $saved"
        } catch (err: HostMismatch) {
            hostWarning = err.host
            status = ""
        } catch (err: ShareGone) {
            receiveBlocked = true
            error = err.message
            status = ""
        } catch (err: TransferStopped) {
            status = "Transfer cancelled."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
            transferring = downloadRest.isNotEmpty() || customDownload != null || exportRest.isNotEmpty() || uploadRest.isNotEmpty()
        }
    }

    private suspend fun report(text: String) {
        withContext(Dispatchers.Main) {
            noteActivity()
            status = text
            if (transferring) {
                Platform.bridge.updateTransferNotice(text)
            }
        }
    }

    suspend fun reloadFiles() {
        val current = session ?: return
        val key = copyAccountKey() ?: return
        try {
            val listing = withContext(Dispatchers.IO) {
                LoginService().listOwnedFiles(current.http, key, current.username)
            }
            val latest = session ?: return
            session = latest.copy(files = listing.files, storageLabel = listing.storageLabel)
        } finally {
            key.scrub()
        }
    }

    private fun queueNote(prefix: String, rest: List<String>): String {
        return if (rest.isEmpty()) prefix else "$prefix Still queued: ${rest.joinToString(", ")}"
    }

    private fun queueNote(prefix: String, rest: Collection<VaultFile>): String {
        return queueNote(prefix, rest.map { it.name })
    }

    suspend fun exportSelected() {
        val current = session ?: return
        if (!current.approved || current.accountKey == null) {
            error = "Unlock an approved account before exporting."
            return
        }
        val files = current.files.filter { it.fileId in selectedIds }
        if (files.isEmpty()) {
            error = "Select at least one file."
            return
        }
        if (busy) return
        status = ""
        val directory = chooseSaveFolder() ?: return
        exportDirectory = directory
        exportRest = files
        stopTransfer.set(false)
        continueExports()
    }

    suspend fun exportFile(file: VaultFile) {
        selectedIds = setOf(file.fileId)
        exportSelected()
    }

    private suspend fun continueExports() {
        val current = session ?: return
        val directory = exportDirectory ?: return
        transferring = true
        busy = true
        error = null
        try {
            while (exportRest.isNotEmpty()) {
                if (stopTransfer.get()) {
                    status = queueNote("Export stopped.", exportRest)
                    exportRest = emptyList()
                    return
                }
                val file = exportRest.first()
                val rest = exportRest.drop(1)
                try {
                    val saved = withContext(Dispatchers.IO) {
                        VaultService(current.http, current.username).exportBackup(
                            file.fileId,
                            directory,
                            "${file.name}.arkbackup",
                            { report(it) },
                            { stopTransfer.get() },
                        )
                    }
                    exportRest = rest
                    status = "Saved $saved"
                } catch (err: TransferStopped) {
                    exportRest = emptyList()
                    status = "Export cancelled."
                    return
                } catch (err: Exception) {
                    error = "${file.name}: ${err.userMessage()}"
                    status = queueNote("Stopped.", rest)
                    exportRest = emptyList()
                    return
                }
            }
            status = "Export finished."
        } finally {
            busy = false
            transferring = downloadRest.isNotEmpty() || customDownload != null
        }
    }

    suspend fun changeFileTags(file: VaultFile, op: (List<String>) -> List<String>) {
        val current = session ?: return
        val key = copyAccountKey() ?: return
        if (!current.approved || busy) {
            key.scrub()
            return
        }
        busy = true
        error = null
        try {
            val saved = withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).changeTags(file.fileId, key, file.tags, file.tagsRevision, op)
            }
            session = current.copy(
                files = current.files.map {
                    if (it.fileId == file.fileId) it.copy(tags = saved.first, tagsRevision = saved.second) else it
                },
            )
            status = "Tags saved."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            key.scrub()
            busy = false
        }
    }

    suspend fun verifyLocalFile() {
        if (busy) return
        status = ""
        val file = chooseSource() ?: return
        busy = true
        try {
            val digest = withContext(Dispatchers.IO) { sha256Source(file) }
            verifiedHash = "${file.name}\n$digest"
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun writeManifest() {
        if (busy) return
        status = ""
        val directory = chooseFolder() ?: return
        busy = true
        error = null
        try {
            val problems = withContext(Dispatchers.IO) { createBackupManifest(directory) }
            if (problems.isEmpty()) {
                status = "Wrote $MANIFEST_NAME"
            } else {
                error = problems.joinToString("\n")
                status = "Manifest was not written."
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun checkManifest() {
        if (busy) return
        status = ""
        val directory = chooseFolder() ?: return
        busy = true
        error = null
        try {
            val problems = withContext(Dispatchers.IO) { checkBackupManifest(directory) }
            if (problems.isEmpty()) {
                status = "Manifest matches this folder."
            } else {
                error = problems.joinToString("\n")
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun openBackupFile() {
        val file = chooseSource() ?: return
        val directory = chooseFolder() ?: return
        openBackups(listOf(file), directory)
    }

    suspend fun openBackupFolder() {
        val directory = chooseFolder() ?: return
        val files = directory.listBackupSources()
        if (files.isEmpty()) {
            error = "That folder has no .arkbackup files."
            return
        }
        openBackups(files, directory)
    }

    private suspend fun openBackups(files: List<PickedSource>, directory: LocalFolder) {
        if (busy) return
        busy = true
        error = null
        val derived = mutableListOf<ByteArray>()
        val skippedSalts = mutableSetOf<String>()
        val problems = mutableListOf<String>()
        try {
            for (file in files) {
                val head = try {
                    readBundleHead(file)
                } catch (err: Exception) {
                    problems += "${file.name}: ${err.userMessage()}"
                    continue
                }
                if (head.accountSalt in skippedSalts) {
                    problems += "${file.name}: skipped because its account password was not accepted"
                    continue
                }
                val key = keyForBundle(file, head, derived)
                if (key == null) {
                    skippedSalts += head.accountSalt
                    problems += "${file.name}: the account password was not accepted"
                    continue
                }
                val release = derived.none { it === key }
                val custom = if (head.passwordType == "custom") {
                    val entered = askSecret("Custom password for ${file.name}")
                    if (entered == null) {
                        if (release) {
                            key.scrub()
                        }
                        problems += "${file.name}: the custom password was not entered"
                        continue
                    }
                    entered.utf8()
                } else {
                    null
                }
                try {
                    val saved = withContext(Dispatchers.IO) {
                        decryptBackup(file, directory, key, custom) { report(it) }
                    }
                    status = "Saved $saved"
                } catch (err: Exception) {
                    problems += "${file.name}: ${err.userMessage()}"
                } finally {
                    custom?.scrub()
                    if (release) {
                        key.scrub()
                    }
                }
            }
            if (problems.isEmpty()) {
                error = null
                status = "Backup decrypt finished."
            } else {
                error = problems.joinToString("\n")
                status = "Some backups were not opened."
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            derived.forEach { it.scrub() }
            busy = false
        }
    }

    private suspend fun keyForBundle(file: PickedSource, head: net.arkfile.app.vault.BundleHead, derived: MutableList<ByteArray>): ByteArray? {
        val sessionKey = copyAccountKey()
        if (sessionKey != null) {
            val works = withContext(Dispatchers.Default) { bundleKeyWorks(file, sessionKey) }
            sessionKey.scrub()
            if (works) {
                return copyAccountKey()
            }
        }
        for (known in derived) {
            if (withContext(Dispatchers.Default) { bundleKeyWorks(file, known) }) {
                return known
            }
        }
        repeat(3) { attempt ->
            val entered = askSecret("Account password for ${file.name}") ?: return null
            val bytes = entered.utf8()
            val salt = base64ToBytes(head.accountSalt)
            val key = try {
                withContext(Dispatchers.Default) { deriveAccountKey(bytes, salt) }
            } finally {
                bytes.scrub()
                salt.scrub()
            }
            if (withContext(Dispatchers.Default) { bundleKeyWorks(file, key) }) {
                derived += key
                return key
            }
            key.scrub()
            error = "That account password does not open ${file.name} (${attempt + 1} of 3)."
        }
        return null
    }

    private fun bundleKeyWorks(file: PickedSource, key: ByteArray): Boolean {
        return try {
            val head = readBundleHead(file)
            val meta = net.arkfile.app.vault.bundleMetaObject(file)
            if (head.passwordType == "account") {
                val envelope = base64ToBytes(meta.string("encrypted_fek").orEmpty())
                try {
                    net.arkfile.app.crypto.decryptOwnerFek(key, envelope, head.fileId).scrub()
                    true
                } finally {
                    envelope.scrub()
                }
            } else {
                val nonce = base64ToBytes(meta.string("filename_nonce").orEmpty())
                val cipher = base64ToBytes(meta.string("encrypted_filename").orEmpty())
                net.arkfile.app.crypto.decryptMetadataField(
                    key,
                    nonce,
                    cipher,
                    net.arkfile.app.crypto.buildMetadataFieldAad(head.fileId, net.arkfile.app.crypto.AAD_FIELD_FILENAME, head.owner),
                ).scrub()
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    suspend fun askSecret(prompt: String): String? {
        secretEntry = ""
        secretPrompt = prompt
        val wait = CompletableDeferred<String?>()
        secretWait = wait
        val value = wait.await()
        secretPrompt = null
        secretWait = null
        secretEntry = ""
        return value?.ifBlank { null }
    }

    fun submitSecret() {
        secretWait?.complete(secretEntry)
    }

    fun cancelSecret() {
        secretWait?.complete(null)
    }

    suspend fun loadAccount() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            val desk = AccountDesk(current.http)
            factors = withContext(Dispatchers.IO) { runCatching { desk.factors() }.getOrDefault(emptyList()) }
            val contact = withContext(Dispatchers.IO) { desk.loadContact() }
            contactName = contact.name
            contactNotes = contact.notes
            contactRows = contact.rows
            status = withContext(Dispatchers.IO) { desk.cryptoMetadata() }
            screen = Screen.Account
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun saveContact() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                AccountDesk(current.http).saveContact(contactName, contactNotes, contactRows)
            }
            status = "Contact info saved. The server stores it encrypted for the operator."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun deleteContact() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) { AccountDesk(current.http).deleteContact() }
            contactName = ""
            contactNotes = ""
            contactRows = listOf(ContactRow("email", "", ""))
            status = "Contact info deleted."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun beginAddTotp() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            setup = withContext(Dispatchers.IO) { AccountDesk(current.http).beginAddTotp() }
            addingFactor = true
            codesSaved = false
            screen = Screen.Setup
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun beginAddKey() {
        val current = session ?: return
        if (!SecurityKeys.available()) {
            error = "This device cannot use a security key. Add an authenticator app instead."
            return
        }
        if (busy) return
        busy = true
        error = null
        try {
            keyEnrollment = withContext(Dispatchers.IO) { AccountDesk(current.http).beginAddSecurityKey() }
            addingFactor = true
            keyLabel = ""
            codesSaved = false
            screen = Screen.SecurityKey
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun removeFactor() {
        val current = session ?: return
        val id = removeFactorId ?: return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) { AccountDesk(current.http).removeFactor(id) }
            removeFactorId = null
            endLocalSession()
            status = "That factor was removed and every session was signed out."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun regenerateCodes() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            revealedCodes = withContext(Dispatchers.IO) { AccountDesk(current.http).regenerateBackupCodes() }
            codesSaved = false
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun revokeAllSessions() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).revokeAll()
            }
            confirmRevokeAll = false
            endLocalSession()
            status = "Every session was revoked."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun loadBilling() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            val desk = withContext(Dispatchers.IO) { AccountDesk(current.http).loadBilling() }
            billingSummary = desk.summary
            plans = desk.plans
            screen = Screen.Billing
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun openCheckout(planId: String) {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            val url = withContext(Dispatchers.IO) { AccountDesk(current.http).startCheckout(planId) }
            if (url.isEmpty()) {
                error = "The server did not return a checkout link."
            } else {
                status = ""
                browserHoldMs = PAYMENT_HANDOFF_MS
                browserPrompt = ArkfileHttp.browserHttpsUrl(url)
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun openPortal() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            val url = withContext(Dispatchers.IO) { AccountDesk(current.http).startPortal() }
            if (url.isEmpty()) {
                error = "The server did not return a portal link."
            } else {
                status = ""
                browserHoldMs = PAYMENT_HANDOFF_MS
                browserPrompt = ArkfileHttp.browserHttpsUrl(url)
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun createInvoice() {
        val current = session ?: return
        if (busy) return
        busy = true
        error = null
        try {
            val created = withContext(Dispatchers.IO) { AccountDesk(current.http).createInvoice(invoiceAmount) }
            invoiceId = created.first
            invoiceNote = "Invoice ${created.first} created."
            if (created.second.isNotEmpty()) {
                status = ""
                browserHoldMs = PAYMENT_HANDOFF_MS
                browserPrompt = ArkfileHttp.browserHttpsUrl(created.second)
            }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun refreshInvoice() {
        val current = session ?: return
        if (invoiceId.isEmpty() || busy) return
        busy = true
        try {
            invoiceNote = withContext(Dispatchers.IO) { AccountDesk(current.http).invoiceStatus(invoiceId) }
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    suspend fun watchInvoice() {
        val current = session ?: return
        val id = invoiceId
        if (id.isEmpty()) {
            return
        }
        val deadline = System.currentTimeMillis() + 2L * 60L * 60L * 1000L
        while (session === current && invoiceId == id) {
            try {
                val status = withContext(Dispatchers.IO) { AccountDesk(current.http).invoiceState(id) }
                invoiceNote = net.arkfile.app.account.describeInvoiceStatus(id, status)
                if (net.arkfile.app.account.isFinalInvoiceStatus(status)) {
                    return
                }
            } catch (err: ApiException) {
                if (err.status == 401) {
                    invoiceNote = "The session ended before this invoice finished."
                    return
                }
                if (err.status == 404) {
                    invoiceNote = "This invoice could not be found. No balance was credited."
                    return
                }
            } catch (_: Exception) {
                // A brief network failure leaves the last invoice note in place.
            }
            if (System.currentTimeMillis() >= deadline) {
                invoiceNote = "Stopped checking invoice $id. Use Refresh invoice to check again."
                return
            }
            delay(5_000)
        }
    }

    suspend fun replaceLostFactor() {
        val current = pending ?: return
        if (busy) return
        val method = when {
            !SecurityKeys.available() -> "totp"
            replaceSecurityKey || current.methods.none { it.type == "totp" } -> "webauthn"
            else -> "totp"
        }
        busy = true
        error = null
        val code = recoveryCode
        recoveryCode = ""
        try {
            val replaced = withContext(Dispatchers.IO) { service.replaceLostFactor(current, code, method) }
            pending = replaced.pending
            codesSaved = false
            if (replaced.methodType == "webauthn") {
                val begun = service.beginSecurityKeySetup(replaced.pending)
                keyEnrollment = begun.copy(
                    backupCodes = replaced.setup.backupCodes.ifEmpty { begun.backupCodes },
                )
                screen = Screen.SecurityKey
            } else {
                setup = replaced.setup
                screen = Screen.Setup
            }
            status = "The old factor was replaced. Finish enrollment before this session expires."
        } catch (err: Exception) {
            error = err.userMessage()
        } finally {
            busy = false
        }
    }

    private fun apply(result: LoginResult) {
        when (result) {
            is LoginResult.Ready -> {
                session = result.session
                screen = Screen.Vault
                status = ""
                markUnlocked()
            }
            is LoginResult.NeedTotp -> {
                pending = result
                screen = if (result.setup || result.methods.isEmpty()) Screen.SetupPrompt else Screen.Totp
                status = ""
            }
        }
    }
}

enum class Screen { Home, Login, Totp, SetupPrompt, Setup, SecurityKey, Vault, Locked, Receive, LocalTools, Document, Account, Billing }

@Composable
fun ArkfileApp(model: AppModel) {
    val scope = model.workScope
    androidx.compose.runtime.LaunchedEffect(model.invoiceId, model.session?.username) {
        model.ensureInvoiceWatch()
    }
    androidx.compose.runtime.LaunchedEffect(model.transferring) {
        if (model.transferring) {
            Platform.bridge.beginTransferNotice()
            if (model.status.isNotBlank()) {
                Platform.bridge.updateTransferNotice(model.status)
            }
        } else {
            Platform.bridge.endTransferNotice()
        }
    }
    androidx.compose.runtime.LaunchedEffect(model.session?.username, model.session?.accountKey) {
        val current = model.session ?: return@LaunchedEffect
        if (current.accountKey == null) {
            return@LaunchedEffect
        }
        try {
            model.shares = withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).listShares()
            }
        } catch (_: Exception) {
            // Share list stays as it was if the server is briefly unreachable.
        }
    }
    MaterialTheme(colorScheme = arkfileColors(), typography = arkfileTypography()) {
        Box(Modifier.fillMaxSize().statusBarsPadding()) {
        ConfirmDeleteDialog(model, scope)
        ConfirmDeleteSelectedDialog(model, scope)
        ShareResultDialog(model)
        HostWarningDialog(model, scope)
        SecretDialog(model)
        VerifiedHashDialog(model)
        RevokeAllDialog(model, scope)
        RemoveFactorDialog(model, scope)
        BackupCodesDialog(model, scope)
        val prompt = model.browserPrompt
        if (prompt != null) {
            AlertDialog(
                onDismissRequest = { model.browserPrompt = null },
                title = { DialogTitle("Open in web browser") },
                text = { Text("This link leaves Arkfile and opens in your web browser:\n$prompt") },
                confirmButton = {
                    Button(onClick = {
                        val safe = try {
                            ArkfileHttp.browserHttpsUrl(prompt)
                        } catch (err: Exception) {
                            model.error = err.message
                            model.browserPrompt = null
                            return@Button
                        }
                        Platform.bridge.beginExternalHandoff(model.browserHoldMs)
                        openExternal(safe)
                        model.browserPrompt = null
                    }) { Text("Open") }
                },
                dismissButton = {
                    TextButton(onClick = { model.browserPrompt = null }) { Text("Cancel") }
                },
            )
        }
        if (model.screen == Screen.Home) {
            HomePane(model, scope)
        } else if (model.screen == Screen.Document) {
            DocumentPane(
                serverUrl = model.serverUrl,
                path = model.documentPath,
                onBack = { model.screen = model.documentReturn },
                onOpenPage = { model.openDocument(it) },
            )
        } else {
            val scroll = rememberScrollState()
            Column(Modifier.fillMaxSize().background(Depth1).navigationBarsPadding().imePadding()) {
            if (model.screen == Screen.Vault) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = { scope.launch { scroll.animateScrollTo(model.filesAnchor) } }, modifier = Modifier.height(44.dp)) { Text("Files") }
                    TextButton(onClick = { scope.launch { scroll.animateScrollTo(model.uploadAnchor) } }, modifier = Modifier.height(44.dp)) { Text("Upload") }
                    TextButton(onClick = { scope.launch { scroll.animateScrollTo(model.sharesAnchor) } }, modifier = Modifier.height(44.dp)) { Text("Shares") }
                }
            }
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(scroll)
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Arkfile", color = Biolum, fontSize = 28.sp)
                Text("Privacy-first file vault", color = Foam2)
                if (model.status.isNotEmpty()) {
                    Text(model.status, color = Phosphor)
                }
                model.error?.let { Text(it, color = Coral) }
                when (model.screen) {
                    Screen.Home -> Unit
                    Screen.Login -> LoginPane(model, scope)
                    Screen.Totp -> TotpPane(model, scope)
                    Screen.SetupPrompt -> SetupPromptPane(model, scope)
                    Screen.Setup -> SetupPane(model, scope)
                    Screen.SecurityKey -> SecurityKeyPane(model, scope)
                    Screen.Vault -> VaultPane(model, scope, scroll)
                    Screen.Locked -> LockedPane(model, scope)
                    Screen.Receive -> ReceivePane(model, scope)
                    Screen.LocalTools -> LocalToolsPane(model, scope)
                    Screen.Document -> Unit
                    Screen.Account -> AccountPane(model, scope)
                    Screen.Billing -> BillingPane(model, scope)
                }
            }
            SiteFooter(model.serverUrl, poster = false, onOpenPage = { model.openDocument(it) }, onExternal = {
                model.browserHoldMs = PICKER_HANDOFF_MS
                model.browserPrompt = it
            })
            }
        }
        AlphaWarningBadge(Modifier.align(Alignment.TopStart).padding(12.dp))
        }
    }
}

@Composable
private fun HomePane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Depth1)
            .navigationBarsPadding()
            .imePadding()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .wrapContentHeight()
                .onGloballyPositioned { Platform.bridge.fitHomeWindow(it.size.height) },
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
        Waterline()
        Text(
            "ARKFILE",
            color = Salt,
            fontSize = 60.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 4.8.sp,
            modifier = Modifier.padding(top = 12.dp),
        )
        Text(
            "PRIVATE FILE VAULT",
            color = Current2,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 2.2.sp,
            modifier = Modifier.padding(top = 4.dp, bottom = 12.dp),
        )
        Column(
            modifier = Modifier.fillMaxWidth().widthIn(max = 400.dp).padding(start = 16.dp, end = 16.dp, bottom = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(15.dp)) {
                Button(
                    onClick = {
                        model.registering = true
                        model.error = null
                        model.screen = Screen.Login
                    },
                    enabled = !model.busy,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(6.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
                ) { Text("Register", color = Color.Black, fontWeight = FontWeight.Bold, maxLines = 1) }
                OutlinedButton(
                    onClick = {
                        model.registering = false
                        model.error = null
                        model.screen = Screen.Login
                    },
                    enabled = !model.busy,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(6.dp),
                    border = BorderStroke(2.dp, Current2),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = Foam1),
                ) { Text("Login", fontWeight = FontWeight.Bold, maxLines = 1) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(15.dp)) {
                Button(
                    onClick = { model.screen = Screen.Receive },
                    enabled = !model.busy,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(6.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Current2, contentColor = Depth1),
                ) { Text("Open Shared File", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
                Button(
                    onClick = {
                        model.error = null
                        model.status = ""
                        model.screen = Screen.LocalTools
                    },
                    enabled = !model.busy,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(6.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Phosphor, contentColor = Depth1),
                ) { Text("Local File Tools", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
            }
        }
        if (model.status.isNotEmpty()) {
            Text(model.status, color = Phosphor, modifier = Modifier.padding(bottom = 8.dp))
        }
        model.error?.let { Text(it, color = Coral, modifier = Modifier.padding(bottom = 8.dp)) }
        Row(
            modifier = Modifier
                .widthIn(max = 1080.dp)
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(Modifier.weight(1f).height(1.dp).background(Depth4))
            Text(
                "WHY ARKFILE",
                color = Foam2,
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 2.sp,
            )
            Spacer(Modifier.weight(1f).height(1.dp).background(Depth4))
        }
        BoxWithConstraints(
            Modifier
                .widthIn(max = 1080.dp)
                .fillMaxWidth()
                .padding(start = 24.dp, end = 24.dp, bottom = 12.dp),
        ) {
            val columns = when {
                maxWidth < 560.dp -> 1
                maxWidth < 860.dp -> 2
                else -> 3
            }
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                homeFeatures.chunked(columns).forEach { row ->
                    FeatureRow(row, Modifier.fillMaxWidth())
                }
            }
        }
        SiteFooter(model.serverUrl, poster = true, onOpenPage = { model.openDocument(it) }, onExternal = {
            model.browserHoldMs = PICKER_HANDOFF_MS
            model.browserPrompt = it
        })
        }
    }
}

@Composable
private fun Waterline() {
    Canvas(Modifier.fillMaxWidth().height(48.dp).background(Foam1)) {
        val w = size.width
        val h = size.height
        fun wave(color: androidx.compose.ui.graphics.Color, crest: Float, dip: Float) {
            val path = Path()
            path.moveTo(0f, h)
            path.lineTo(0f, crest)
            path.quadraticBezierTo(w * 0.25f, crest - dip, w * 0.5f, crest)
            path.quadraticBezierTo(w * 0.75f, crest + dip, w, crest)
            path.lineTo(w, h)
            path.close()
            drawPath(path, color)
        }
        wave(Foam2, h * 0.34f, 12f)
        wave(Current2, h * 0.52f, 14f)
        wave(Current1, h * 0.70f, 12f)
        wave(Depth1, h * 0.88f, 8f)
    }
}

@Composable
private fun FeatureRow(features: List<HomeFeature>, modifier: Modifier = Modifier) {
    SubcomposeLayout(modifier) { constraints ->
        val gap = 22.dp.roundToPx()
        val count = features.size.coerceAtLeast(1)
        val cardWidth = ((constraints.maxWidth - gap * (count - 1)) / count).coerceAtLeast(0)
        val loose = Constraints(
            minWidth = cardWidth,
            maxWidth = cardWidth,
            minHeight = 0,
            maxHeight = Constraints.Infinity,
        )
        val tallest = features.indices.maxOf { index ->
            subcompose("measure-$index") {
                FeatureCard(features[index], Modifier.fillMaxWidth())
            }.first().measure(loose).height
        }
        val placed = features.mapIndexed { index, feature ->
            subcompose("place-$index") {
                FeatureCard(feature, Modifier.fillMaxSize())
            }.first().measure(Constraints.fixed(cardWidth, tallest))
        }
        layout(constraints.maxWidth, tallest) {
            var x = 0
            placed.forEach { item ->
                item.placeRelative(x, 0)
                x += cardWidth + gap
            }
        }
    }
}

@Composable
private fun FeatureCard(feature: HomeFeature, modifier: Modifier) {
    val accent = if (feature.phosphor) Phosphor else Current2
    Row(
        modifier = modifier
            .background(Depth2, RoundedCornerShape(12.dp))
            .border(2.dp, accent, RoundedCornerShape(12.dp))
            .padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(
            Modifier
                .width(5.dp)
                .fillMaxHeight()
                .background(accent, RoundedCornerShape(2.dp)),
        )
        Column(Modifier.weight(1f).fillMaxHeight(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(feature.title, color = Salt, fontWeight = FontWeight.Bold, fontSize = 18.sp, lineHeight = 23.sp)
            Text(feature.body, color = Foam1.copy(alpha = 0.86f), fontSize = 14.sp, lineHeight = 21.sp)
        }
    }
}

@Composable
private fun SiteFooter(
    serverUrl: String,
    poster: Boolean,
    onOpenPage: (String) -> Unit,
    onExternal: (String) -> Unit,
) {
    var contact by remember(serverUrl) { mutableStateOf("…") }
    var commit by remember(serverUrl) { mutableStateOf("") }
    var copied by remember { mutableStateOf(false) }
    val host = remember(serverUrl) {
        runCatching { java.net.URI(serverUrl.trim()).host }.getOrNull().orEmpty()
    }
    androidx.compose.runtime.LaunchedEffect(serverUrl) {
        val http = runCatching { ArkfileHttp(serverUrl.trim()) }.getOrNull()
        if (http == null) {
            contact = "not configured"
            commit = ""
            return@LaunchedEffect
        }
        contact = try {
            val body = withContext(Dispatchers.IO) { http.get("/api/admin-contacts") }
            val configured = (body["configured"] as? JsonPrimitive)?.booleanOrNull == true
            val value = body.string("admin_contact").orEmpty().trim()
            if (configured && value.isNotEmpty()) value else "not configured"
        } catch (_: Exception) {
            "not configured"
        }
        commit = try {
            val body = withContext(Dispatchers.IO) { http.get("/api/version") }
            val raw = body.string("commit").orEmpty().trim()
            if (raw.isEmpty() || raw == "unknown") "" else raw
        } catch (_: Exception) {
            ""
        }
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = if (poster) 10.dp else 28.dp)
            .background(Depth2),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.fillMaxWidth().height(1.dp).background(Depth4))
        Column(
            modifier = Modifier
                .widthIn(max = 1080.dp)
                .fillMaxWidth()
                .padding(
                    start = 24.dp,
                    end = 24.dp,
                    top = if (poster) 12.dp else 22.dp,
                    bottom = if (poster) 14.dp else 32.dp,
                ),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(if (poster) 6.dp else 10.dp),
        ) {
            if (poster) {
                BoxWithConstraints(Modifier.fillMaxWidth().padding(bottom = 6.dp)) {
                    if (maxWidth < 860.dp) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(host.ifEmpty { "localhost" }, color = Biolum, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                            Text(
                                "Client-Side Encrypted  |  Web & CLI  |  Tor-Friendly  |  Bitcoin & Monero Accepted",
                                color = Foam1,
                                fontSize = 13.sp,
                            )
                            Text("Make yourself an ark of cypress wood.", color = Foam2, fontSize = 14.sp, fontStyle = androidx.compose.ui.text.font.FontStyle.Italic)
                        }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(host.ifEmpty { "localhost" }, color = Biolum, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp)
                            Text(
                                "Client-Side Encrypted  |  Web & CLI  |  Tor-Friendly  |  Bitcoin & Monero Accepted",
                                color = Foam1,
                                fontSize = 13.sp,
                            )
                            Text("Make yourself an ark of cypress wood.", color = Foam2, fontSize = 14.sp, fontStyle = androidx.compose.ui.text.font.FontStyle.Italic)
                        }
                    }
                }
                Spacer(Modifier.fillMaxWidth().height(1.dp).background(Depth4))
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FooterLink("FAQ") { onOpenPage("faq.html") }
                Text("·", color = Foam2, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 6.dp))
                FooterLink("Terms") { onOpenPage("terms.html") }
                Text("·", color = Foam2, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 6.dp))
                FooterLink("Privacy") { onOpenPage("privacy.html") }
                Text("·", color = Foam2, fontSize = 13.sp, modifier = Modifier.padding(horizontal = 6.dp))
                Text("Contact Admin: $contact", color = Foam1, fontSize = 13.sp)
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("AGPLv3 Open Source:", color = Foam2, fontSize = 13.sp)
                FooterLink("View Code") { onExternal("https://github.com/arkfile/Arkfile") }
            }
            if (host.isNotEmpty() || commit.isNotEmpty()) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (host.isNotEmpty()) {
                        Text("Arkfile Server:", color = Foam2, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Text(host, color = Biolum, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
                    }
                    if (commit.isNotEmpty()) {
                        val short = if (commit.length > 12) commit.take(12) else commit
                        Text(if (host.isNotEmpty()) "-- Commit:" else "Commit:", color = Foam2, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Text(
                            short,
                            color = Foam1,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.clickable {
                                copyText(short)
                                copied = true
                            },
                        )
                    }
                }
                if (copied) {
                    Text("Copied to clipboard", color = Phosphor, fontSize = 11.sp)
                    androidx.compose.runtime.LaunchedEffect(commit) {
                        delay(2000)
                        copied = false
                    }
                }
            }
        }
    }
}

@Composable
private fun FooterLink(label: String, onClick: () -> Unit) {
    Text(
        label,
        color = Foam1,
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
        textDecoration = TextDecoration.Underline,
        modifier = Modifier.clickable(onClick = onClick).padding(vertical = 8.dp),
    )
}

private fun openExternal(url: String) {
    val safe = try {
        ArkfileHttp.browserHttpsUrl(url)
    } catch (_: Exception) {
        return
    }
    Platform.bridge.openExternal(safe)
}

private data class HomeFeature(val title: String, val body: String, val phosphor: Boolean)

private val homeFeatures = listOf(
    HomeFeature(
        "Your files stay private",
        "Files, filenames, tags, and other private details are encrypted on your device before upload. Arkfile stores them but cannot read them.",
        phosphor = true,
    ),
    HomeFeature(
        "Your password never leaves your device",
        "Arkfile verifies your login without receiving or storing your password. Only you hold the secret that unlocks your vault.",
        phosphor = false,
    ),
    HomeFeature(
        "Share securely with anyone",
        "Send an encrypted file using a private link and separate password. Recipients do not need an account, and you control download limits and access.",
        phosphor = true,
    ),
    HomeFeature(
        "Give sensitive files their own password",
        "Add a separate custom password to individual files for extra compartmentalization beyond your main vault password.",
        phosphor = false,
    ),
    HomeFeature(
        "Built for files of any size",
        "Arkfile encrypts, uploads, downloads, and decrypts files in a stream instead of loading the entire file into memory, making large backups practical even on mobile devices.",
        phosphor = true,
    ),
    HomeFeature(
        "No email required",
        "Create an account with a username and password. Arkfile does not require an email address or unnecessary personal information to protect your files.",
        phosphor = false,
    ),
)

@Composable
private fun LoginPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text(if (model.registering) "Register" else "Login", color = Salt, fontSize = 22.sp, fontWeight = FontWeight.Bold)
    OutlinedTextField(
        value = model.serverUrl,
        onValueChange = { model.noteActivity(); model.serverUrl = it },
        label = { Text("Server") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    Text(
        "On a phone, https://localhost:8443 is the phone itself unless adb reverse tcp:8443 tcp:8443 is running. Use the LAN address of a local server, or https://test.arkfile.net. This alpha client cannot connect to arkfile.net.",
        color = Foam2,
        fontSize = 13.sp,
    )
    OutlinedTextField(
        value = model.username,
        onValueChange = { model.noteActivity(); model.username = it },
        label = { Text("Username") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    OutlinedTextField(
        value = model.password,
        onValueChange = { model.noteActivity(); model.password = it },
        label = { Text("Password") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        enabled = !model.busy,
    )
    Button(
        onClick = { scope.launch { model.login(model.registering) } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        shape = RoundedCornerShape(6.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) {
        Text(
            if (model.registering) "Register" else "Login",
            color = if (model.registering) Color.Black else Foam1,
            fontWeight = FontWeight.Bold,
        )
    }
    OutlinedButton(
        onClick = { model.screen = Screen.Home },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        shape = RoundedCornerShape(6.dp),
    ) { Text("Back", color = Foam1) }
}

@Composable
private fun TotpPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val methods = model.pending?.methods.orEmpty()
    val hasTotp = methods.any { it.type == "totp" }
    val keys = if (SecurityKeys.available()) methods.filter { it.type == "webauthn" } else emptyList()
    Text(
        if (hasTotp) {
            "Enter the 6-digit code from your authenticator app."
        } else {
            "Choose Second Factor"
        },
        color = Foam1,
    )
    if (!hasTotp && methods.any { it.type == "webauthn" } && !SecurityKeys.available()) {
        Text("This device cannot use a security key. Sign in with a backup code, then add an authenticator app.", color = Foam2)
    } else if (!hasTotp && keys.isNotEmpty()) {
        Text("Select how you want to complete sign-in.", color = Foam2)
    }
    var backup by remember { mutableStateOf(!hasTotp && !SecurityKeys.available()) }
    if (hasTotp && !backup) {
        OutlinedTextField(
            value = model.code,
            onValueChange = { model.noteActivity(); model.code = it },
            label = { Text("Authenticator code") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !model.busy,
        )
        Button(
            onClick = { scope.launch { model.submitTotp(false) } },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(44.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
        ) { Text("Verify") }
    }
    if (backup) {
        OutlinedTextField(
            value = model.code,
            onValueChange = { model.noteActivity(); model.code = it },
            label = { Text("Backup code") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !model.busy,
        )
        Button(
            onClick = { scope.launch { model.submitTotp(true) } },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(44.dp),
            colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
        ) { Text("Use backup code") }
    }
    if (!backup) {
        keys.forEach { method ->
            val label = if (method.label.isNotEmpty()) "Security key: ${method.label}" else "Security key"
            OutlinedButton(
                onClick = { scope.launch { model.submitSecurityKey(method) } },
                enabled = !model.busy,
                modifier = Modifier.fillMaxWidth().height(44.dp),
            ) { Text(label, color = Foam1) }
        }
    }
    if (hasTotp || keys.isNotEmpty()) {
        OutlinedButton(
            onClick = { backup = !backup; model.code = "" },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(44.dp),
        ) {
            Text(
                when {
                    backup && hasTotp -> "Back to authenticator code"
                    backup && keys.isNotEmpty() -> "Back to security key"
                    else -> "Use a backup code"
                },
                color = Foam1,
            )
        }
    }
    Text("Lost this factor? A backup code can replace it. Signing in with a backup code is the button above.", color = Foam2, fontSize = 13.sp)
    if (hasTotp && keys.isNotEmpty() && SecurityKeys.available()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = model.replaceSecurityKey, onCheckedChange = { model.replaceSecurityKey = it }, enabled = !model.busy)
            Text("Replace the security key instead of the authenticator app", color = Foam1)
        }
    }
    OutlinedTextField(
        value = model.recoveryCode,
        onValueChange = { model.recoveryCode = it },
        label = { Text("Backup code to replace the factor") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    OutlinedButton(
        onClick = { scope.launch { model.replaceLostFactor() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
    ) { Text("Replace lost factor", color = Foam1) }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
    ) { Text("Cancel", color = Foam1) }
}

@Composable
private fun SetupPromptPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Choose Second Factor", color = Salt, fontWeight = FontWeight.Bold, fontSize = 22.sp)
    Text(
        "Two-factor authentication is required. Pick your first method now.",
        color = Foam2,
    )
    ChoiceRow(
        title = "Authenticator app (TOTP)",
        subtitle = "A 6-digit code from an authenticator app.",
        enabled = !model.busy,
        onClick = { scope.launch { model.startSetup() } },
    )
    if (SecurityKeys.available()) {
        ChoiceRow(
            title = "Security key (WebAuthn)",
            subtitle = "USB or NFC hardware key (YubiKey, Nitrokey, etc.).",
            enabled = !model.busy,
            onClick = { scope.launch { model.startSecurityKey() } },
        )
    } else {
        Text("This device cannot enroll a security key. Use an authenticator app.", color = Foam2)
    }
    ChoiceRow(
        title = "Cancel",
        subtitle = null,
        enabled = !model.busy,
        onClick = { scope.launch { model.logout() } },
    )
}

@Composable
private fun ChoiceRow(title: String, subtitle: String?, enabled: Boolean, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.fillMaxWidth().height(if (subtitle == null) 48.dp else 76.dp),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(2.dp, Depth4),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.Start) {
            Text(title, color = Salt, fontWeight = FontWeight.Bold)
            if (subtitle != null) {
                Text(subtitle, color = Foam2, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun SetupPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val setup = model.setup
    val manual = setup?.manualEntry?.ifEmpty { setup.secret }.orEmpty()
    var copied by remember { mutableStateOf(false) }
    Text("Setup Two-Factor Authentication", color = Salt)
    Text("Two-factor authentication adds an extra layer of security to your account.", color = Foam2)
    Text("Step 1: Scan QR Code", color = Foam1)
    val qr = qrBitmap(setup?.qrCodeImage.orEmpty())
    if (qr != null) {
        Image(bitmap = qr, contentDescription = "TOTP QR Code", modifier = Modifier.height(200.dp))
    } else {
        Text("QR code unavailable. Please use manual entry below.", color = Coral)
    }
    Text("Scan this QR code with your authenticator app.", color = Foam2)
    Text("Step 2: Manual Entry (Alternative)", color = Foam1)
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(manual, color = Salt, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
        OutlinedButton(
            onClick = {
                if (manual.isNotEmpty()) {
                    copyText(manual)
                    copied = true
                    scope.launch {
                        delay(2000)
                        copied = false
                    }
                }
            },
            enabled = manual.isNotEmpty() && !model.busy,
        ) { Text(if (copied) "Copied" else "Copy", color = Foam1) }
    }
    Text("If you cannot scan the QR code, enter this code manually in your authenticator app.", color = Foam2)
    if (!setup?.backupCodes.isNullOrEmpty()) {
        Text("[!] Important: Save these backup codes in a secure location.", color = Phosphor)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            setup.backupCodes.forEach { code ->
                Text(code, color = Salt, fontFamily = FontFamily.Monospace)
            }
        }
        Text("Use these codes if you lose access to your authenticator app. Each code can only be used once.", color = Phosphor)
        OutlinedButton(
            onClick = { scope.launch { saveBackupCodes(setup.backupCodes) } },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(44.dp),
        ) { Text("Download Backup Codes", color = Foam1) }
    }
    Button(
        onClick = { model.codesSaved = true },
        enabled = !model.codesSaved && !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Current1, contentColor = Salt),
    ) { Text(if (model.codesSaved) "Codes saved" else "I Have Saved These Codes") }
    Text("Step 3: Verify Setup", color = Foam1)
    OutlinedTextField(
        value = model.code,
        onValueChange = { model.noteActivity(); model.code = it },
        label = { Text("Authenticator code") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = model.codesSaved && !model.busy,
    )
    Text("Enter the 6-digit code from your authenticator app to complete registration.", color = Foam2)
    Button(
        onClick = { scope.launch { model.finishSetup() } },
        enabled = model.codesSaved && !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Complete Registration") }
}

@Composable
private fun SecurityKeyPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val begun = model.keyEnrollment
    Text("Setup Security Key", color = Salt)
    Text("Insert or tap your security key, then confirm enrollment.", color = Foam2)
    if (begun?.backupCodes?.isNotEmpty() == true) {
        Text("[!] Important: Save these backup codes in a secure location.", color = Phosphor)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            begun.backupCodes.forEach { code ->
                Text(code, color = Salt, fontFamily = FontFamily.Monospace)
            }
        }
        OutlinedButton(
            onClick = { scope.launch { saveBackupCodes(begun.backupCodes) } },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(44.dp),
        ) { Text("Download Backup Codes", color = Foam1) }
    } else if (begun?.resume == true) {
        Text("Backup codes were shown earlier in this session. Check your saved copy.", color = Foam2)
    }
    OutlinedTextField(
        value = model.keyLabel,
        onValueChange = { model.noteActivity(); model.keyLabel = it },
        label = { Text("Private key label (optional, ASCII, max 64)") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    Button(
        onClick = { scope.launch { model.enrollSecurityKey() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Register Security Key") }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
    ) { Text("Cancel", color = Foam1) }
}

@Composable
@Suppress("UNUSED_PARAMETER")
private fun VaultPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope, scroll: ScrollState) {
    val session = model.session ?: return
    val filesOpen = session.approved && session.accountKey != null
    Text(session.username, color = Foam1)
    if (session.storageLabel.isNotEmpty()) {
        Text("Storage ${session.storageLabel}", color = Foam2, fontSize = 13.sp)
    }
    if (!session.approved) {
        Text("This account is waiting for approval. File access stays closed until then.", color = Phosphor)
    }
    if (session.accountKey == null) {
        Text("The account key is locked.", color = Phosphor)
    }
    Text("Account key stays unlocked for ${model.accountKeyHours} hour(s), or 15 minutes without activity.", color = Foam2, fontSize = 13.sp)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(1, 2, 3, 4).forEach { hours ->
            OutlinedButton(onClick = { model.chooseAccountKeyHours(hours) }, enabled = !model.busy, modifier = Modifier.height(44.dp)) {
                Text("${hours}h", color = if (model.accountKeyHours == hours) Biolum else Foam1)
            }
        }
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { model.lock() }, enabled = session.accountKey != null, modifier = Modifier.height(44.dp)) {
            Text("Lock", color = Foam1)
        }
        OutlinedButton(onClick = { scope.launch { model.logout() } }, modifier = Modifier.height(44.dp)) {
            Text("Log out", color = Foam1)
        }
        OutlinedButton(onClick = { scope.launch { model.loadAccount() } }, enabled = !model.busy, modifier = Modifier.height(44.dp)) {
            Text("Account", color = Foam1)
        }
        OutlinedButton(onClick = { scope.launch { model.loadBilling() } }, enabled = !model.busy, modifier = Modifier.height(44.dp)) {
            Text("Billing", color = Foam1)
        }
        OutlinedButton(onClick = { model.screen = Screen.Receive }, enabled = !model.busy, modifier = Modifier.height(44.dp)) {
            Text("Open a share", color = Foam1)
        }
    }
    if (model.transferring) {
        OutlinedButton(onClick = { model.requestStop(); model.cancelQueuedTransfer() }, modifier = Modifier.fillMaxWidth()) {
            Text("Cancel transfer", color = Coral)
        }
    }
    Text(
        "Files",
        color = Foam1,
        modifier = Modifier.onGloballyPositioned { model.filesAnchor = it.positionInParent().y.toInt() },
    )
    OutlinedTextField(
        value = model.tagFilter,
        onValueChange = { model.tagFilter = it },
        label = { Text("Show files with all of these tags") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    val filter = runCatching { if (model.tagFilter.isBlank()) emptyList() else parseFilterTags(model.tagFilter) }.getOrNull()
    if (filter == null) {
        Text("Those filter tags are not valid.", color = Coral)
    }
    val visible = if (filter == null) emptyList() else session.files.filter { fileHasAllTags(it.tags, filter) }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = {
            model.selectedIds = visible.map { it.fileId }.toSet()
        }, enabled = filesOpen && !model.busy && visible.isNotEmpty()) {
            Text("Select all matching filter", color = Foam1)
        }
        OutlinedButton(onClick = { scope.launch { model.downloadSelected() } }, enabled = filesOpen && !model.busy && model.selectedIds.isNotEmpty()) {
            Text("Download selected", color = Foam1)
        }
        OutlinedButton(onClick = { scope.launch { model.exportSelected() } }, enabled = filesOpen && !model.busy && model.selectedIds.isNotEmpty()) {
            Text("Export selected", color = Foam1)
        }
        Button(
            onClick = { model.confirmDeleteSelected = true },
            enabled = filesOpen && !model.busy && model.selectedIds.isNotEmpty(),
            colors = ButtonDefaults.buttonColors(containerColor = Coral, contentColor = Salt),
        ) {
            Text("Delete all selected")
        }
        OutlinedButton(onClick = { model.selectedIds = emptySet() }, enabled = !model.busy && model.selectedIds.isNotEmpty()) {
            Text("Clear selection", color = Foam1)
        }
    }
    if (visible.isEmpty()) {
        Text(if (session.files.isEmpty()) "No files yet." else "No files match those tags.", color = Foam2)
    }
    visible.forEach { file ->
        FileCard(model, scope, file, filesOpen)
    }
    Text(
        "Upload",
        color = Foam1,
        modifier = Modifier.onGloballyPositioned { model.uploadAnchor = it.positionInParent().y.toInt() },
    )
    Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
        Checkbox(checked = model.useCustom, onCheckedChange = { model.useCustom = it }, enabled = !model.busy)
        Text("Use a custom file password", color = Foam1)
    }
    if (model.useCustom) {
        OutlinedTextField(
            value = model.customPassword,
            onValueChange = { model.customPassword = it },
            label = { Text("Custom file password") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            enabled = !model.busy,
        )
        OutlinedTextField(
            value = model.hint,
            onValueChange = { model.hint = it },
            label = { Text("Password hint") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !model.busy,
        )
    }
    OutlinedTextField(
        value = model.uploadTags,
        onValueChange = { model.uploadTags = it },
        label = { Text("Tags for this upload, comma separated") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = filesOpen && !model.busy,
    )
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = model.uploadAnyway, onCheckedChange = { model.uploadAnyway = it }, enabled = filesOpen && !model.busy)
        Text("Upload anyway when the plaintext SHA-256 is already in the vault", color = Foam1)
    }
    Button(
        onClick = { scope.launch { model.uploadFiles() } },
        enabled = filesOpen && !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Upload files") }
    Text("Local checks", color = Foam1)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { scope.launch { model.verifyLocalFile() } }, enabled = !model.busy) { Text("Verify file", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.openBackupFile() } }, enabled = !model.busy) { Text("Open backup", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.openBackupFolder() } }, enabled = !model.busy) { Text("Open backup folder", color = Foam1) }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { scope.launch { model.writeManifest() } }, enabled = !model.busy) { Text("Write manifest", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.checkManifest() } }, enabled = !model.busy) { Text("Check manifest", color = Foam1) }
    }
    Text(
        "Shares",
        color = Foam1,
        modifier = Modifier.onGloballyPositioned { model.sharesAnchor = it.positionInParent().y.toInt() },
    )
    if (model.shares.isEmpty()) {
        Text("No shares yet.", color = Foam2)
    }
    model.shares.forEach { share ->
        val owned = session.files.find { it.fileId == share.fileId }
        Column(
            modifier = Modifier.fillMaxWidth().background(Depth3, RoundedCornerShape(8.dp)).padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(share.url, color = Salt, fontSize = 16.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { copyText(share.url) }, enabled = !model.busy) { Text("Copy", color = Foam1) }
                if (share.active) {
                    OutlinedButton(onClick = { scope.launch { model.revokeShare(share) } }, enabled = !model.busy) {
                        Text("Revoke", color = Coral)
                    }
                }
            }
            Text("Downloads: ${share.downloads}", color = Foam2, fontSize = 13.sp)
            Text("Size: ${readableBytes(share.sizeBytes)}", color = Foam2, fontSize = 13.sp)
            Text("Key: ${passwordLabel(owned?.passwordType.orEmpty())}", color = Foam2, fontSize = 13.sp)
            Text("SHA-256: ${owned?.sha256.orEmpty().ifEmpty { "unavailable" }}", color = Foam2, fontSize = 13.sp)
            Text("Id: ${share.shareId}", color = Foam2, fontSize = 13.sp)
            Text("Created: ${share.created}", color = Foam2, fontSize = 13.sp)
            Text(
                if (share.expires.isBlank() || share.expires == "Never expires") "Expiration: Never expires" else "Expiration: ${share.expires}",
                color = Foam2,
                fontSize = 13.sp,
            )
        }
    }
}

@Composable
private fun FileCard(model: AppModel, scope: kotlinx.coroutines.CoroutineScope, file: VaultFile, filesOpen: Boolean) {
    var showMeta by remember(file.fileId) { mutableStateOf(false) }
    var addTagsText by remember(file.fileId) { mutableStateOf("") }
    var removeTagText by remember(file.fileId) { mutableStateOf("") }
    var replaceOld by remember(file.fileId) { mutableStateOf("") }
    var replaceNew by remember(file.fileId) { mutableStateOf("") }
    val plain = if (file.chunkCount > 0L) plaintextLength(file.sizeBytes, file.chunkCount) else null
    Column(
        modifier = Modifier.fillMaxWidth().background(Depth3, RoundedCornerShape(8.dp)).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(
                checked = file.fileId in model.selectedIds,
                onCheckedChange = { checked ->
                    model.selectedIds = if (checked) model.selectedIds + file.fileId else model.selectedIds - file.fileId
                },
                enabled = filesOpen && !model.busy,
            )
            Text(file.name, color = Salt)
        }
        Text(
            listOf(file.sizeLabel, passwordLabel(file.passwordType), file.tags.joinToString(", ")).filter { it.isNotEmpty() }.joinToString("  "),
            color = Foam2,
            fontSize = 13.sp,
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { scope.launch { model.downloadFile(file) } }, enabled = filesOpen && !model.busy, modifier = Modifier.height(44.dp)) {
                Text("Download", color = Foam1)
            }
            OutlinedButton(onClick = { model.shareTarget = if (model.shareTarget?.fileId == file.fileId) null else file }, enabled = filesOpen && !model.busy, modifier = Modifier.height(44.dp)) {
                Text("Share", color = Foam1)
            }
            OutlinedButton(onClick = { model.confirmDelete = file }, enabled = filesOpen && !model.busy, modifier = Modifier.height(44.dp)) {
                Text("Delete", color = Coral)
            }
            OutlinedButton(onClick = { showMeta = !showMeta }, enabled = !model.busy, modifier = Modifier.height(44.dp)) {
                Text(if (showMeta) "Hide details" else "Details", color = Foam1)
            }
            OutlinedButton(onClick = { scope.launch { model.exportFile(file) } }, enabled = filesOpen && !model.busy, modifier = Modifier.height(44.dp)) {
                Text("Export", color = Foam1)
            }
        }
        if (showMeta) {
            Text("File id: ${file.fileId}", color = Foam2, fontSize = 13.sp)
            Text("Password: ${passwordLabel(file.passwordType)}", color = Foam2, fontSize = 13.sp)
            Text("Plaintext length: ${plain?.let { readableBytes(it) } ?: "unavailable"}", color = Foam2, fontSize = 13.sp)
            Text("SHA-256: ${file.sha256.ifEmpty { "unavailable" }}", color = Salt, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
            if (file.sha256.isNotEmpty()) {
                OutlinedButton(onClick = { copyText(file.sha256) }, enabled = !model.busy) { Text("Copy SHA-256", color = Foam1) }
            }
            Text("Tags: ${file.tags.joinToString(", ").ifEmpty { "none" }}", color = Foam2, fontSize = 13.sp)
            OutlinedTextField(value = addTagsText, onValueChange = { addTagsText = it }, label = { Text("Add tags, comma separated") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = filesOpen && !model.busy)
            OutlinedButton(
                onClick = {
                    val entered = addTagsText
                    addTagsText = ""
                    scope.launch {
                        model.changeFileTags(file) { tags -> parseAndAddTags(tags, entered) }
                    }
                },
                enabled = filesOpen && !model.busy,
            ) { Text("Add", color = Foam1) }
            OutlinedTextField(value = removeTagText, onValueChange = { removeTagText = it }, label = { Text("Remove tag") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = filesOpen && !model.busy)
            OutlinedButton(
                onClick = {
                    val entered = removeTagText
                    removeTagText = ""
                    scope.launch { model.changeFileTags(file) { tags -> removeTag(tags, entered.trim()) } }
                },
                enabled = filesOpen && !model.busy,
            ) { Text("Remove", color = Foam1) }
            OutlinedTextField(value = replaceOld, onValueChange = { replaceOld = it }, label = { Text("Replace tag") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = filesOpen && !model.busy)
            OutlinedTextField(value = replaceNew, onValueChange = { replaceNew = it }, label = { Text("New tag") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = filesOpen && !model.busy)
            OutlinedButton(
                onClick = {
                    val oldTag = replaceOld
                    val newTag = replaceNew
                    replaceOld = ""
                    replaceNew = ""
                    scope.launch { model.changeFileTags(file) { tags -> replaceTag(tags, oldTag.trim(), newTag.trim()) } }
                },
                enabled = filesOpen && !model.busy,
            ) { Text("Replace", color = Foam1) }
        }
        if (model.shareTarget?.fileId == file.fileId) {
            OutlinedTextField(
                value = model.sharePassword,
                onValueChange = { model.sharePassword = it },
                label = { Text("Share password") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                enabled = !model.busy,
            )
            val shareCheck = validateSharePassword(model.sharePassword)
            if (model.sharePassword.isNotEmpty() && !shareCheck.meetsRequirement) {
                Text(shareCheck.reasons.joinToString(" "), color = Coral, fontSize = 13.sp)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("never" to "Never", "60" to "1 hour", "1440" to "24 hours", "10080" to "7 days", "43200" to "30 days").forEach { (value, label) ->
                    OutlinedButton(onClick = { model.shareExpiry = value }, enabled = !model.busy) {
                        Text(label, color = if (model.shareExpiry == value) Biolum else Foam1)
                    }
                }
            }
            OutlinedTextField(
                value = model.shareLimit,
                onValueChange = { model.shareLimit = it },
                label = { Text("Download limit, empty for none") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = !model.busy,
            )
            if (file.passwordType == "custom") {
                OutlinedTextField(
                    value = model.shareCustomPassword,
                    onValueChange = { model.shareCustomPassword = it },
                    label = { Text("Custom file password") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    enabled = !model.busy,
                )
            }
            Button(
                onClick = { scope.launch { model.createShare() } },
                enabled = !model.busy,
                colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
            ) { Text("Create share") }
        }
        if (model.customDownload?.fileId == file.fileId) {
            if (model.customDownloadHint.isNotEmpty()) {
                Text("Hint: ${model.customDownloadHint}", color = Phosphor)
            }
            OutlinedTextField(
                value = model.customDownloadPassword,
                onValueChange = { model.customDownloadPassword = it },
                label = { Text("Custom file password") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                enabled = !model.busy,
            )
            Button(
                onClick = { scope.launch { model.finishCustomDownload() } },
                enabled = !model.busy,
                colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
            ) { Text("Download") }
            OutlinedButton(onClick = { model.cancelQueuedTransfer() }, enabled = !model.busy) {
                Text("Cancel remaining downloads", color = Coral)
            }
        }
    }
}

@Composable
private fun LockedPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    var secret by remember { mutableStateOf("") }
    Text("Enter the account password to unlock file names. The server session is still open.", color = Foam1)
    if (model.status.isNotEmpty()) {
        Text(model.status, color = Phosphor)
    }
    model.error?.let { Text(it, color = Coral) }
    OutlinedTextField(
        value = secret,
        onValueChange = { model.noteActivity(); secret = it },
        label = { Text("Password") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        enabled = !model.busy,
    )
    Button(
        onClick = {
            val entered = secret
            secret = ""
            scope.launch { model.unlock(entered) }
        },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Unlock") }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
    ) { Text("Log out", color = Foam1) }
}

@Composable
private fun ReceivePane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Paste a share link or a share id, then the share password.", color = Foam1)
    OutlinedTextField(
        value = model.receiveUrl,
        onValueChange = { model.receiveBlocked = false; model.receiveUrl = it },
        label = { Text("Share link") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy && !model.receiveBlocked,
    )
    OutlinedTextField(
        value = model.receivePassword,
        onValueChange = { model.receivePassword = it },
        label = { Text("Share password") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        enabled = !model.busy && !model.receiveBlocked,
    )
    Button(
        onClick = { scope.launch { model.receiveShare(allowOtherHost = false) } },
        enabled = !model.busy && !model.receiveBlocked,
        modifier = Modifier.fillMaxWidth().height(44.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Download shared file") }
    OutlinedButton(
        onClick = { model.screen = if (model.session == null) Screen.Home else Screen.Vault },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(44.dp),
    ) { Text("Back", color = Foam1) }
}

@Composable
private fun LocalToolsPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Local File Tools", color = Salt, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
    Text("These checks stay on this computer. They do not need a login.", color = Foam2)
    Column(
        modifier = Modifier.width(400.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(15.dp)) {
            Button(
                onClick = { scope.launch { model.verifyLocalFile() } },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Phosphor, contentColor = Depth1),
            ) { Text("Verify a local file", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
            Button(
                onClick = { scope.launch { model.openBackupFile() } },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Current2, contentColor = Depth1),
            ) { Text("Open backup", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(15.dp)) {
            Button(
                onClick = { scope.launch { model.openBackupFolder() } },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
            ) { Text("Open backup folder", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
            Button(
                onClick = { scope.launch { model.writeManifest() } },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Current1, contentColor = Salt),
            ) { Text("Write manifest", color = Salt, fontWeight = FontWeight.Bold, maxLines = 1) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(15.dp)) {
            Button(
                onClick = { scope.launch { model.checkManifest() } },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Foam2, contentColor = Depth1),
            ) { Text("Check manifest", color = Depth1, fontWeight = FontWeight.Bold, maxLines = 1) }
            OutlinedButton(
                onClick = { model.screen = if (model.session == null) Screen.Home else Screen.Vault },
                enabled = !model.busy,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(6.dp),
                border = BorderStroke(2.dp, Foam1),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Foam1),
            ) { Text("Back", fontWeight = FontWeight.SemiBold, maxLines = 1) }
        }
    }
}

@Composable
private fun ConfirmDeleteDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val file = model.confirmDelete ?: return
    AlertDialog(
        onDismissRequest = { if (!model.busy) model.confirmDelete = null },
        title = { DialogTitle("Delete file") },
        text = { Text("Delete ${file.name}? Export a backup first if you still need this file. This cannot be undone.") },
        confirmButton = {
            Button(
                onClick = { scope.launch { model.deleteFile(file) } },
                enabled = !model.busy,
                colors = ButtonDefaults.buttonColors(containerColor = Coral, contentColor = Salt),
            ) { Text("Delete") }
        },
        dismissButton = {
            TextButton(onClick = { model.confirmDelete = null }, enabled = !model.busy) { Text("Cancel") }
        },
    )
}

@Composable
private fun ConfirmDeleteSelectedDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    if (!model.confirmDeleteSelected) return
    val selected = model.session?.files?.filter { it.fileId in model.selectedIds }.orEmpty()
    val count = selected.size.coerceAtLeast(model.selectedIds.size)
    val names = selected.map { it.name }
    val shown = names.take(8)
    val extra = if (names.size > 8) "\n...and ${names.size - 8} more" else ""
    val list = if (shown.isEmpty()) "" else "\n" + shown.joinToString("\n") + extra
    val noun = if (count == 1) "file" else "files"
    AlertDialog(
        onDismissRequest = { if (!model.busy) model.confirmDeleteSelected = false },
        title = { DialogTitle(if (count == 1) "Delete 1 selected file" else "Delete $count selected files") },
        text = { Text("You are about to permanently delete $count $noun.$list\n\nThis cannot be undone. Export a backup first if you still need ${if (count == 1) "this file" else "these files"}.") },
        confirmButton = {
            Button(
                onClick = { scope.launch { model.deleteSelected() } },
                enabled = !model.busy,
                colors = ButtonDefaults.buttonColors(containerColor = Coral, contentColor = Salt),
            ) { Text(if (count == 1) "Delete 1 file" else "Delete $count files") }
        },
        dismissButton = {
            TextButton(onClick = { model.confirmDeleteSelected = false }, enabled = !model.busy) { Text("Cancel") }
        },
    )
}

@Composable
private fun ShareResultDialog(model: AppModel) {
    val created = model.createdShare ?: return
    AlertDialog(
        onDismissRequest = { model.createdShare = null },
        title = { DialogTitle("Share ready") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("The share password is shown once. Copy it before you close this dialog.", color = Foam1)
                Text(created.url, color = Salt, fontFamily = FontFamily.Monospace, fontSize = 16.sp)
                Text(created.password, color = Salt, fontFamily = FontFamily.Monospace, fontSize = 16.sp)
            }
        },
        confirmButton = {
            Button(onClick = { model.createdShare = null }) { Text("Close") }
        },
        dismissButton = {
            TextButton(onClick = {
                copyText(created.url + "\n" + created.password)
            }) { Text("Copy") }
        },
    )
}

@Composable
private fun HostWarningDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val host = model.hostWarning ?: return
    AlertDialog(
        onDismissRequest = { model.hostWarning = null },
        title = { DialogTitle("Different server") },
        text = { Text("This share link points at $host, which is not the server in the Server field. Download it anyway?") },
        confirmButton = {
            Button(onClick = {
                model.hostWarning = null
                scope.launch { model.receiveShare(allowOtherHost = true) }
            }) { Text("Download") }
        },
        dismissButton = {
            TextButton(onClick = { model.hostWarning = null }) { Text("Cancel") }
        },
    )
}

private fun copyText(value: String) {
    Platform.bridge.copyText(value, sensitive = true)
}

private fun qrBitmap(dataUri: String): androidx.compose.ui.graphics.ImageBitmap? {
    return Platform.bridge.decodeQr(dataUri)
}

private suspend fun saveBackupCodes(codes: List<String>) {
    if (codes.isEmpty()) {
        return
    }
    Platform.bridge.beginExternalHandoff()
    val dest = try {
        Platform.bridge.createDocument("arkfile-backup-codes.txt")
    } finally {
        Platform.bridge.endExternalHandoff()
    } ?: return
    val content = buildString {
        appendLine("ARKFILE MFA BACKUP CODES")
        appendLine("------------------------")
        appendLine()
        appendLine("Store these codes in a secure location.")
        appendLine("Each code can only be used once.")
        appendLine()
        appendLine("Generated: ${java.time.Instant.now()}")
        appendLine()
        codes.forEachIndexed { index, code ->
            appendLine("${index + 1}. $code")
        }
        appendLine()
        appendLine("[!] WARNING: Keep these codes secret!")
    }
    withContext(Dispatchers.IO) {
        dest.write { out ->
            val bytes = content.toByteArray(Charsets.UTF_8)
            try {
                out.write(bytes)
            } finally {
                bytes.fill(0)
            }
        }
    }
}

private suspend fun AppModel.chooseSaveFolder(): LocalFolder? {
    Platform.bridge.defaultSaveFolder(serverUrl)?.let { folder ->
        status = "Saving to ${folder.label.ifBlank { hostSaveFolderName(serverUrl) }}"
        return folder
    }
    val picked = chooseFolder() ?: return null
    Platform.bridge.rememberSaveFolder(serverUrl)
    return picked
}

private suspend fun chooseFolder(): LocalFolder? {
    Platform.bridge.beginExternalHandoff()
    return try {
        Platform.bridge.chooseFolder()
    } finally {
        Platform.bridge.endExternalHandoff()
    }
}

private suspend fun chooseSource(): PickedSource? {
    Platform.bridge.beginExternalHandoff()
    return try {
        Platform.bridge.chooseFile()
    } finally {
        Platform.bridge.endExternalHandoff()
    }
}

@Composable
private fun AccountPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Account", color = Salt)
    Text("Contact info is encrypted on the server for the operator of this instance. It is not end-to-end encrypted, and file actions stay closed until an administrator approves a new account.", color = Foam2)
    OutlinedTextField(value = model.contactName, onValueChange = { model.contactName = it }, label = { Text("Display name") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = !model.busy)
    OutlinedTextField(value = model.contactNotes, onValueChange = { model.contactNotes = it }, label = { Text("Notes") }, modifier = Modifier.fillMaxWidth(), enabled = !model.busy)
    model.contactRows.forEachIndexed { index, row ->
        OutlinedTextField(
            value = row.type,
            onValueChange = { value -> model.contactRows = model.contactRows.mapIndexed { i, item -> if (i == index) item.copy(type = value) else item } },
            label = { Text("Type: email, sms, signal, whatsapp, wechat, telegram, matrix, other") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !model.busy,
        )
        OutlinedTextField(
            value = row.value,
            onValueChange = { value -> model.contactRows = model.contactRows.mapIndexed { i, item -> if (i == index) item.copy(value = value) else item } },
            label = { Text("Contact value") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = !model.busy,
        )
        if (row.type.trim() == "other") {
            OutlinedTextField(
                value = row.label,
                onValueChange = { value -> model.contactRows = model.contactRows.mapIndexed { i, item -> if (i == index) item.copy(label = value) else item } },
                label = { Text("Label") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = !model.busy,
            )
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { model.contactRows = model.contactRows + ContactRow("email", "", "") }, enabled = !model.busy) { Text("Add contact", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.saveContact() } }, enabled = !model.busy) { Text("Save contact info", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.deleteContact() } }, enabled = !model.busy) { Text("Delete contact info", color = Coral) }
    }
    Text("Second factors", color = Foam1)
    if (model.factors.isEmpty()) {
        Text("No factors were returned. A pending account may not be allowed to list them yet.", color = Foam2)
    }
    model.factors.forEach { factor ->
        val title = listOf(factor.type, factor.label, factor.created).filter { it.isNotEmpty() }.joinToString("  ")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = Salt, modifier = Modifier.weight(1f))
            OutlinedButton(onClick = { model.removeFactorId = factor.id }, enabled = !model.busy) { Text("Remove", color = Coral) }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { scope.launch { model.beginAddTotp() } }, enabled = !model.busy) { Text("Add authenticator app", color = Foam1) }
        if (SecurityKeys.available()) {
            OutlinedButton(onClick = { scope.launch { model.beginAddKey() } }, enabled = !model.busy) { Text("Add security key", color = Foam1) }
        }
        OutlinedButton(onClick = { scope.launch { model.regenerateCodes() } }, enabled = !model.busy) { Text("Regenerate backup codes", color = Foam1) }
    }
    OutlinedButton(onClick = { model.confirmRevokeAll = true }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) {
        Text("Revoke all sessions", color = Coral)
    }
    OutlinedButton(onClick = { model.screen = Screen.Vault }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) {
        Text("Back to files", color = Foam1)
    }
}

@Composable
private fun BillingPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Billing", color = Salt)
    Text("Checkout and the subscription portal open in your web browser after you confirm. This window does not embed a payment page.", color = Foam2)
    Text(model.billingSummary.ifEmpty { "No billing details yet." }, color = Foam1)
    model.plans.forEach { plan ->
        OutlinedButton(onClick = { scope.launch { model.openCheckout(plan.id) } }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) {
            Text("Subscribe: ${plan.label}", color = Foam1)
        }
    }
    OutlinedButton(onClick = { scope.launch { model.openPortal() } }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) {
        Text("Open subscription portal", color = Foam1)
    }
    OutlinedTextField(value = model.invoiceAmount, onValueChange = { model.invoiceAmount = it }, label = { Text("Top-up amount in USD") }, modifier = Modifier.fillMaxWidth(), singleLine = true, enabled = !model.busy)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { scope.launch { model.createInvoice() } }, enabled = !model.busy) { Text("Create invoice", color = Foam1) }
        OutlinedButton(onClick = { scope.launch { model.refreshInvoice() } }, enabled = !model.busy && model.invoiceId.isNotEmpty()) { Text("Refresh invoice", color = Foam1) }
    }
    if (model.invoiceNote.isNotEmpty()) {
        Text(model.invoiceNote, color = Phosphor)
    }
    OutlinedButton(onClick = { scope.launch { model.loadBilling() } }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) { Text("Refresh billing", color = Foam1) }
    OutlinedButton(onClick = { model.screen = Screen.Vault }, enabled = !model.busy, modifier = Modifier.fillMaxWidth()) { Text("Back to files", color = Foam1) }
}

@Composable
private fun SecretDialog(model: AppModel) {
    val prompt = model.secretPrompt ?: return
    AlertDialog(
        onDismissRequest = { model.cancelSecret() },
        title = { DialogTitle(prompt) },
        text = {
            OutlinedTextField(
                value = model.secretEntry,
                onValueChange = { model.secretEntry = it },
                label = { Text("Password") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = { Button(onClick = { model.submitSecret() }) { Text("Continue") } },
        dismissButton = { TextButton(onClick = { model.cancelSecret() }) { Text("Cancel") } },
    )
}

@Composable
private fun VerifiedHashDialog(model: AppModel) {
    val value = model.verifiedHash ?: return
    AlertDialog(
        onDismissRequest = { model.verifiedHash = null },
        title = { DialogTitle("SHA-256") },
        text = { Text(value, fontFamily = FontFamily.Monospace) },
        confirmButton = { Button(onClick = { model.verifiedHash = null }) { Text("Close") } },
        dismissButton = { TextButton(onClick = { copyText(value.substringAfter('\n')) }) { Text("Copy") } },
    )
}

@Composable
private fun RevokeAllDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    if (!model.confirmRevokeAll) return
    AlertDialog(
        onDismissRequest = { model.confirmRevokeAll = false },
        title = { DialogTitle("Revoke all sessions") },
        text = { Text("This signs out every device, including this one.") },
        confirmButton = {
            Button(onClick = { scope.launch { model.revokeAllSessions() } }, colors = ButtonDefaults.buttonColors(containerColor = Coral, contentColor = Salt)) { Text("Revoke") }
        },
        dismissButton = { TextButton(onClick = { model.confirmRevokeAll = false }) { Text("Cancel") } },
    )
}

@Composable
private fun RemoveFactorDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    if (model.removeFactorId == null) return
    AlertDialog(
        onDismissRequest = { model.removeFactorId = null },
        title = { DialogTitle("Remove second factor") },
        text = { Text("Removing a factor signs out every session. If it was your last factor, you will need to enroll a new one at the next sign-in.") },
        confirmButton = {
            Button(onClick = { scope.launch { model.removeFactor() } }, colors = ButtonDefaults.buttonColors(containerColor = Coral, contentColor = Salt)) { Text("Remove") }
        },
        dismissButton = { TextButton(onClick = { model.removeFactorId = null }) { Text("Cancel") } },
    )
}

@Composable
private fun BackupCodesDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val codes = model.revealedCodes
    if (codes.isEmpty()) return
    AlertDialog(
        onDismissRequest = {},
        title = { DialogTitle("New backup codes") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("These replace every unused backup code. They are shown once.", color = Phosphor)
                codes.forEach { Text(it, color = Salt, fontFamily = FontFamily.Monospace) }
            }
        },
        confirmButton = {
            Button(onClick = { model.codesSaved = true; model.revealedCodes = emptyList() }) { Text("I Have Saved These Codes") }
        },
        dismissButton = {
            TextButton(onClick = { scope.launch { saveBackupCodes(codes) } }) { Text("Download") }
        },
    )
}

@Composable
private fun DialogTitle(text: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, modifier = Modifier.weight(1f))
        AlphaWarningBadge()
    }
}

private fun passwordLabel(type: String): String = when (type) {
    "account" -> "Account key"
    "custom" -> "Custom password"
    else -> type
}

private fun Exception.userMessage(): String {
    val api = this as? ApiException
    if (api != null) {
        if (ArkfileHttp.isSessionEnded(api.errorCode)) {
            return ArkfileHttp.sessionEndedMessage(api.errorCode)
        }
        return api.message ?: "Request failed"
    }
    return message ?: "Something went wrong"
}

private fun readServerUrl(): String {
    val saved = Platform.bridge.readSetting("server-url")?.trim().orEmpty()
    val host = runCatching { java.net.URI(saved).host }.getOrNull().orEmpty()
    if (host.isNotEmpty() && net.arkfile.app.http.AlphaGuards.isProductionHost(host)) {
        return "https://localhost:8443"
    }
    return saved.ifEmpty { "https://localhost:8443" }
}

private fun readableBytes(size: Long): String {
    if (size < 1024) return "$size B"
    val units = listOf("KB", "MB", "GB", "TB")
    var value = size.toDouble()
    var unit = "B"
    for (name in units) {
        value /= 1024.0
        unit = name
        if (value < 1024) break
    }
    return String.format("%.1f %s", value, unit)
}

private fun readAccountKeyHours(): Int {
    return try {
        Platform.bridge.readSetting("account-key-hours")?.trim()?.toInt()?.coerceIn(1, 4) ?: 1
    } catch (_: Exception) {
        1
    }
}

private fun writeAccountKeyHours(hours: Int) {
    Platform.bridge.writeSetting("account-key-hours", hours.coerceIn(1, 4).toString())
}

private fun saveServerUrl(url: String) {
    Platform.bridge.writeSetting("server-url", url)
}
