package net.arkfile.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.io.File
import javax.swing.JFileChooser
import javax.swing.SwingUtilities
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.arkfile.app.auth.LoginResult
import net.arkfile.app.auth.LoginService
import net.arkfile.app.auth.SignedIn
import net.arkfile.app.auth.TotpSetup
import net.arkfile.app.auth.VaultFile
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.validateCustomPassword
import net.arkfile.app.crypto.validateSharePassword
import net.arkfile.app.vault.CreatedShare
import net.arkfile.app.vault.HostMismatch
import net.arkfile.app.vault.ShareRow
import net.arkfile.app.vault.VaultService
import net.arkfile.app.http.ApiException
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
    var screen by mutableStateOf(Screen.Login)
    var session by mutableStateOf<SignedIn?>(null)
    var pending by mutableStateOf<LoginResult.NeedTotp?>(null)
    var setup by mutableStateOf<TotpSetup?>(null)
    var codesSaved by mutableStateOf(false)
    var useCustom by mutableStateOf(false)
    var customPassword by mutableStateOf("")
    var hint by mutableStateOf("")
    var shares by mutableStateOf<List<ShareRow>>(emptyList())
    var shareTarget by mutableStateOf<VaultFile?>(null)
    var sharePassword by mutableStateOf("")
    var shareCustomPassword by mutableStateOf("")
    var createdShare by mutableStateOf<CreatedShare?>(null)
    var confirmDelete by mutableStateOf<VaultFile?>(null)
    var customDownload by mutableStateOf<VaultFile?>(null)
    var customDownloadPassword by mutableStateOf("")
    var customDownloadHint by mutableStateOf("")
    var receiveUrl by mutableStateOf("")
    var receivePassword by mutableStateOf("")
    var hostWarning by mutableStateOf<String?>(null)
    private var lastActivity = System.currentTimeMillis()
    private val service = LoginService()

    fun noteActivity() {
        lastActivity = System.currentTimeMillis()
    }

    suspend fun watchIdle() {
        while (true) {
            delay(15_000)
            val current = session
            if (current?.accountKey != null && System.currentTimeMillis() - lastActivity > IDLE_LOCK_MS) {
                lock()
            }
        }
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
                screen = Screen.Login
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
        status = "Preparing authenticator setup..."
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

    suspend fun finishSetup() {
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
                screen = Screen.Login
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
        session?.accountKey?.scrub()
        session = session?.copy(accountKey = null)
        if (session != null) {
            screen = Screen.Locked
        }
        status = ""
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
            session = current.copy(accountKey = key)
            screen = Screen.Vault
            status = ""
            noteActivity()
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
        val pendingLogin = pending
        session = null
        pending = null
        setup = null
        screen = Screen.Login
        status = ""
        current?.accountKey?.scrub()
        pendingLogin?.password?.scrub()
        try {
            current?.http?.logout()
        } catch (_: Exception) {
            current?.http?.clearSession()
        }
    }

    suspend fun uploadFile() {
        val current = session ?: return
        val key = current.accountKey ?: run {
            error = "Unlock the account key before uploading."
            return
        }
        if (busy) return
        val chosen = chooseFile(directories = false) ?: return
        val custom = if (useCustom) customPassword else ""
        if (useCustom) {
            val check = validateCustomPassword(custom)
            if (!check.meetsRequirement) {
                error = check.reasons.joinToString(" ")
                return
            }
        }
        busy = true
        error = null
        val customBytes = if (useCustom) custom.utf8() else null
        customPassword = ""
        val hintText = if (useCustom) hint else null
        hint = ""
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).upload(chosen, key, customBytes, hintText) { report(it) }
            }
            reloadFiles()
            status = "Upload finished."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            customBytes?.scrub()
            busy = false
        }
    }

    suspend fun downloadFile(file: VaultFile) {
        val current = session ?: return
        val key = current.accountKey ?: run {
            error = "Unlock the account key before downloading."
            return
        }
        if (busy) return
        if (file.passwordType == "custom") {
            customDownload = file
            customDownloadPassword = ""
            customDownloadHint = ""
            busy = true
            try {
                customDownloadHint = withContext(Dispatchers.IO) {
                    VaultService(current.http, current.username).hint(file.fileId, key).orEmpty()
                }
            } catch (_: Exception) {
                customDownloadHint = ""
            } finally {
                busy = false
            }
            return
        }
        val directory = chooseFile(directories = true) ?: return
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).download(file.fileId, directory, key, null) { report(it) }
            }
            status = "Download finished."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun finishCustomDownload() {
        val current = session ?: return
        val file = customDownload ?: return
        val key = current.accountKey ?: return
        val directory = chooseFile(directories = true) ?: return
        val secret = customDownloadPassword
        customDownloadPassword = ""
        val bytes = secret.utf8()
        busy = true
        error = null
        try {
            withContext(Dispatchers.IO) {
                VaultService(current.http, current.username).download(file.fileId, directory, key, bytes) { report(it) }
            }
            customDownload = null
            status = "Download finished."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            bytes.scrub()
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
            reloadFiles()
            status = "File deleted."
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    suspend fun createShare() {
        val current = session ?: return
        val file = shareTarget ?: return
        val key = current.accountKey ?: return
        val check = validateSharePassword(sharePassword)
        if (!check.meetsRequirement) {
            error = check.reasons.joinToString(" ")
            return
        }
        if (busy) return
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
                    expiresAfterMinutes = 24 * 60,
                    maxAccesses = null,
                ) { report(it) }
            }
            createdShare = created
            shareTarget = null
            shares = withContext(Dispatchers.IO) { VaultService(current.http, current.username).listShares() }
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            custom?.scrub()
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
        val directory = chooseFile(directories = true) ?: return
        val http = session?.http ?: ArkfileHttp(serverUrl.trim())
        if (busy) return
        busy = true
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
                ) { report(it) }
            }
            hostWarning = null
            screen = if (session == null) Screen.Login else Screen.Vault
            status = "Saved ${saved.name}"
        } catch (err: HostMismatch) {
            hostWarning = err.host
            status = ""
        } catch (err: Exception) {
            error = err.userMessage()
            status = ""
        } finally {
            busy = false
        }
    }

    private suspend fun report(text: String) {
        withContext(Dispatchers.Main) { status = text }
    }

    suspend fun reloadFiles() {
        val current = session ?: return
        val key = current.accountKey ?: return
        val files = withContext(Dispatchers.IO) {
            LoginService().listOwnedFiles(current.http, key, current.username)
        }
        session = current.copy(files = files)
    }

    private fun apply(result: LoginResult) {
        when (result) {
            is LoginResult.Ready -> {
                session = result.session
                screen = Screen.Vault
                status = ""
            }
            is LoginResult.NeedTotp -> {
                pending = result
                screen = if (result.setup || result.methods.isEmpty()) Screen.SetupPrompt else Screen.Totp
                status = ""
            }
        }
    }
}

enum class Screen { Login, Totp, SetupPrompt, Setup, Vault, Locked, Receive }

@Composable
fun ArkfileApp(model: AppModel) {
    val scope = rememberCoroutineScope()
    androidx.compose.runtime.LaunchedEffect(Unit) {
        model.watchIdle()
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(Depth1)
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Arkfile", color = Biolum, fontSize = 28.sp)
            Text("Privacy-first file vault", color = Foam2)
            if (model.status.isNotEmpty()) {
                Text(model.status, color = Phosphor)
            }
            model.error?.let { Text(it, color = Coral) }
            ConfirmDeleteDialog(model, scope)
            ShareResultDialog(model)
            HostWarningDialog(model, scope)
            when (model.screen) {
                Screen.Login -> LoginPane(model, scope)
                Screen.Totp -> TotpPane(model, scope)
                Screen.SetupPrompt -> SetupPromptPane(model, scope)
                Screen.Setup -> SetupPane(model, scope)
                Screen.Vault -> VaultPane(model, scope)
                Screen.Locked -> LockedPane(model, scope)
                Screen.Receive -> ReceivePane(model, scope)
            }
        }
    }
}

@Composable
private fun LoginPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    OutlinedTextField(
        value = model.serverUrl,
        onValueChange = { model.noteActivity(); model.serverUrl = it },
        label = { Text("Server") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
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
        onClick = { scope.launch { model.login(registering = false) } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Log in") }
    OutlinedButton(
        onClick = { scope.launch { model.login(registering = true) } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Create account", color = Foam1) }
    OutlinedButton(
        onClick = { model.screen = Screen.Receive },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Open a shared file", color = Foam1) }
}

@Composable
private fun TotpPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val methods = model.pending?.methods.orEmpty()
    val webauthnOnly = methods.isNotEmpty() && methods.none { it == "totp" }
    Text(
        if (webauthnOnly) {
            "This account uses a hardware security key. This app cannot use security keys. Enter a backup code, or add an authenticator on the website or with arkfile-client."
        } else {
            "Enter the 6-digit authenticator code."
        },
        color = Foam1,
    )
    var backup by remember { mutableStateOf(webauthnOnly) }
    OutlinedTextField(
        value = model.code,
        onValueChange = { model.noteActivity(); model.code = it },
        label = { Text(if (backup) "Backup code" else "Authenticator code") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    Button(
        onClick = { scope.launch { model.submitTotp(backup) } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text(if (backup) "Use backup code" else "Verify") }
    if (!webauthnOnly) {
        OutlinedButton(
            onClick = { backup = !backup },
            enabled = !model.busy,
            modifier = Modifier.fillMaxWidth().height(36.dp),
        ) { Text(if (backup) "Use authenticator code" else "Use a backup code", color = Foam1) }
    }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Cancel", color = Foam1) }
}

@Composable
private fun SetupPromptPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text(
        "This account still needs an authenticator. Setup shows a secret and backup codes once. Save the codes before confirming the authenticator.",
        color = Foam1,
    )
    Button(
        onClick = { scope.launch { model.startSetup() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Set up authenticator") }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Cancel", color = Foam1) }
}

@Composable
private fun SetupPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val setup = model.setup
    Text("Authenticator secret", color = Foam2)
    Text(setup?.manualEntry?.ifEmpty { setup.secret }.orEmpty(), color = Salt, fontFamily = FontFamily.Monospace)
    Text("Backup codes", color = Foam2)
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        setup?.backupCodes?.forEach { code ->
            Text(code, color = Salt, fontFamily = FontFamily.Monospace)
        }
    }
    Button(
        onClick = { model.codesSaved = true },
        enabled = !model.codesSaved && !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Current1, contentColor = Salt),
    ) { Text(if (model.codesSaved) "Codes saved" else "I Have Saved These Codes") }
    OutlinedTextField(
        value = model.code,
        onValueChange = { model.noteActivity(); model.code = it },
        label = { Text("Authenticator code") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = model.codesSaved && !model.busy,
    )
    Button(
        onClick = { scope.launch { model.finishSetup() } },
        enabled = model.codesSaved && !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Confirm authenticator") }
}

@Composable
private fun VaultPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val session = model.session ?: return
    Text(session.username, color = Foam1)
    if (!session.approved) {
        Text("This account is waiting for approval. File access stays closed until then.", color = Phosphor)
    }
    if (session.accountKey == null) {
        Text("The account key is locked.", color = Phosphor)
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { model.lock() }, enabled = session.accountKey != null) {
            Text("Lock", color = Foam1)
        }
        Spacer(Modifier.width(8.dp))
        OutlinedButton(onClick = { scope.launch { model.logout() } }) {
            Text("Log out", color = Foam1)
        }
        OutlinedButton(onClick = { model.screen = Screen.Receive }, enabled = !model.busy) {
            Text("Open a share", color = Foam1)
        }
    }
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
    Button(
        onClick = { scope.launch { model.uploadFile() } },
        enabled = !model.busy && session.accountKey != null,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Upload") }
    if (session.files.isEmpty()) {
        Text("No files yet.", color = Foam2)
    }
    session.files.forEach { file ->
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(Depth3, RoundedCornerShape(8.dp))
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(file.name, color = Salt)
            Text(
                listOf(file.sizeLabel, passwordLabel(file.passwordType)).filter { it.isNotEmpty() }.joinToString("  "),
                color = Foam2,
                fontSize = 13.sp,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { scope.launch { model.downloadFile(file) } }, enabled = !model.busy) {
                    Text("Download", color = Foam1)
                }
                OutlinedButton(onClick = { model.shareTarget = file }, enabled = !model.busy) {
                    Text("Share", color = Foam1)
                }
                OutlinedButton(onClick = { model.confirmDelete = file }, enabled = !model.busy) {
                    Text("Delete", color = Coral)
                }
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
            }
        }
    }
    if (model.shares.isNotEmpty()) {
        Text("Shares", color = Foam1)
        model.shares.forEach { share ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Depth3, RoundedCornerShape(8.dp))
                    .padding(12.dp),
            ) {
                Text(share.url, color = Salt, fontSize = 16.sp)
                Text("Created: ${share.created}", color = Foam2, fontSize = 13.sp)
                Text(if (share.expires.isBlank()) "Expiration: Never expires" else "Expiration: ${share.expires}", color = Foam2, fontSize = 13.sp)
                Text("Downloads: ${share.downloads}", color = Foam2, fontSize = 13.sp)
                if (share.active) {
                    OutlinedButton(onClick = { scope.launch { model.revokeShare(share) } }, enabled = !model.busy) {
                        Text("Revoke", color = Coral)
                    }
                }
            }
        }
    }
}

@Composable
private fun LockedPane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    var secret by remember { mutableStateOf("") }
    Text("Enter the account password to unlock file names. The server session is still open.", color = Foam1)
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
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Unlock") }
    OutlinedButton(
        onClick = { scope.launch { model.logout() } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Log out", color = Foam1) }
}

@Composable
private fun ReceivePane(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    Text("Paste a share link or a share id, then the share password.", color = Foam1)
    OutlinedTextField(
        value = model.receiveUrl,
        onValueChange = { model.receiveUrl = it },
        label = { Text("Share link") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        enabled = !model.busy,
    )
    OutlinedTextField(
        value = model.receivePassword,
        onValueChange = { model.receivePassword = it },
        label = { Text("Share password") },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        enabled = !model.busy,
    )
    Button(
        onClick = { scope.launch { model.receiveShare(allowOtherHost = false) } },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Biolum, contentColor = Depth1),
    ) { Text("Download shared file") }
    OutlinedButton(
        onClick = { model.screen = if (model.session == null) Screen.Login else Screen.Vault },
        enabled = !model.busy,
        modifier = Modifier.fillMaxWidth().height(36.dp),
    ) { Text("Back", color = Foam1) }
}

@Composable
private fun ConfirmDeleteDialog(model: AppModel, scope: kotlinx.coroutines.CoroutineScope) {
    val file = model.confirmDelete ?: return
    AlertDialog(
        onDismissRequest = { if (!model.busy) model.confirmDelete = null },
        title = { Text("Delete file") },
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
private fun ShareResultDialog(model: AppModel) {
    val created = model.createdShare ?: return
    AlertDialog(
        onDismissRequest = { model.createdShare = null },
        title = { Text("Share ready") },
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
        title = { Text("Different server") },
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
    Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(value), null)
}

private suspend fun chooseFile(directories: Boolean): File? = suspendCancellableCoroutine { cont ->
    SwingUtilities.invokeLater {
        val chooser = JFileChooser()
        chooser.fileSelectionMode = if (directories) JFileChooser.DIRECTORIES_ONLY else JFileChooser.FILES_ONLY
        val result = if (directories) chooser.showOpenDialog(null) else chooser.showOpenDialog(null)
        val chosen = if (result == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
        if (cont.isActive) {
            cont.resume(chosen)
        }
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
        return api.message ?: "Request failed"
    }
    return message ?: "Something went wrong"
}

private fun serverUrlFile(): File {
    val dir = File(System.getProperty("user.home"), ".config/arkfile")
    return File(dir, "desktop-server-url")
}

private fun readServerUrl(): String {
    val saved = try {
        serverUrlFile().readText().trim()
    } catch (_: Exception) {
        ""
    }
    return saved.ifEmpty { "https://localhost:8443" }
}

private fun saveServerUrl(url: String) {
    try {
        val file = serverUrlFile()
        file.parentFile?.mkdirs()
        file.writeText(url)
    } catch (_: Exception) {
        // Remembering the server URL is optional.
    }
}
