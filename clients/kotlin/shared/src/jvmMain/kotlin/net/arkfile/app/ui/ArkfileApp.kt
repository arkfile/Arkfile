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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.arkfile.app.auth.LoginResult
import net.arkfile.app.auth.LoginService
import net.arkfile.app.auth.SignedIn
import net.arkfile.app.auth.TotpSetup
import net.arkfile.app.crypto.scrub
import net.arkfile.app.crypto.utf8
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

enum class Screen { Login, Totp, SetupPrompt, Setup, Vault, Locked }

@Composable
fun ArkfileApp(model: AppModel) {
    val scope = rememberCoroutineScope()
    androidx.compose.runtime.LaunchedEffect(Unit) {
        model.watchIdle()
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
            when (model.screen) {
                Screen.Login -> LoginPane(model, scope)
                Screen.Totp -> TotpPane(model, scope)
                Screen.SetupPrompt -> SetupPromptPane(model, scope)
                Screen.Setup -> SetupPane(model, scope)
                Screen.Vault -> VaultPane(model, scope)
                Screen.Locked -> LockedPane(model, scope)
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
    }
    Text(
        "Upload, download, and sharing are the next part of this desktop app. This window lists the files already in the vault.",
        color = Foam2,
    )
    if (session.files.isEmpty()) {
        Text("No files yet.", color = Foam2)
    }
    session.files.forEach { file ->
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(Depth3, RoundedCornerShape(8.dp))
                .padding(12.dp),
        ) {
            Text(file.name, color = Salt)
            Text(
                listOf(file.sizeLabel, passwordLabel(file.passwordType)).filter { it.isNotEmpty() }.joinToString("  "),
                color = Foam2,
                fontSize = 13.sp,
            )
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
