package net.arkfile.app

import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import net.arkfile.app.ui.ArkfileApp
import net.arkfile.app.ui.AppModel

fun main() = application {
    val model = AppModel()
    Window(
        onCloseRequest = {
            runBlocking {
                withTimeoutOrNull(2_000) { model.logout() }
            }
            exitApplication()
        },
        title = "Arkfile",
        state = rememberWindowState(width = 980.dp, height = 760.dp),
    ) {
        ArkfileApp(model)
    }
}
