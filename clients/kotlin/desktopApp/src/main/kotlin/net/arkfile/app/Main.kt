package net.arkfile.app

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import java.awt.Dimension
import java.awt.GraphicsEnvironment
import java.awt.Toolkit
import kotlin.math.min
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import net.arkfile.app.ui.ArkfileApp
import net.arkfile.app.ui.AppModel

private val homeWindowWidth = 1024.dp
private val homeWindowHeight = 1024.dp

fun main() = application {
    val model = AppModel()
    val fitted = homeWindowSize()
    Window(
        onCloseRequest = {
            runBlocking {
                withTimeoutOrNull(2_000) { model.logout() }
            }
            exitApplication()
        },
        title = "Arkfile",
        state = rememberWindowState(width = fitted.size.width, height = fitted.size.height),
    ) {
        LaunchedEffect(fitted) {
            window.minimumSize = Dimension(fitted.widthPx, fitted.heightPx)
        }
        ArkfileApp(model)
    }
}

private data class FittedWindow(val size: DpSize, val widthPx: Int, val heightPx: Int)

private fun homeWindowSize(): FittedWindow {
    val config = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
    val bounds = config.bounds
    val insets = Toolkit.getDefaultToolkit().getScreenInsets(config)
    val scale = config.defaultTransform.scaleX.toFloat().let { if (it > 0f) it else 1f }
    val availableWidth = (bounds.width - insets.left - insets.right).coerceAtLeast(1)
    val availableHeight = (bounds.height - insets.top - insets.bottom).coerceAtLeast(1)
    val preferredWidth = (homeWindowWidth.value * scale).toInt()
    val preferredHeight = (homeWindowHeight.value * scale).toInt()
    val widthPx = min(preferredWidth, availableWidth)
    val heightPx = min(preferredHeight, availableHeight)
    return FittedWindow(DpSize((widthPx / scale).dp, (heightPx / scale).dp), widthPx, heightPx)
}
