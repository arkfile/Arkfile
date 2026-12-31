package net.arkfile.app

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.WindowPosition
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import java.awt.Dimension
import java.awt.Frame
import java.awt.GraphicsEnvironment
import java.awt.Rectangle
import java.awt.Toolkit
import kotlin.math.min
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import net.arkfile.app.ui.ArkfileApp
import net.arkfile.app.ui.AppModel

private val homeWindowWidth = 1024.dp
private val homeWindowHeight = 900.dp
private const val MIN_WINDOW_WIDTH = 720
private const val MIN_WINDOW_HEIGHT = 520

fun main() = application {
    net.arkfile.app.crypto.SecurityKeys.ceremony = net.arkfile.app.crypto.DesktopSecurityKeys
    val platform = DesktopPlatform()
    Platform.bridge = platform
    val model = AppModel()
    val fitted = homeWindowPlacement()
    Window(
        onCloseRequest = {
            runBlocking {
                withTimeoutOrNull(2_000) { model.logout() }
            }
            exitApplication()
        },
        title = "Arkfile",
        state = rememberWindowState(
            position = WindowPosition(fitted.xDp, fitted.yDp),
            width = fitted.size.width,
            height = fitted.size.height,
        ),
    ) {
        platform.attach(window)
        LaunchedEffect(fitted) {
            pinToUsableDesktop(window, fitted)
        }
        ArkfileApp(model)
    }
}

private data class FittedWindow(
    val size: DpSize,
    val widthPx: Int,
    val heightPx: Int,
    val xPx: Int,
    val yPx: Int,
    val xDp: Dp,
    val yDp: Dp,
)

private fun homeWindowPlacement(): FittedWindow {
    val area = usableDesktop()
    val scale = screenScale()
    val widthPx = min((homeWindowWidth.value * scale).toInt(), area.width).coerceAtLeast(1)
    val heightPx = min((homeWindowHeight.value * scale).toInt(), area.height).coerceAtLeast(1)
    val xPx = area.x + (area.width - widthPx) / 2
    val yPx = area.y + (area.height - heightPx) / 2
    return FittedWindow(
        size = DpSize((widthPx / scale).dp, (heightPx / scale).dp),
        widthPx = widthPx,
        heightPx = heightPx,
        xPx = xPx,
        yPx = yPx,
        xDp = (xPx / scale).dp,
        yDp = (yPx / scale).dp,
    )
}

private fun pinToUsableDesktop(window: Frame, fitted: FittedWindow) {
    val area = usableDesktop()
    window.minimumSize = Dimension(
        min(MIN_WINDOW_WIDTH, area.width).coerceAtLeast(1),
        min(MIN_WINDOW_HEIGHT, area.height).coerceAtLeast(1),
    )
    if (window.width != fitted.widthPx) {
        window.setSize(fitted.widthPx, window.height)
    }
    val overflow = (window.y + window.height) - (area.y + area.height)
    if (overflow > 0) {
        window.setSize(window.width, (window.height - overflow).coerceAtLeast(window.minimumSize.height))
    }
    if (window.y < area.y) {
        window.setLocation(window.x, area.y)
    }
}

private fun usableDesktop(): Rectangle {
    val config = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
    val bounds = config.bounds
    val insets = Toolkit.getDefaultToolkit().getScreenInsets(config)
    return Rectangle(
        bounds.x + insets.left,
        bounds.y + insets.top,
        (bounds.width - insets.left - insets.right).coerceAtLeast(1),
        (bounds.height - insets.top - insets.bottom).coerceAtLeast(1),
    )
}

private fun screenScale(): Float {
    val config = GraphicsEnvironment.getLocalGraphicsEnvironment().defaultScreenDevice.defaultConfiguration
    return config.defaultTransform.scaleX.toFloat().let { if (it > 0f) it else 1f }
}
