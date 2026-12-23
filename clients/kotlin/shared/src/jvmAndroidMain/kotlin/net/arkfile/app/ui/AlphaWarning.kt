package net.arkfile.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

const val ALPHA_WARNING_TEXT =
    "This is an Alpha release. Please do not store or access sensitive data via this app!"

@Composable
fun AlphaWarningBadge(modifier: Modifier = Modifier) {
    var pinned by remember { mutableStateOf(false) }
    var hovered by remember { mutableStateOf(false) }
    val showMessage = pinned || hovered
    Column(modifier = modifier, horizontalAlignment = Alignment.Start) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .background(Salt, CircleShape)
                .pointerInput(Unit) {
                    awaitPointerEventScope {
                        while (true) {
                            val event = awaitPointerEvent()
                            hovered = event.type != PointerEventType.Exit
                        }
                    }
                }
                .clickable { pinned = !pinned }
                .semantics { contentDescription = ALPHA_WARNING_TEXT },
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.size(44.dp)) {
                val cx = size.width / 2f
                val cy = size.height / 2f
                val height = size.minDimension * 0.58f
                val halfBase = height / 1.7320508f
                val path = Path().apply {
                    moveTo(cx, cy - (2f * height / 3f))
                    lineTo(cx + halfBase, cy + (height / 3f))
                    lineTo(cx - halfBase, cy + (height / 3f))
                    close()
                }
                drawPath(path, Coral)
                val markCenterY = cy + size.minDimension * 0.02f
                val stroke = size.minDimension * 0.055f
                drawLine(
                    color = Salt,
                    start = androidx.compose.ui.geometry.Offset(cx, markCenterY - size.minDimension * 0.13f),
                    end = androidx.compose.ui.geometry.Offset(cx, markCenterY + size.minDimension * 0.04f),
                    strokeWidth = stroke,
                    cap = StrokeCap.Round,
                )
                drawCircle(
                    color = Salt,
                    radius = stroke * 0.55f,
                    center = androidx.compose.ui.geometry.Offset(cx, markCenterY + size.minDimension * 0.12f),
                )
            }
        }
        if (showMessage) {
            Text(
                ALPHA_WARNING_TEXT,
                color = Salt,
                fontSize = 13.sp,
                modifier = Modifier
                    .padding(top = 6.dp)
                    .widthIn(max = 280.dp)
                    .background(Depth3, RoundedCornerShape(6.dp))
                    .padding(horizontal = 10.dp, vertical = 8.dp),
            )
        }
    }
}
