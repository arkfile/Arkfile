package net.arkfile.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal val ControlShape = RoundedCornerShape(6.dp)
internal val ControlPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)

internal fun phoneUi(): Boolean = System.getProperty("arkfile.android") == "true"

internal fun Modifier.formActionWidth(): Modifier =
    if (phoneUi()) fillMaxWidth() else wrapContentWidth()

internal fun Modifier.controlHeight(): Modifier = heightIn(min = 44.dp)

@Composable
internal fun arkfileFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = Salt,
    unfocusedTextColor = Salt,
    disabledTextColor = Foam2,
    focusedBorderColor = Current2,
    unfocusedBorderColor = Depth4,
    disabledBorderColor = Depth4,
    focusedLabelColor = Foam1,
    unfocusedLabelColor = Foam2,
    cursorColor = Biolum,
    focusedContainerColor = Depth2,
    unfocusedContainerColor = Depth2,
    disabledContainerColor = Depth2,
)

@Composable
internal fun arkfileCheckboxColors() = CheckboxDefaults.colors(
    checkedColor = Biolum,
    uncheckedColor = Foam2,
    checkmarkColor = Depth1,
    disabledCheckedColor = Depth4,
    disabledUncheckedColor = Depth4,
)

@Composable
internal fun ArkfilePrimaryButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fill: Boolean = false,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.then(if (fill) Modifier.fillMaxWidth() else Modifier.formActionWidth()).controlHeight(),
        shape = ControlShape,
        contentPadding = ControlPadding,
        colors = ButtonDefaults.buttonColors(
            containerColor = Biolum,
            contentColor = Depth1,
            disabledContainerColor = Depth4,
            disabledContentColor = Foam2,
        ),
    ) {
        Text(label, color = if (enabled) Color.Black else Foam2, fontWeight = FontWeight.Bold)
    }
}

@Composable
internal fun ArkfileAccentButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fill: Boolean = false,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.then(if (fill) Modifier.fillMaxWidth() else Modifier.formActionWidth()).controlHeight(),
        shape = ControlShape,
        contentPadding = ControlPadding,
        colors = ButtonDefaults.buttonColors(
            containerColor = Current1,
            contentColor = Salt,
            disabledContainerColor = Depth4,
            disabledContentColor = Foam2,
        ),
    ) {
        Text(label, color = if (enabled) Salt else Foam2, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun ArkfileSecondaryButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fill: Boolean = false,
    labelColor: Color = Foam1,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.then(if (fill) Modifier.fillMaxWidth() else Modifier.formActionWidth()).controlHeight(),
        shape = ControlShape,
        contentPadding = ControlPadding,
        border = BorderStroke(1.dp, if (enabled) Depth4 else Depth3),
        colors = ButtonDefaults.buttonColors(
            containerColor = Depth3,
            contentColor = labelColor,
            disabledContainerColor = Depth2,
            disabledContentColor = Foam2,
        ),
    ) {
        Text(label, color = if (enabled) labelColor else Foam2, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun ArkfileDangerButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    fill: Boolean = false,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.then(if (fill) Modifier.fillMaxWidth() else Modifier.formActionWidth()).controlHeight(),
        shape = ControlShape,
        contentPadding = ControlPadding,
        colors = ButtonDefaults.buttonColors(
            containerColor = Coral,
            contentColor = Salt,
            disabledContainerColor = Depth4,
            disabledContentColor = Foam2,
        ),
    ) {
        Text(label, color = if (enabled) Salt else Foam2, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun ArkfileChipButton(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.controlHeight(),
        shape = ControlShape,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
        border = BorderStroke(1.dp, if (selected) Biolum else Depth4),
        colors = ButtonDefaults.buttonColors(
            containerColor = if (selected) Current1 else Depth3,
            contentColor = if (selected) Salt else Foam1,
            disabledContainerColor = Depth2,
            disabledContentColor = Foam2,
        ),
    ) {
        Text(label, color = if (!enabled) Foam2 else if (selected) Salt else Foam1, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun ArkfileNavButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    selected: Boolean = false,
) {
    Button(
        onClick = onClick,
        modifier = modifier.controlHeight(),
        shape = ControlShape,
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
        border = BorderStroke(1.dp, if (selected) Biolum else Current1),
        colors = ButtonDefaults.buttonColors(
            containerColor = if (selected) Current2 else Current1,
            contentColor = if (selected) Depth1 else Salt,
        ),
    ) {
        Text(label, color = if (selected) Depth1 else Salt, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun ArkfileButtonRow(content: @Composable () -> Unit) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        content = { content() },
    )
}

@Composable
internal fun SelectableText(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
    fontSize: androidx.compose.ui.unit.TextUnit = androidx.compose.ui.unit.TextUnit.Unspecified,
    fontFamily: FontFamily? = null,
    fontWeight: FontWeight? = null,
) {
    SelectionContainer(modifier) {
        Text(text, color = color, fontSize = fontSize, fontFamily = fontFamily, fontWeight = fontWeight)
    }
}

@Composable
internal fun ArkfilePasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        modifier = modifier.fillMaxWidth(),
        singleLine = true,
        enabled = enabled,
        colors = arkfileFieldColors(),
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clickable(enabled = enabled) { visible = !visible }
                    .semantics { contentDescription = if (visible) "Hide password" else "Show password" },
                contentAlignment = Alignment.Center,
            ) {
                PasswordEyeIcon(revealed = visible)
            }
        },
    )
}

@Composable
internal fun PasswordEyeIcon(revealed: Boolean, modifier: Modifier = Modifier) {
    Canvas(modifier.size(20.dp)) {
        val stroke = Stroke(width = size.minDimension * 0.1f, cap = StrokeCap.Round)
        val eye = Path().apply {
            moveTo(size.width * 0.08f, size.height * 0.5f)
            quadraticBezierTo(size.width * 0.5f, size.height * 0.12f, size.width * 0.92f, size.height * 0.5f)
            quadraticBezierTo(size.width * 0.5f, size.height * 0.88f, size.width * 0.08f, size.height * 0.5f)
            close()
        }
        drawPath(eye, Foam2, style = stroke)
        drawCircle(Foam2, radius = size.minDimension * 0.14f, center = Offset(size.width * 0.5f, size.height * 0.5f))
        if (!revealed) {
            drawLine(
                color = Foam2,
                start = Offset(size.width * 0.18f, size.height * 0.82f),
                end = Offset(size.width * 0.82f, size.height * 0.18f),
                strokeWidth = size.minDimension * 0.1f,
                cap = StrokeCap.Round,
            )
        }
    }
}

internal data class StatusProgress(val fraction: Float?, val indeterminate: Boolean)

internal fun statusProgress(status: String, transferring: Boolean, busy: Boolean): StatusProgress {
    val match = Regex("""(?:Uploading|Downloading(?: shared)?) chunk (\d+) of (\d+)""").find(status)
    if (match != null) {
        val current = match.groupValues[1].toFloatOrNull() ?: 0f
        val total = match.groupValues[2].toFloatOrNull() ?: 0f
        if (total > 0f) {
            return StatusProgress((current / total).coerceIn(0f, 1f), indeterminate = false)
        }
    }
    val working = transferring || (busy && status.isNotEmpty() && !status.endsWith("finished.") && status != "Upload finished." && status != "Download finished." && status != "Export finished.")
    return StatusProgress(null, indeterminate = working && status.isNotEmpty())
}

@Composable
internal fun ArkfileStatusStrip(
    status: String,
    error: String?,
    transferring: Boolean,
    busy: Boolean,
    modifier: Modifier = Modifier,
) {
    if (status.isEmpty() && error.isNullOrEmpty()) {
        return
    }
    val progress = statusProgress(status, transferring, busy)
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(Depth2)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (status.isNotEmpty()) {
            Text(status, color = Phosphor, fontSize = 14.sp)
        }
        if (!error.isNullOrEmpty()) {
            Text(error, color = Coral, fontSize = 14.sp)
        }
        if (progress.fraction != null) {
            LinearProgressIndicator(
                progress = { progress.fraction },
                modifier = Modifier.fillMaxWidth().height(4.dp),
                color = Phosphor,
                trackColor = Depth4,
            )
        } else if (progress.indeterminate) {
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth().height(4.dp),
                color = Phosphor,
                trackColor = Depth4,
            )
        }
    }
}
