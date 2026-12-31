package net.arkfile.app.ui

import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val Depth1 = Color(0xFF060D1A)
val Depth2 = Color(0xFF0A1628)
val Depth3 = Color(0xFF112240)
val Depth4 = Color(0xFF1E3A5F)
val Current1 = Color(0xFF2D6A9F)
val Current2 = Color(0xFF4A9FD4)
val Foam1 = Color(0xFFCCE7FF)
val Foam2 = Color(0xFF8AB8D8)
val Biolum = Color(0xFF00D4AA)
val Phosphor = Color(0xFFF0A500)
val Coral = Color(0xFFE05C5C)
val Salt = Color(0xFFFFFFFF)

fun arkfileColors() = darkColorScheme(
    primary = Biolum,
    onPrimary = Depth1,
    secondary = Current1,
    onSecondary = Salt,
    background = Depth1,
    onBackground = Foam1,
    surface = Depth2,
    onSurface = Foam1,
    surfaceVariant = Depth3,
    onSurfaceVariant = Foam2,
    outline = Depth4,
    outlineVariant = Depth4,
    error = Coral,
    onError = Salt,
)

fun arkfileTypography() = Typography(
    bodyLarge = TextStyle(fontSize = 16.sp, color = Foam1),
    bodyMedium = TextStyle(fontSize = 14.sp, color = Foam1),
    labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.1.sp),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp),
    labelSmall = TextStyle(fontSize = 11.sp, lineHeight = 16.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp),
)
