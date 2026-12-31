package com.netpulse.debug.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object NetPulseColors {
    val Background = Color(0xFF090E17)
    val Surface = Color(0xFF111827)
    val SurfaceVariant = Color(0xFF1A2333)
    val Border = Color(0xFF263248)
    val Cyan = Color(0xFF22D3EE)
    val Emerald = Color(0xFF10B981)
    val Amber = Color(0xFFF59E0B)
    val Rose = Color(0xFFF43F5E)
    val Indigo = Color(0xFF818CF8)
    val Violet = Color(0xFFA78BFA)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
    val TextMuted = Color(0xFF64748B)
}

private val NetPulseDarkColorScheme = darkColorScheme(
    primary = NetPulseColors.Cyan,
    onPrimary = Color(0xFF04131A),
    primaryContainer = Color(0xFF0E3A4A),
    onPrimaryContainer = NetPulseColors.Cyan,
    secondary = NetPulseColors.Emerald,
    onSecondary = Color(0xFF031A12),
    secondaryContainer = Color(0xFF0D3327),
    onSecondaryContainer = NetPulseColors.Emerald,
    tertiary = NetPulseColors.Indigo,
    background = NetPulseColors.Background,
    onBackground = NetPulseColors.TextPrimary,
    surface = NetPulseColors.Surface,
    onSurface = NetPulseColors.TextPrimary,
    surfaceVariant = NetPulseColors.SurfaceVariant,
    onSurfaceVariant = NetPulseColors.TextSecondary,
    outline = NetPulseColors.Border,
    error = NetPulseColors.Rose,
    onError = Color.White
)

private val NetPulseTypography = Typography(
    titleLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 20.sp,
        letterSpacing = (-0.3).sp
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
        fontWeight = FontWeight.Medium
    )
)

@Composable
fun NetPulseTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NetPulseDarkColorScheme,
        typography = NetPulseTypography,
        content = content
    )
}
