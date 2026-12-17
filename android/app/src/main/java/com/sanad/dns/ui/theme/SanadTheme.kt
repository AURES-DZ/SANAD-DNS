package com.sanad.dns.ui.theme

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF64B5F6),
    primaryContainer = Color(0xFF1E3A5F),
    onPrimary = Color(0xFF001D35),
    onPrimaryContainer = Color(0xFFD6E4F0),
    secondary = Color(0xFF4DD0E1),
    secondaryContainer = Color(0xFF004D4E),
    onSecondary = Color(0xFF001D35),
    onSecondaryContainer = Color(0xFFD6E4F0),
    tertiary = Color(0xFFF06292),
    tertiaryContainer = Color(0xFF5C002B),
    onTertiary = Color(0xFF3F0013),
    onTertiaryContainer = Color(0xFFFFD8E4),
    error = Color(0xFFFFB4AB),
    errorContainer = Color(0xFF690005),
    onError = Color(0xFF410E0B),
    onErrorContainer = Color(0xFFF9DEDC),
    background = Color(0xFF1C1B1F),
    onBackground = Color(0xFFE6E1E5),
    surface = Color(0xFF1C1B1F),
    onSurface = Color(0xFFE6E1E5),
    surfaceVariant = Color(0xFF49454F),
    onSurfaceVariant = Color(0xFFCAC4D0),
    outline = Color(0xFF938F99),
    outlineVariant = Color(0xFF49454F),
    shadow = Color(0xFF000000),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFFE6E1E5),
    inverseOnSurface = Color(0xFF313033),
    inversePrimary = Color(0xFF2196F3),
)

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF2196F3),
    primaryContainer = Color(0xFFD6E4F0),
    onPrimary = Color(0xFFFFFFFF),
    onPrimaryContainer = Color(0xFF001D35),
    secondary = Color(0xFF03DAC6),
    secondaryContainer = Color(0xFFD6E4F0),
    onSecondary = Color(0xFF000000),
    onSecondaryContainer = Color(0xFF001D35),
    tertiary = Color(0xFFFF0266),
    tertiaryContainer = Color(0xFFFFD8E4),
    onTertiary = Color(0xFFFFFFFF),
    onTertiaryContainer = Color(0xFF3F0013),
    error = Color(0xFFB3261E),
    errorContainer = Color(0xFFF9DEDC),
    onError = Color(0xFFFFFFFF),
    onErrorContainer = Color(0xFF410E0B),
    background = Color(0xFFFFFBFE),
    onBackground = Color(0xFF1C1B1F),
    surface = Color(0xFFFFFBFE),
    onSurface = Color(0xFF1C1B1F),
    surfaceVariant = Color(0xFFE7E0EC),
    onSurfaceVariant = Color(0xFF49454F),
    outline = Color(0xFF79747E),
    outlineVariant = Color(0xFFCAC4D0),
    shadow = Color(0xFF000000),
    scrim = Color(0xFF000000),
    inverseSurface = Color(0xFF313033),
    inverseOnSurface = Color(0xFFF4EFF4),
    inversePrimary = Color(0xFF64B5F6),
)

@Composable
fun SanadTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val activity = (view.context as? Activity) ?: return@SideEffect
            val windowInsetsController = WindowCompat.getInsetsController(activity.window, activity.window.decorView)
            windowInsetsController.isAppearanceLightStatusBars = !darkTheme
            windowInsetsController.isAppearanceLightNavigationBars = darkTheme
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = SanadTypography,
        shapes = SanadShapes,
        content = content
    )
}

object SanadTypography {
    val headlineLarge = androidx.compose.material3.Typography().headlineLarge
    val headlineMedium = androidx.compose.material3.Typography().headlineMedium
    val headlineSmall = androidx.compose.material3.Typography().headlineSmall
    val titleLarge = androidx.compose.material3.Typography().titleLarge
    val titleMedium = androidx.compose.material3.Typography().titleMedium
    val titleSmall = androidx.compose.material3.Typography().titleSmall
    val bodyLarge = androidx.compose.material3.Typography().bodyLarge
    val bodyMedium = androidx.compose.material3.Typography().bodyMedium
    val bodySmall = androidx.compose.material3.Typography().bodySmall
    val labelLarge = androidx.compose.material3.Typography().labelLarge
    val labelMedium = androidx.compose.material3.Typography().labelMedium
    val labelSmall = androidx.compose.material3.Typography().labelSmall
}

object SanadShapes {
    val extraSmall = androidx.compose.material3.Shapes().extraSmall
    val small = androidx.compose.material3.Shapes().small
    val medium = androidx.compose.material3.Shapes().medium
    val large = androidx.compose.material3.Shapes().large
    val extraLarge = androidx.compose.material3.Shapes().extraLarge
}

fun enableEdgeToEdge(activity: Activity) {
    WindowCompat.setDecorFitsSystemWindows(activity.window, false)
    val windowInsetsController = WindowCompat.getInsetsController(activity.window, activity.window.decorView)
    // Use dark theme detection for system bars
    val isDarkTheme = (activity.resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) == android.content.res.Configuration.UI_MODE_NIGHT_YES
    windowInsetsController.isAppearanceLightStatusBars = !isDarkTheme
    windowInsetsController.isAppearanceLightNavigationBars = isDarkTheme
}