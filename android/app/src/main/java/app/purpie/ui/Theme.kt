package app.purpie.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.purpie.data.ChatPalette

/** Colors of one chat look, for light or dark mode. */
data class ChatColors(
    val background: Color, // behind everything (also the list screens)
    val surface: Color, // top bars, input field, sheets
    val user: Color, // your bubbles
    val onUser: Color, // text on your bubbles
    val agent: Color, // the agent's bubbles
    val onAgent: Color, // text on the agent's bubbles
    val agentCode: Color, // code blocks and tables inside the agent's bubbles
    val accent: Color, // buttons, links, section titles
    val accentContainer: Color, // light accent fills (avatars, chips)
    val onAccentContainer: Color, // text on accent fills
    val bar: Color, // top bars (and behind the status bar)
    val onBar: Color = Color.White, // text and icons on top bars
    val darkUi: Boolean = false, // dark mode (whatever the phone's own setting)
) {
    /** Separator lines between messages, profiles and chats. */
    val divider: Color get() = accent.copy(alpha = 0.22f)
}

/** The colors of each mode. Light uses a lighter purple and green than Dark; text colors are chosen for contrast. */
fun ChatPalette.colors(): ChatColors = when (this) {
    ChatPalette.DARK -> ChatColors(
        background = Color(0xFF26272B), surface = Color(0xFF303136),
        user = Color(0xFF3A2468), onUser = Color.White,
        agent = Color(0xFF18221E), onAgent = Color.White, agentCode = Color(0xFF253530),
        accent = Color(0xFFB794F6), accentContainer = Color(0xFF3D2E63), onAccentContainer = Color(0xFFEDE7FE),
        bar = Color(0xFF5B21B6), darkUi = true,
    )
    ChatPalette.LIGHT -> ChatColors(
        background = Color(0xFFF3F2F6), surface = Color(0xFFFFFFFF),
        user = Color(0xFF7C4DCC), onUser = Color.White,
        agent = Color(0xFFDCEFE5), onAgent = Color(0xFF12261C), agentCode = Color(0xFFC5E3D3),
        accent = Color(0xFF6D3FC0), accentContainer = Color(0xFFE6DCFA), onAccentContainer = Color(0xFF2A1260),
        bar = Color(0xFF7C4DCC),
    )
}

/** Chat colors of the current palette, for bubbles and the chat background. */
val LocalChatColors = staticCompositionLocalOf { ChatPalette.DARK.colors() }

/** Blend a translucent color over an opaque one. */
private fun Color.over(under: Color): Color =
    Color(red * alpha + under.red * (1 - alpha), green * alpha + under.green * (1 - alpha),
        blue * alpha + under.blue * (1 - alpha), 1f)

/** Material colors built from a palette, so every screen shares its background and accent. */
private fun schemeOf(c: ChatColors, dark: Boolean): ColorScheme {
    val base = if (dark) darkColorScheme() else lightColorScheme()
    return base.copy(
        primary = c.accent, onPrimary = if (dark) Color(0xFF1B1030) else Color.White,
        primaryContainer = c.accentContainer, onPrimaryContainer = c.onAccentContainer,
        secondary = c.accent, secondaryContainer = c.accentContainer, onSecondaryContainer = c.onAccentContainer,
        background = c.background, surface = c.background, surfaceContainer = c.surface,
        surfaceContainerLow = c.surface, surfaceContainerHigh = c.surface, surfaceContainerLowest = c.surface,
        surfaceContainerHighest = c.surface,
        surfaceVariant = c.accentContainer.copy(alpha = 0.6f).over(c.surface),
    )
}

/** App-wide text: the system sans-serif (Roboto), slightly roomier body text. */
private val AppTypography = Typography().let { base ->
    base.copy(
        bodyLarge = base.bodyLarge.copy(fontSize = 16.sp, lineHeight = 22.sp),
        titleLarge = base.titleLarge.copy(letterSpacing = 0.sp),
    )
}

/** the agent's replies: the same system font as your messages, with a little more line height for long answers. */
private val AgentTypography = AppTypography.let { base ->
    base.copy(
        bodyLarge = base.bodyLarge.copy(fontSize = 16.sp, lineHeight = 24.sp),
        bodyMedium = base.bodyMedium.copy(fontSize = 16.sp, lineHeight = 24.sp),
        titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold),
        titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold),
        headlineLarge = base.headlineLarge.copy(fontSize = 26.sp, lineHeight = 32.sp, fontWeight = FontWeight.SemiBold),
        headlineMedium = base.headlineMedium.copy(fontSize = 23.sp, lineHeight = 29.sp, fontWeight = FontWeight.SemiBold),
        headlineSmall = base.headlineSmall.copy(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
    )
}

/** App theme from the chosen mode (dark or light), independent of the phone's own setting. */
@Composable
fun PurpieTheme(palette: ChatPalette, content: @Composable () -> Unit) {
    val chat = palette.colors()
    CompositionLocalProvider(LocalChatColors provides chat) {
        MaterialTheme(colorScheme = schemeOf(chat, chat.darkUi), typography = AppTypography,
            content = content)
    }
}

/** Content inside an agent bubble: its text color, and code blocks and tables in the bubble's code color. */
@Composable
fun AgentText(content: @Composable () -> Unit) {
    val c = LocalChatColors.current
    val scheme = MaterialTheme.colorScheme.copy(onSurface = c.onAgent, onBackground = c.onAgent,
        onSurfaceVariant = c.onAgent.copy(alpha = 0.8f), surfaceVariant = c.agentCode, surface = c.agent)
    // Links in the agent's text open only when they are web or mail links (see Links).
    val system = androidx.compose.ui.platform.LocalUriHandler.current
    val links = androidx.compose.runtime.remember(system) {
        object : androidx.compose.ui.platform.UriHandler {
            /** Open a link from a message, if its scheme is allowed. */
            override fun openUri(uri: String) {
                if (app.purpie.data.Links.allowed(uri)) system.openUri(uri)
            }
        }
    }
    androidx.compose.runtime.CompositionLocalProvider(androidx.compose.ui.platform.LocalUriHandler provides links) {
        MaterialTheme(colorScheme = scheme, typography = AgentTypography, content = content)
    }
}

/** Top-bar colors of the current palette: the deep palette color with white text and icons. */
@androidx.compose.material3.ExperimentalMaterial3Api
@Composable
fun barColors(): androidx.compose.material3.TopAppBarColors {
    val c = LocalChatColors.current
    return androidx.compose.material3.TopAppBarDefaults.topAppBarColors(containerColor = c.bar,
        titleContentColor = c.onBar, navigationIconContentColor = c.onBar, actionIconContentColor = c.onBar)
}

/** A separator line in the palette's divider color. */
@Composable
fun Separator(modifier: androidx.compose.ui.Modifier = androidx.compose.ui.Modifier) {
    androidx.compose.material3.HorizontalDivider(modifier, thickness = 1.dp, color = LocalChatColors.current.divider)
}
