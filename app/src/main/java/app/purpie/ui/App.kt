package app.purpie.ui

import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.Icons
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Row
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.purpie.AppViewModel
import app.purpie.Screen

/** Root: picks the screen from state and shows the error dialog. */
@Composable
fun App(vm: AppViewModel) {
    val state by vm.state.collectAsStateWithLifecycle()
    val activity = LocalContext.current as? ComponentActivity
    LaunchedEffect(state.palette) { // white status-bar icons over the colored top bar; navigation icons by mode
        val clear = android.graphics.Color.TRANSPARENT
        activity?.enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(clear),
            navigationBarStyle = if (state.palette.colors().darkUi) SystemBarStyle.dark(clear)
            else SystemBarStyle.light(clear, clear))
    }
    PurpieTheme(state.palette) {
        BackHandler(enabled = state.screen != Screen.Home &&
            !(state.screen is Screen.AddServer && state.servers.isEmpty())) { vm.back() }
        if (!state.loaded) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        } else {
            when (val s = state.screen) {
                Screen.Home -> HomeScreen(state, vm)
                is Screen.AddServer -> AddServerScreen(state, s.repairId, vm)
                is Screen.Conversations -> ConversationsScreen(state, s.serverId, s.profile, vm)
                is Screen.Chat -> ChatScreen(state, s.serverId, s.profile, s.conversationId, vm)
                is Screen.Settings -> SettingsScreen(state, vm)
                is Screen.ServerSettings -> ServerSettingsScreen(state, s.serverId, vm)
            }
        }
        state.notice?.let { text -> NoticeBanner(text, vm::dismissNotice) }
        state.error?.let { msg ->
            AlertDialog(onDismissRequest = vm::dismissError, confirmButton = {
                TextButton(onClick = vm::dismissError) { Text("OK") }
            }, title = { Text("Something went wrong") }, text = { Text(msg) })
        }
    }
}

/** A passing notice from Hermes (e.g. it is restarting) at the top of the screen, with a close button. */
@Composable
private fun NoticeBanner(text: String, onClose: () -> Unit) {
    Box(Modifier.fillMaxSize().statusBarsPadding().padding(horizontal = 12.dp, vertical = 8.dp),
        contentAlignment = Alignment.TopCenter) {
        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.inverseSurface,
            contentColor = MaterialTheme.colorScheme.inverseOnSurface, shadowElevation = 6.dp) {
            Row(Modifier.padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f, fill = false))
                IconButton(onClick = onClose) { Icon(Icons.Filled.Close, "Close") }
            }
        }
    }
}
