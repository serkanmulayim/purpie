package app.purpie

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import app.purpie.ui.App

/** Single activity hosting the Compose UI; tells the view model when the app is visible (sync runs only then). */
class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels() // app logic, survives rotation

    /** Set up edge-to-edge drawing and the app UI. */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Light status-bar icons over the colored top bars.
        enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        setContent { App(vm) }
        openFromNotification(intent)
    }

    /** A notification was tapped while the app was open. */
    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        openFromNotification(intent)
    }

    /**
     * Go to the chat one of Purpie's own notifications points at. A link from outside (an ntfy notification's
     * purpie://open, or anything another app sends with that scheme) only brings the app to the front: nothing of
     * such an intent is read, so it cannot lead anywhere inside the app.
     */
    private fun openFromNotification(intent: android.content.Intent?) {
        if (intent?.data != null) return
        val server = intent?.getStringExtra(Notifications.EXTRA_SERVER) ?: return
        val profile = intent.getStringExtra(Notifications.EXTRA_PROFILE) ?: return
        val conversation = intent.getStringExtra(Notifications.EXTRA_CONVERSATION) ?: return
        vm.openChat(server, profile, conversation)
    }

    /** Visible: start syncing. */
    override fun onStart() {
        super.onStart()
        vm.setForeground(true)
    }

    /** Hidden: stop syncing to save battery. */
    override fun onStop() {
        vm.setForeground(false)
        if (!isChangingConfigurations) vm.appHidden() // a rotation is not time away for the app lock
        super.onStop()
    }
}
