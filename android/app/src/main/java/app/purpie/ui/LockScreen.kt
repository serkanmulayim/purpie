package app.purpie.ui

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.purpie.TestHooks

/** Asks the person to prove who they are with fingerprint, face or the phone's own PIN, pattern or password. */
object DeviceAuth {
    /** What may unlock: any biometric the phone accepts, or its screen lock. */
    private const val ALLOWED = BiometricManager.Authenticators.BIOMETRIC_WEAK or
        BiometricManager.Authenticators.DEVICE_CREDENTIAL
    private var asking = false // one system dialog at a time (main thread only)

    /** Whether this phone has a screen lock to ask for. */
    fun available(context: Context): Boolean = TestHooks.authResult() != null ||
        context.getSystemService(BiometricManager::class.java)?.canAuthenticate(ALLOWED) == BiometricManager.BIOMETRIC_SUCCESS

    /** Show the system's dialog; [onResult] gets true when the person passed, false when they did not or closed it. */
    fun ask(activity: Activity, title: String, onResult: (Boolean) -> Unit) {
        TestHooks.authResult()?.let { onResult(it); return } // a UI test: no system dialog
        if (asking) return
        asking = true
        val done = { ok: Boolean -> asking = false; onResult(ok) }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            /** Passed. */
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) = done(true)

            /** Closed, or too many wrong tries. (One wrong try keeps the dialog open: onAuthenticationFailed.) */
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) = done(false)
        }
        runCatching {
            BiometricPrompt.Builder(activity).setTitle(title).setAllowedAuthenticators(ALLOWED).build()
                .authenticate(CancellationSignal(), activity.mainExecutor, callback)
        }.onFailure { done(false) }
    }
}

/** Shown in place of every screen while the app lock is closed: asks at once, and again with the button. */
@Composable
fun LockScreen(onUnlocked: () -> Unit) {
    val activity = LocalContext.current as? Activity
    val ask = { activity?.let { DeviceAuth.ask(it, "Unlock Purpie") { ok -> if (ok) onUnlocked() } } }
    LaunchedEffect(Unit) { ask() }
    Column(Modifier.fillMaxSize().background(LocalChatColors.current.background),
        verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(Icons.Filled.Lock, null, tint = LocalChatColors.current.accent, modifier = Modifier.size(48.dp))
        Text("Purpie is locked", style = MaterialTheme.typography.titleMedium)
        Button(onClick = { ask() }) { Text("Unlock") }
    }
}
