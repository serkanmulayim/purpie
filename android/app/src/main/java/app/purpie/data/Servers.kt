package app.purpie.data

import app.purpie.crypto.SsmpCrypto
import app.purpie.crypto.Keyring
import app.purpie.crypto.KeystoreDeviceKeys
import app.purpie.net.SsmpApi
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.ConcurrentHashMap

/** Process-wide state shared by the app screens and the background notifier. */
object AppState {
    val visible = MutableStateFlow(false) // the app is on screen (the notifier pauses then)
    val cursors = ConcurrentHashMap<String, Long>() // chatKey → last sync cursor seen by the open app
}

/** A client for a saved the agent at [url] with its keys and its kind of certificate check; null if the keys cannot be unsealed. */
fun apiFor(server: SavedServer, url: String = server.url, readTimeoutSeconds: Long = 40,
           onKeysChanged: (Keyring) -> Unit = {}): SsmpApi? {
    val ring = Secrets.open(server.sealedKeys)?.let { Keyring.fromJson(it) { alias, kem, dsa -> KeystoreDeviceKeys.load(alias, kem, dsa) } } ?: return null
    return SsmpApi(url, ring, onKeysChanged = { onKeysChanged(ring) },
        http = SsmpApi.client(SsmpCrypto.b64d(server.tlsPin), server.tlsProxy, readTimeoutSeconds))
}

/** Store a server's keyring again after new KEKs arrived (a rotation on the agent's machine). */
suspend fun saveKeys(prefs: Prefs, serverId: String, ring: Keyring) {
    prefs.saveServers(prefs.servers().map { if (it.id == serverId) it.copy(sealedKeys = Secrets.seal(ring.toJson())) else it })
}
