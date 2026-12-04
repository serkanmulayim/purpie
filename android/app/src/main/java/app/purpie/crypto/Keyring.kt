package app.purpie.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * One paired Hermes's keys on this phone: the device keys (held in the Android Keystore), Izmir's pairing key
 * (checks every answer) and the KEKs.
 */
class Keyring(
    val deviceId: String, // this phone's id on the server (part of the KEK AAD and of every call)
    val device: DeviceKeys, // key agreement (unlocks KEKs) and signing (every call)
    val serverKey: ByteArray, // Izmir's pairing public key from the QR; signs every answer
    keks: Map<String, ByteArray>, // kek id → key
    current: String, // KEK for new items
    val serverDsa: ByteArray? = null, // post-quantum pairing: Izmir's ML-DSA-87 public key (also signs every answer)
) {
    /** True when this pairing is post-quantum (set at pairing; never changes for a pairing). */
    val pq: Boolean get() = serverDsa != null

    @Volatile private var keks: Map<String, ByteArray> = keks // replaced when /v1/keys brings new ones
    @Volatile var current: String = current // KEK for new items
        private set

    /** A KEK by id, or null. */
    fun kek(id: String): ByteArray? = keks[id]

    /** The current KEK's key. */
    fun currentKek(): ByteArray = keks[current] ?: throw CryptoException("current key missing; pair again")

    /**
     * Take the KEKs of a pairing or /v1/keys answer {current, epk, keys: [{id, key}]}: unlock them in the Keystore.
     * A post-quantum pairing needs {pq: {ct}} too (an answer without it is refused) and unlocks with both secrets.
     */
    fun take(answer: JsonObject) {
        /** A text field of the answer or of one of its keys; an answer without it is refused. */
        fun JsonObject.text(field: String): String = (this[field] as? kotlinx.serialization.json.JsonPrimitive)?.content
            ?: throw CryptoException("keys answer without $field")
        val epk = IzmirCrypto.loadPublic(IzmirCrypto.b64d(answer.text("epk")))
        val shared = device.agree(epk)
        val wrap = if (pq) {
            val ct = (answer["pq"] as? JsonObject)?.get("ct")?.jsonPrimitive?.content
                ?: throw CryptoException("keys without the post-quantum part")
            IzmirCrypto.pqKekWrapKey(shared, device.decapsulate(IzmirCrypto.b64d(ct)))
        } else {
            IzmirCrypto.kekWrapKey(shared)
        }
        val next = keks.toMutableMap()
        val items = answer["keys"] as? kotlinx.serialization.json.JsonArray ?: throw CryptoException("keys answer without keys")
        for (item in items) {
            val o = item as? JsonObject ?: throw CryptoException("keys answer with a key that is not an object")
            val id = o.text("id")
            next[id] = IzmirCrypto.unseal(wrap, IzmirCrypto.b64d(o.text("key")),
                if (pq) IzmirCrypto.pqDeviceKekAad(id, deviceId) else IzmirCrypto.deviceKekAad(id, deviceId))
        }
        // Nothing is kept from an answer that is refused: the ring changes only after every part was checked.
        val newCurrent = answer.text("current")
        keks = next
        current = newCurrent
    }

    /**
     * JSON for sealing with the Keystore (see Secrets); the device keys stay in the Keystore, only their name. The
     * ML-KEM key of a post-quantum pairing is software (Android has no ML-KEM), so its seed is saved here, sealed;
     * so is the ML-DSA key when the Keystore could not make one.
     */
    fun toJson(): String = Json.encodeToString(Stored.serializer(), Stored(deviceId, device.alias,
        IzmirCrypto.b64e(serverKey), keks.mapValues { IzmirCrypto.b64e(it.value) }, current,
        serverDsa?.let(IzmirCrypto::b64e), device.kemSeed?.let(IzmirCrypto::b64e),
        device.dsaSeed?.let(IzmirCrypto::b64e)))

    /** Stored form (keys base64url). */
    @Serializable
    private data class Stored(
        val deviceId: String, // this phone's id on the server
        val keyAlias: String, // name of the device keys in the Keystore
        val serverKey: String, // Izmir's pairing public key
        val keks: Map<String, String>, // kek id → key
        val current: String, // KEK for new items
        val serverDsa: String? = null, // post-quantum pairing: Izmir's ML-DSA-87 public key
        val kemSeed: String? = null, // post-quantum pairing: this phone's ML-KEM-1024 key, as its seed
        val dsaSeed: String? = null, // post-quantum pairing, Keystore without ML-DSA: this phone's ML-DSA-87 key, as its seed
    )

    companion object {
        /** A keyring from the pairing answer; [serverDsa]: Izmir's checked ML-DSA key of a post-quantum pairing. */
        fun fromPairing(answer: JsonObject, device: DeviceKeys, serverKey: ByteArray, serverDsa: ByteArray? = null): Keyring =
            Keyring(answer["device_id"]!!.jsonPrimitive.content, device, serverKey, emptyMap(), "", serverDsa)
                .also { it.take(answer) }

        /**
         * A keyring from [toJson], with its device keys from [keysFor] (key name, saved ML-KEM seed or null, saved ML-DSA
         * seed or null); null if unreadable or the keys are gone.
         */
        fun fromJson(text: String, keysFor: (String, ByteArray?, ByteArray?) -> DeviceKeys?): Keyring? = runCatching {
            val s = Json.decodeFromString(Stored.serializer(), text)
            val device = keysFor(s.keyAlias, s.kemSeed?.let(IzmirCrypto::b64d), s.dsaSeed?.let(IzmirCrypto::b64d))
                ?: return null
            // A post-quantum pairing must come back whole: both of this phone's extra keys and Izmir's ML-DSA key.
            if ((s.serverDsa != null) != device.pq) return null
            Keyring(s.deviceId, device, IzmirCrypto.b64d(s.serverKey), s.keks.mapValues { IzmirCrypto.b64d(it.value) },
                s.current, s.serverDsa?.let(IzmirCrypto::b64d))
        }.getOrNull()
    }
}
