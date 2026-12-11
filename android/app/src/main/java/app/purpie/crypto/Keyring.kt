package app.purpie.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * One paired agent's keys on this phone: the device keys (held in the Android Keystore), the server's pairing key
 * (checks every answer) and the KEKs. A server has one set of KEKs for all its profiles, or one set per profile
 * ([perProfile]); the functions take the profile and ignore it for a server with one set.
 */
class Keyring(
    val deviceId: String, // this phone's id on the server (part of the KEK AAD and of every call)
    val device: DeviceKeys, // key agreement (unlocks KEKs) and signing (every call)
    val serverKey: ByteArray, // the server's pairing public key from the QR; signs every answer
    keks: Map<String, ByteArray>, // kek id → key, of a server with one key set
    current: String, // KEK for new items, of a server with one key set
    val serverDsa: ByteArray? = null, // post-quantum pairing: the server's ML-DSA-87 public key (also signs every answer)
    val perProfile: Boolean = false, // the server's kind, known from the pairing answer: true = keys per profile
    profiles: Map<String, KeySet> = emptyMap(), // profile id → its keys, of a server with keys per profile
    // The request key from pairing: the key of the MAC of every call and answer. Empty in a pairing saved before
    // request keys: the server refuses its calls, and the phone pairs again.
    val requestKey: ByteArray = ByteArray(0),
) {
    /** One set of KEKs: the server's only one, or one profile's. */
    class KeySet(
        val keks: Map<String, ByteArray>, // kek id → key
        val current: String, // KEK for new items
    )

    /** True when this pairing is post-quantum (set at pairing; never changes for a pairing). */
    val pq: Boolean get() = serverDsa != null

    // Slot → key set, replaced as a whole when a delivery brings new keys. A server with one set uses the slot
    // [ONE]; a server with keys per profile uses the profile id, so one profile's keys are never found for another.
    @Volatile private var sets: Map<String, KeySet> = if (perProfile) profiles else mapOf(ONE to KeySet(keks, current))

    /** The slot that holds [profile]'s keys. */
    private fun slot(profile: String): String = if (perProfile) profile else ONE

    /** The id of the KEK for new items of a server with one key set ("" with keys per profile). */
    val current: String get() = currentId("")

    /** The id of the KEK for new items in [profile]; "" while its keys are not fetched. */
    fun currentId(profile: String): String = sets[slot(profile)]?.current ?: ""

    /** True when [profile]'s keys are here (always for a paired server with one key set). */
    fun hasKeys(profile: String): Boolean = currentId(profile).isNotEmpty()

    /** A KEK of [profile] by id, or null. */
    fun kek(id: String, profile: String = ""): ByteArray? = sets[slot(profile)]?.keks?.get(id)

    /** The key of [profile]'s current KEK. */
    fun currentKek(profile: String = ""): ByteArray = kek(currentId(profile), profile)
        ?: throw CryptoException("current key missing; pair again")

    /**
     * Take the KEKs of a key delivery {current, epk, keys: [{id, key}]} (in a pairing answer, from /v1/keys, or from
     * [profile]'s /keys): unlock them in the Keystore. A post-quantum pairing needs {pq: {ct}} too (an answer
     * without it is refused) and unlocks with both secrets.
     */
    @Synchronized // two profiles may take a delivery at the same time: neither one's set is lost
    fun take(answer: JsonObject, profile: String = "") {
        /** A text field of the answer or of one of its keys; an answer without it is refused. */
        fun JsonObject.text(field: String): String = (this[field] as? kotlinx.serialization.json.JsonPrimitive)?.content
            ?: throw CryptoException("keys answer without $field")
        val epk = SsmpCrypto.loadPublic(SsmpCrypto.b64d(answer.text("epk")))
        val shared = device.agree(epk)
        val wrap = if (pq) {
            val ct = (answer["pq"] as? JsonObject)?.get("ct")?.jsonPrimitive?.content
                ?: throw CryptoException("keys without the post-quantum part")
            SsmpCrypto.pqKekWrapKey(shared, device.decapsulate(SsmpCrypto.b64d(ct)))
        } else {
            SsmpCrypto.kekWrapKey(shared)
        }
        val next = sets[slot(profile)]?.keks.orEmpty().toMutableMap()
        val items = answer["keys"] as? kotlinx.serialization.json.JsonArray ?: throw CryptoException("keys answer without keys")
        for (item in items) {
            val o = item as? JsonObject ?: throw CryptoException("keys answer with a key that is not an object")
            val id = o.text("id")
            next[id] = SsmpCrypto.unseal(wrap, SsmpCrypto.b64d(o.text("key")),
                if (pq) SsmpCrypto.pqDeviceKekAad(id, deviceId) else SsmpCrypto.deviceKekAad(id, deviceId))
        }
        // Nothing is kept from an answer that is refused: the ring changes only after every part was checked.
        val newCurrent = answer.text("current")
        sets = sets + (slot(profile) to KeySet(next, newCurrent))
    }

    /**
     * JSON for sealing with the Keystore (see Secrets); the device keys stay in the Keystore, only their name. The
     * ML-KEM key of a post-quantum pairing is software (Android has no ML-KEM), so its seed is saved here, sealed;
     * so is the ML-DSA key when the Keystore could not make one.
     */
    fun toJson(): String = Json.encodeToString(Stored.serializer(), Stored(deviceId, device.alias,
        SsmpCrypto.b64e(serverKey), sets[ONE]?.keks.orEmpty().mapValues { SsmpCrypto.b64e(it.value) }, current,
        serverDsa?.let(SsmpCrypto::b64e), device.kemSeed?.let(SsmpCrypto::b64e),
        device.dsaSeed?.let(SsmpCrypto::b64e), perProfile,
        if (perProfile) sets.mapValues { (_, set) -> StoredSet(set.keks.mapValues { SsmpCrypto.b64e(it.value) }, set.current) }
        else emptyMap(), SsmpCrypto.b64e(requestKey)))

    /** Stored form of one profile's keys (keys base64url). */
    @Serializable
    private data class StoredSet(
        val keks: Map<String, String>, // kek id → key
        val current: String, // KEK for new items
    )

    /** Stored form (keys base64url). */
    @Serializable
    private data class Stored(
        val deviceId: String, // this phone's id on the server
        val keyAlias: String, // name of the device keys in the Keystore
        val serverKey: String, // the server's pairing public key
        val keks: Map<String, String>, // kek id → key (a server with one key set)
        val current: String, // KEK for new items (a server with one key set)
        val serverDsa: String? = null, // post-quantum pairing: the server's ML-DSA-87 public key
        val kemSeed: String? = null, // post-quantum pairing: this phone's ML-KEM-1024 key, as its seed
        val dsaSeed: String? = null, // post-quantum pairing, Keystore without ML-DSA: this phone's ML-DSA-87 key, as its seed
        // Absent in a pairing saved before servers with keys per profile existed: that is a server with one key set.
        val perProfile: Boolean = false, // the server's kind
        val profiles: Map<String, StoredSet> = emptyMap(), // profile id → its keys (a server with keys per profile)
        val requestKey: String = "", // the request key from pairing; absent in a pairing saved before request keys
    )

    companion object {
        private const val ONE = "" // slot of a server's only key set (no profile id is empty)

        /**
         * A keyring from the opened box of a pairing answer; [serverDsa]: the server's checked ML-DSA key of a
         * post-quantum pairing. A box with "keys" is from a server with one key set and its keys are taken; a box
         * without them is from a server with keys per profile, whose keys are fetched per profile later.
         */
        fun fromPairing(answer: JsonObject, device: DeviceKeys, serverKey: ByteArray, serverDsa: ByteArray? = null,
                        requestKey: ByteArray = ByteArray(0)): Keyring {
            val id = (answer["device_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                ?: throw CryptoException("pairing answer without device_id")
            val perProfile = "keys" !in answer
            return Keyring(id, device, serverKey, emptyMap(), "", serverDsa, perProfile, requestKey = requestKey)
                .also { if (!perProfile) it.take(answer) }
        }

        /**
         * A keyring from [toJson], with its device keys from [keysFor] (key name, saved ML-KEM seed or null, saved ML-DSA
         * seed or null); null if unreadable or the keys are gone.
         */
        fun fromJson(text: String, keysFor: (String, ByteArray?, ByteArray?) -> DeviceKeys?): Keyring? = runCatching {
            val s = Json.decodeFromString(Stored.serializer(), text)
            val device = keysFor(s.keyAlias, s.kemSeed?.let(SsmpCrypto::b64d), s.dsaSeed?.let(SsmpCrypto::b64d))
                ?: return null
            // A post-quantum pairing must come back whole: both of this phone's extra keys and the server's ML-DSA key.
            if ((s.serverDsa != null) != device.pq) return null
            Keyring(s.deviceId, device, SsmpCrypto.b64d(s.serverKey), s.keks.mapValues { SsmpCrypto.b64d(it.value) },
                s.current, s.serverDsa?.let(SsmpCrypto::b64d), s.perProfile,
                s.profiles.mapValues { (_, set) -> KeySet(set.keks.mapValues { SsmpCrypto.b64d(it.value) }, set.current) },
                SsmpCrypto.b64d(s.requestKey))
        }.getOrNull()
    }
}
