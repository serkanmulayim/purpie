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
) {
    @Volatile private var keks: Map<String, ByteArray> = keks // replaced when /v1/keys brings new ones
    @Volatile var current: String = current // KEK for new items
        private set

    /** A KEK by id, or null. */
    fun kek(id: String): ByteArray? = keks[id]

    /** The current KEK's key. */
    fun currentKek(): ByteArray = keks[current] ?: throw CryptoException("current key missing; pair again")

    /** Take the KEKs of a pairing or /v1/keys answer {current, epk, keys: [{id, key}]}: unlock them in the Keystore. */
    fun take(answer: JsonObject) {
        val epk = IzmirCrypto.loadPublic(IzmirCrypto.b64d(answer["epk"]!!.jsonPrimitive.content))
        val wrap = IzmirCrypto.kekWrapKey(device.agree(epk))
        val next = keks.toMutableMap()
        for (item in answer["keys"]!!.jsonArray) {
            val o = item.jsonObject
            val id = o["id"]!!.jsonPrimitive.content
            next[id] = IzmirCrypto.unseal(wrap, IzmirCrypto.b64d(o["key"]!!.jsonPrimitive.content),
                IzmirCrypto.deviceKekAad(id, deviceId))
        }
        keks = next
        current = answer["current"]!!.jsonPrimitive.content
    }

    /** JSON for sealing with the Keystore (see Secrets); the device keys stay in the Keystore, only their name. */
    fun toJson(): String = Json.encodeToString(Stored.serializer(), Stored(deviceId, device.alias,
        IzmirCrypto.b64e(serverKey), keks.mapValues { IzmirCrypto.b64e(it.value) }, current))

    /** Stored form (keys base64url). */
    @Serializable
    private data class Stored(val deviceId: String, val keyAlias: String, val serverKey: String,
                              val keks: Map<String, String>, val current: String)

    companion object {
        /** A keyring from the pairing answer. */
        fun fromPairing(answer: JsonObject, device: DeviceKeys, serverKey: ByteArray): Keyring =
            Keyring(answer["device_id"]!!.jsonPrimitive.content, device, serverKey, emptyMap(), "")
                .also { it.take(answer) }

        /** A keyring from [toJson], with its device keys from [keysFor]; null if unreadable or the keys are gone. */
        fun fromJson(text: String, keysFor: (String) -> DeviceKeys?): Keyring? = runCatching {
            val s = Json.decodeFromString(Stored.serializer(), text)
            val device = keysFor(s.keyAlias) ?: return null
            Keyring(s.deviceId, device, IzmirCrypto.b64d(s.serverKey), s.keks.mapValues { IzmirCrypto.b64d(it.value) },
                s.current)
        }.getOrNull()
    }
}
