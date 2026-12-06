package app.purpie.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair

/**
 * This phone's keys of one pairing, in both pairing modes: key delivery, key rotation, what is refused, pairing
 * again, and saving. The test plays Izmir's side with the same crypto functions.
 */
class KeyringTest {
    private val static = IzmirCrypto.newEcKey() // Izmir's pairing key

    /** Both pairing modes: false = P-256, true = post-quantum. */
    private val modes = listOf(false, true)

    /** New device keys of a pairing in the given mode. */
    private fun device(pq: Boolean, alias: String = "test"): SoftwareDeviceKeys =
        if (pq) SoftwareDeviceKeys.postQuantum(alias) else SoftwareDeviceKeys(alias)

    /** An empty key ring of a new pairing as device [id]. */
    private fun ring(device: DeviceKeys, id: String = "d1") = Keyring(id, device, IzmirCrypto.publicBytes(static.public),
        emptyMap(), "", if (device.pq) PostQuantum.dsaPublic(PostQuantum.newDsaSeed()) else null)

    /**
     * A key delivery as Izmir makes it (pairing answer and /v1/keys): [keks] locked to [to]'s keys for device
     * [deviceId] with a one-time key; post-quantum devices also get an ML-KEM ciphertext.
     */
    private fun delivery(to: DeviceKeys, keks: Map<String, ByteArray>, current: String, deviceId: String = "d1",
                         aadIds: Map<String, String> = emptyMap()): JsonObject {
        val eph = IzmirCrypto.newEcKey()
        val shared = IzmirCrypto.ecdh(eph.private, IzmirCrypto.loadPublic(to.agreePublic))
        val sealed = to.kemPublic?.let { PostQuantum.encapsulate(it) } // (secret, ciphertext)
        val wrap = if (sealed != null) IzmirCrypto.pqKekWrapKey(shared, sealed.first) else IzmirCrypto.kekWrapKey(shared)
        return buildJsonObject {
            put("current", current)
            put("epk", IzmirCrypto.b64e(IzmirCrypto.publicBytes(eph.public)))
            if (sealed != null) put("pq", buildJsonObject { put("ct", IzmirCrypto.b64e(sealed.second)) })
            put("keys", buildJsonArray {
                keks.forEach { (id, key) ->
                    val named = aadIds[id] ?: id // the id the key is bound to (a test binds it to another one)
                    val aad = if (sealed != null) IzmirCrypto.pqDeviceKekAad(named, deviceId) else IzmirCrypto.deviceKekAad(named, deviceId)
                    add(buildJsonObject { put("id", id); put("key", IzmirCrypto.b64e(IzmirCrypto.seal(wrap, key, aad))) })
                }
            })
        }
    }

    /** [answer] with [field] removed. */
    private fun JsonObject.without(field: String) = JsonObject(filterKeys { it != field })

    /** [answer] with one bit of the first delivered key changed. */
    private fun JsonObject.withChangedKey(index: Int): JsonObject {
        val keys = this["keys"]!!.let { it as kotlinx.serialization.json.JsonArray }.toMutableList()
        val item = keys[index].jsonObject
        val raw = IzmirCrypto.b64d(item["key"]!!.jsonPrimitive.content)
        raw[IzmirCrypto.IV_BYTES] = (raw[IzmirCrypto.IV_BYTES].toInt() xor 1).toByte()
        keys[index] = JsonObject(item + ("key" to kotlinx.serialization.json.JsonPrimitive(IzmirCrypto.b64e(raw))))
        return JsonObject(this + ("keys" to kotlinx.serialization.json.JsonArray(keys)))
    }

    /** The ring holds exactly what it held before a refused delivery. */
    private fun assertUnchanged(ring: Keyring, k1: ByteArray) {
        assertEquals("k1", ring.current)
        assertArrayEquals(k1, ring.kek("k1"))
        assertNull(ring.kek("k2"))
    }

    /** Keys arrive at pairing; a rotation adds the new key and makes it current; old keys stay for stored chats. */
    @Test
    fun keysArriveAndRotate() = modes.forEach { pq ->
        val phone = device(pq)
        val k1 = IzmirCrypto.newKey(); val k2 = IzmirCrypto.newKey(); val k3 = IzmirCrypto.newKey()
        val ring = ring(phone)
        assertThrows(CryptoException::class.java) { ring.currentKek() } // nothing before the first delivery
        ring.take(delivery(phone, mapOf("k1" to k1), "k1"))
        assertEquals("k1", ring.current)
        assertArrayEquals(k1, ring.currentKek())
        // Rotation: Izmir hands out the old and the new key; new items use the new one.
        ring.take(delivery(phone, mapOf("k1" to k1, "k2" to k2), "k2"))
        assertEquals("k2", ring.current)
        assertArrayEquals(k2, ring.currentKek())
        assertArrayEquals(k1, ring.kek("k1"))
        // Izmir retired k1 and no longer hands it out: the phone keeps it for what it stored under it.
        ring.take(delivery(phone, mapOf("k2" to k2, "k3" to k3), "k3"))
        assertEquals("k3", ring.current)
        assertArrayEquals(k1, ring.kek("k1"))
        assertArrayEquals(k2, ring.kek("k2"))
        assertNull(ring.kek("k4"))
        // A message sealed under each key opens with the ring.
        for ((id, key) in listOf("k1" to k1, "k3" to k3)) {
            val env = IzmirCrypto.sealEnvelope(id, key, "hi".toByteArray()) { IzmirCrypto.msgAad("c", "m", "agent", "text", it) }
            assertEquals("hi", String(IzmirCrypto.openEnvelope(env, ring::kek) { IzmirCrypto.msgAad("c", "m", "agent", "text", it) }))
        }
    }

    /** Deliveries that are not for this pairing are refused, and a refused delivery changes nothing. */
    @Test
    fun foreignOrChangedDeliveriesAreRefused() = modes.forEach { pq ->
        val phone = device(pq)
        val k1 = IzmirCrypto.newKey(); val k2 = IzmirCrypto.newKey()
        val ring = ring(phone)
        ring.take(delivery(phone, mapOf("k1" to k1), "k1"))
        val rotation = mapOf("k1" to k1, "k2" to k2)
        val refused = mapOf(
            "made for another device id" to delivery(phone, rotation, "k2", deviceId = "d2"),
            "locked to another phone's keys" to delivery(device(pq), rotation, "k2"),
            "the new key changed" to delivery(phone, rotation, "k2").withChangedKey(1),
            "the first key changed" to delivery(phone, rotation, "k2").withChangedKey(0),
            "a key bound to another key id" to delivery(phone, rotation, "k2", aadIds = mapOf("k2" to "k1")),
            "made for the other pairing mode" to delivery(device(!pq), rotation, "k2"),
            "without the one-time key" to delivery(phone, rotation, "k2").without("epk"),
            "without keys" to delivery(phone, rotation, "k2").without("keys"),
            "without the current key id" to delivery(phone, rotation, "k2").without("current"),
            "empty" to JsonObject(emptyMap()),
        ) + if (pq) mapOf("without the ML-KEM part" to delivery(phone, rotation, "k2").without("pq")) else emptyMap()
        refused.forEach { (name, answer) ->
            try {
                ring.take(answer)
                throw AssertionError("pq=$pq: $name: was accepted")
            } catch (e: CryptoException) {
                assertUnchanged(ring, k1)
            } catch (e: AssertionError) {
                throw e
            } catch (e: Exception) {
                throw AssertionError("pq=$pq: $name: ${e.javaClass.simpleName} instead of CryptoException", e)
            }
        }
        // The same rotation, untouched, is taken.
        ring.take(delivery(phone, rotation, "k2"))
        assertEquals("k2", ring.current)
    }

    /** Pairing again: the phone makes new keys and becomes a new device; the old keys get nothing any more. */
    @Test
    fun pairingAgainUsesNewKeys() = modes.forEach { pq ->
        val k1 = IzmirCrypto.newKey(); val k2 = IzmirCrypto.newKey()
        val before = device(pq, "old"); val old = ring(before, "d1")
        old.take(delivery(before, mapOf("k1" to k1), "k1", deviceId = "d1"))
        val after = device(pq, "new"); val new = ring(after, "d2")
        assertTrue(!before.agreePublic.contentEquals(after.agreePublic) && !before.signPublic.contentEquals(after.signPublic))
        new.take(delivery(after, mapOf("k1" to k1), "k1", deviceId = "d2"))
        assertArrayEquals(old.kek("k1"), new.kek("k1")) // the same chats open
        // After the old device is revoked and the keys are rotated on the Hermes machine (`hermes izmir rotate-keys`): the new key reaches the new device only.
        val rotated = delivery(after, mapOf("k1" to k1, "k2" to k2), "k2", deviceId = "d2")
        assertThrows(CryptoException::class.java) { old.take(rotated) }
        new.take(rotated)
        val env = IzmirCrypto.sealEnvelope("k2", k2, "new".toByteArray()) { IzmirCrypto.msgAad("c", "m", "agent", "text", it) }
        assertEquals("new", String(IzmirCrypto.openEnvelope(env, new::kek) { IzmirCrypto.msgAad("c", "m", "agent", "text", it) }))
        assertThrows(IzmirCrypto.UnknownKey::class.java) {
            IzmirCrypto.openEnvelope(env, old::kek) { IzmirCrypto.msgAad("c", "m", "agent", "text", it) }
        }
    }

    /** The ring is saved and read back whole; it is not read back without its device keys or in another mode. */
    @Test
    fun savedAndReadBack() = modes.forEach { pq ->
        val phone = device(pq, "alias-1")
        val k1 = IzmirCrypto.newKey(); val k2 = IzmirCrypto.newKey()
        val ring = ring(phone)
        ring.take(delivery(phone, mapOf("k1" to k1, "k2" to k2), "k2"))
        val saved = ring.toJson()
        var asked: Triple<String, ByteArray?, ByteArray?>? = null // what was asked of the key store
        val back = Keyring.fromJson(saved) { alias, kem, dsa -> asked = Triple(alias, kem, dsa); phone }
        assertNotNull(back)
        assertEquals("alias-1", asked!!.first)
        assertArrayEquals(phone.kemSeed, asked!!.second)
        assertArrayEquals(phone.dsaSeed, asked!!.third)
        assertEquals(pq, back!!.pq)
        assertEquals("d1", back.deviceId)
        assertEquals("k2", back.current)
        assertArrayEquals(k1, back.kek("k1"))
        assertArrayEquals(k2, back.currentKek())
        assertArrayEquals(ring.serverKey, back.serverKey)
        assertArrayEquals(ring.serverDsa, back.serverDsa)
        // It still takes a rotation after being read back.
        val k3 = IzmirCrypto.newKey()
        back.take(delivery(phone, mapOf("k3" to k3), "k3"))
        assertArrayEquals(k3, back.currentKek())
        // Not read back: the device keys are gone, the saved text is damaged, or the keys are of the other mode.
        assertNull(Keyring.fromJson(saved) { _, _, _ -> null })
        assertNull(Keyring.fromJson(saved.dropLast(5)) { _, _, _ -> phone })
        assertNull(Keyring.fromJson("") { _, _, _ -> phone })
        assertNull(Keyring.fromJson(saved) { _, _, _ -> device(!pq) })
    }

    /** Izmir's side of a P-256 pairing: open the request with [key], answer with [payload] sealed for it. */
    private fun answer(request: JsonObject, key: KeyPair, payload: String): JsonObject {
        val epk = request["epk"]!!.jsonPrimitive.content
        val app = IzmirCrypto.loadPublic(IzmirCrypto.b64d(epk))
        val es = IzmirCrypto.ecdh(key.private, app)
        IzmirCrypto.unseal(IzmirCrypto.pairReqKey(es), IzmirCrypto.b64d(request["box"]!!.jsonPrimitive.content), IzmirCrypto.pairReqAad(epk))
        val eph = IzmirCrypto.newEcKey()
        val serverEpk = IzmirCrypto.b64e(IzmirCrypto.publicBytes(eph.public))
        val box = IzmirCrypto.seal(IzmirCrypto.pairRespKey(es, IzmirCrypto.ecdh(eph.private, app)), payload.toByteArray(),
            IzmirCrypto.pairRespAad(epk, serverEpk))
        return buildJsonObject { put("epk", serverEpk); put("box", IzmirCrypto.b64e(box)) }
    }

    /** The pairing answer opens only in the pairing it answers, and only when it comes from the Izmir of the QR. */
    @Test
    fun pairingAnswersOfAnotherPairingAreRefused() {
        val text = IzmirCrypto.PairingText("", "ABCD-EFGH", IzmirCrypto.publicBytes(static.public), ByteArray(32))
        val phone = device(false)
        val one = IzmirCrypto.Handshake(text); val two = IzmirCrypto.Handshake(text)
        val requestOne = one.request("Pixel", phone); val requestTwo = two.request("Pixel", phone)
        val payload = """{"device_id":"d1"}"""
        val good = answer(requestOne, static, payload)
        assertEquals("d1", one.finish(good)["device_id"]!!.jsonPrimitive.content)
        // The request is sealed for the Izmir of the QR: another key cannot open it.
        assertThrows(CryptoException::class.java) { answer(requestOne, IzmirCrypto.newEcKey(), payload) }
        // The same request sealed twice differs (a new one-time key each pairing).
        assertTrue(requestOne != requestTwo && one.epk != two.epk)
        val refused = mapOf(
            "the answer to another pairing" to answer(requestTwo, static, payload),
            "the sealed part changed" to JsonObject(good + ("box" to kotlinx.serialization.json.JsonPrimitive(
                IzmirCrypto.b64e(IzmirCrypto.b64d(good["box"]!!.jsonPrimitive.content).also { it[20] = (it[20].toInt() xor 1).toByte() })))),
            "Izmir's one-time key replaced" to JsonObject(good + ("epk" to answer(requestOne, static, payload)["epk"]!!)),
            "without the sealed part" to good.without("box"),
            "without Izmir's one-time key" to good.without("epk"),
            "a one-time key that is not a point" to JsonObject(good + ("epk" to kotlinx.serialization.json.JsonPrimitive("AAAA"))),
        )
        refused.forEach { (name, response) ->
            try {
                one.finish(response)
                throw AssertionError("$name: was accepted")
            } catch (e: CryptoException) {
                // refused
            } catch (e: AssertionError) {
                throw e
            } catch (e: Exception) {
                throw AssertionError("$name: ${e.javaClass.simpleName} instead of CryptoException", e)
            }
        }
    }
}
