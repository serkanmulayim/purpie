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
 * again, and saving. The test plays the server's side with the same crypto functions.
 */
class KeyringTest {
    private val static = SsmpCrypto.newEcKey() // the server's pairing key

    /** Both pairing modes: false = P-256, true = post-quantum. */
    private val modes = listOf(false, true)

    /** New device keys of a pairing in the given mode. */
    private fun device(pq: Boolean, alias: String = "test"): SoftwareDeviceKeys =
        if (pq) SoftwareDeviceKeys.postQuantum(alias) else SoftwareDeviceKeys(alias)

    /** An empty key ring of a new pairing as device [id]. */
    private fun ring(device: DeviceKeys, id: String = "d1") = Keyring(id, device, SsmpCrypto.publicBytes(static.public),
        emptyMap(), "", if (device.pq) PostQuantum.dsaPublic(PostQuantum.newDsaSeed()) else null)

    /**
     * A key delivery as the server makes it (pairing answer and /v1/keys): [keks] locked to [to]'s keys for device
     * [deviceId] with a one-time key; post-quantum devices also get an ML-KEM ciphertext.
     */
    private fun delivery(to: DeviceKeys, keks: Map<String, ByteArray>, current: String, deviceId: String = "d1",
                         aadIds: Map<String, String> = emptyMap()): JsonObject {
        val eph = SsmpCrypto.newEcKey()
        val shared = SsmpCrypto.ecdh(eph.private, SsmpCrypto.loadPublic(to.agreePublic))
        val sealed = to.kemPublic?.let { PostQuantum.encapsulate(it) } // (secret, ciphertext)
        val wrap = if (sealed != null) SsmpCrypto.pqKekWrapKey(shared, sealed.first) else SsmpCrypto.kekWrapKey(shared)
        return buildJsonObject {
            put("current", current)
            put("epk", SsmpCrypto.b64e(SsmpCrypto.publicBytes(eph.public)))
            if (sealed != null) put("pq", buildJsonObject { put("ct", SsmpCrypto.b64e(sealed.second)) })
            put("keys", buildJsonArray {
                keks.forEach { (id, key) ->
                    val named = aadIds[id] ?: id // the id the key is bound to (a test binds it to another one)
                    val aad = if (sealed != null) SsmpCrypto.pqDeviceKekAad(named, deviceId) else SsmpCrypto.deviceKekAad(named, deviceId)
                    add(buildJsonObject { put("id", id); put("key", SsmpCrypto.b64e(SsmpCrypto.seal(wrap, key, aad))) })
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
        val raw = SsmpCrypto.b64d(item["key"]!!.jsonPrimitive.content)
        raw[SsmpCrypto.IV_BYTES] = (raw[SsmpCrypto.IV_BYTES].toInt() xor 1).toByte()
        keys[index] = JsonObject(item + ("key" to kotlinx.serialization.json.JsonPrimitive(SsmpCrypto.b64e(raw))))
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
        val k1 = SsmpCrypto.newKey(); val k2 = SsmpCrypto.newKey(); val k3 = SsmpCrypto.newKey()
        val ring = ring(phone)
        assertThrows(CryptoException::class.java) { ring.currentKek() } // nothing before the first delivery
        ring.take(delivery(phone, mapOf("k1" to k1), "k1"))
        assertEquals("k1", ring.current)
        assertArrayEquals(k1, ring.currentKek())
        // Rotation: the server hands out the old and the new key; new items use the new one.
        ring.take(delivery(phone, mapOf("k1" to k1, "k2" to k2), "k2"))
        assertEquals("k2", ring.current)
        assertArrayEquals(k2, ring.currentKek())
        assertArrayEquals(k1, ring.kek("k1"))
        // the server retired k1 and no longer hands it out: the phone keeps it for what it stored under it.
        ring.take(delivery(phone, mapOf("k2" to k2, "k3" to k3), "k3"))
        assertEquals("k3", ring.current)
        assertArrayEquals(k1, ring.kek("k1"))
        assertArrayEquals(k2, ring.kek("k2"))
        assertNull(ring.kek("k4"))
        // A message sealed under each key opens with the ring.
        for ((id, key) in listOf("k1" to k1, "k3" to k3)) {
            val env = SsmpCrypto.sealEnvelope(id, key, "hi".toByteArray()) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
            assertEquals("hi", String(SsmpCrypto.openEnvelope(env, ring::kek) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }))
        }
    }

    /** Deliveries that are not for this pairing are refused, and a refused delivery changes nothing. */
    @Test
    fun foreignOrChangedDeliveriesAreRefused() = modes.forEach { pq ->
        val phone = device(pq)
        val k1 = SsmpCrypto.newKey(); val k2 = SsmpCrypto.newKey()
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
        val k1 = SsmpCrypto.newKey(); val k2 = SsmpCrypto.newKey()
        val before = device(pq, "old"); val old = ring(before, "d1")
        old.take(delivery(before, mapOf("k1" to k1), "k1", deviceId = "d1"))
        val after = device(pq, "new"); val new = ring(after, "d2")
        assertTrue(!before.agreePublic.contentEquals(after.agreePublic) && !before.signPublic.contentEquals(after.signPublic))
        new.take(delivery(after, mapOf("k1" to k1), "k1", deviceId = "d2"))
        assertArrayEquals(old.kek("k1"), new.kek("k1")) // the same chats open
        // After the old device is revoked and the keys are rotated on the agent's machine (`hermes sealish rotate-keys`): the new key reaches the new device only.
        val rotated = delivery(after, mapOf("k1" to k1, "k2" to k2), "k2", deviceId = "d2")
        assertThrows(CryptoException::class.java) { old.take(rotated) }
        new.take(rotated)
        val env = SsmpCrypto.sealEnvelope("k2", k2, "new".toByteArray()) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
        assertEquals("new", String(SsmpCrypto.openEnvelope(env, new::kek) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }))
        assertThrows(SsmpCrypto.UnknownKey::class.java) {
            SsmpCrypto.openEnvelope(env, old::kek) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
        }
    }

    /** The ring is saved and read back whole; it is not read back without its device keys or in another mode. */
    @Test
    fun savedAndReadBack() = modes.forEach { pq ->
        val phone = device(pq, "alias-1")
        val k1 = SsmpCrypto.newKey(); val k2 = SsmpCrypto.newKey()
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
        val k3 = SsmpCrypto.newKey()
        back.take(delivery(phone, mapOf("k3" to k3), "k3"))
        assertArrayEquals(k3, back.currentKek())
        // Not read back: the device keys are gone, the saved text is damaged, or the keys are of the other mode.
        assertNull(Keyring.fromJson(saved) { _, _, _ -> null })
        assertNull(Keyring.fromJson(saved.dropLast(5)) { _, _, _ -> phone })
        assertNull(Keyring.fromJson("") { _, _, _ -> phone })
        assertNull(Keyring.fromJson(saved) { _, _, _ -> device(!pq) })
    }

    /** the server's side of a P-256 pairing: open the request with [key], answer with [payload] sealed for it. */
    private fun answer(request: JsonObject, key: KeyPair, payload: String): JsonObject {
        val epk = request["epk"]!!.jsonPrimitive.content
        val app = SsmpCrypto.loadPublic(SsmpCrypto.b64d(epk))
        val es = SsmpCrypto.ecdh(key.private, app)
        SsmpCrypto.unseal(SsmpCrypto.pairReqKey(es), SsmpCrypto.b64d(request["box"]!!.jsonPrimitive.content), SsmpCrypto.pairReqAad(epk))
        val eph = SsmpCrypto.newEcKey()
        val serverEpk = SsmpCrypto.b64e(SsmpCrypto.publicBytes(eph.public))
        val box = SsmpCrypto.seal(SsmpCrypto.pairRespKey(es, SsmpCrypto.ecdh(eph.private, app)), payload.toByteArray(),
            SsmpCrypto.pairRespAad(epk, serverEpk))
        return buildJsonObject { put("epk", serverEpk); put("box", SsmpCrypto.b64e(box)) }
    }

    /** The pairing answer opens only in the pairing it answers, and only when it comes from the agent of the QR. */
    @Test
    fun pairingAnswersOfAnotherPairingAreRefused() {
        val text = SsmpCrypto.PairingText("", "ABCD-EFGH", SsmpCrypto.publicBytes(static.public), ByteArray(32))
        val phone = device(false)
        val one = SsmpCrypto.Handshake(text); val two = SsmpCrypto.Handshake(text)
        val requestOne = one.request("Pixel", phone); val requestTwo = two.request("Pixel", phone)
        val payload = """{"device_id":"d1"}"""
        val good = answer(requestOne, static, payload)
        assertEquals("d1", one.finish(good)["device_id"]!!.jsonPrimitive.content)
        // The request is sealed for the agent of the QR: another key cannot open it.
        assertThrows(CryptoException::class.java) { answer(requestOne, SsmpCrypto.newEcKey(), payload) }
        // The same request sealed twice differs (a new one-time key each pairing).
        assertTrue(requestOne != requestTwo && one.epk != two.epk)
        val refused = mapOf(
            "the answer to another pairing" to answer(requestTwo, static, payload),
            "the sealed part changed" to JsonObject(good + ("box" to kotlinx.serialization.json.JsonPrimitive(
                SsmpCrypto.b64e(SsmpCrypto.b64d(good["box"]!!.jsonPrimitive.content).also { it[20] = (it[20].toInt() xor 1).toByte() })))),
            "The agent's one-time key replaced" to JsonObject(good + ("epk" to answer(requestOne, static, payload)["epk"]!!)),
            "without the sealed part" to good.without("box"),
            "without the agent's one-time key" to good.without("epk"),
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
