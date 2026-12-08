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
            assertEquals("hi", String(SsmpCrypto.openEnvelope(env, { ring.kek(it) }) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }))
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
        assertEquals("new", String(SsmpCrypto.openEnvelope(env, { new.kek(it) }) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }))
        assertThrows(SsmpCrypto.UnknownKey::class.java) {
            SsmpCrypto.openEnvelope(env, { old.kek(it) }) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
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

    /** The opened box of a pairing answer: the device id and, from a server with one key set, [delivery]. */
    private fun box(delivery: JsonObject? = null, deviceId: String = "d1"): JsonObject =
        JsonObject(mapOf("device_id" to kotlinx.serialization.json.JsonPrimitive(deviceId)) + (delivery ?: emptyMap()))

    /** A ring paired from [box]; the server's ML-DSA key is given in post-quantum mode. */
    private fun paired(phone: DeviceKeys, box: JsonObject): Keyring = Keyring.fromPairing(box, phone,
        SsmpCrypto.publicBytes(static.public), if (phone.pq) PostQuantum.dsaPublic(PostQuantum.newDsaSeed()) else null)

    /** A pairing box with keys is from a server with one key set: every profile uses that set. */
    @Test
    fun oneKeySetServesEveryProfile() = modes.forEach { pq ->
        val phone = device(pq)
        val k1 = SsmpCrypto.newKey(); val k2 = SsmpCrypto.newKey()
        val ring = paired(phone, box(delivery(phone, mapOf("k1" to k1), "k1")))
        assertTrue(!ring.perProfile)
        for (profile in listOf("default", "work")) {
            assertTrue(ring.hasKeys(profile))
            assertEquals("k1", ring.currentId(profile))
            assertArrayEquals(k1, ring.currentKek(profile))
            assertArrayEquals(k1, ring.kek("k1", profile))
        }
        // A rotation fetched while one profile is open is the rotation of all of them.
        ring.take(delivery(phone, mapOf("k1" to k1, "k2" to k2), "k2"), "work")
        assertEquals("k2", ring.currentId("default"))
        assertArrayEquals(k2, ring.currentKek("default"))
        assertEquals("k2", ring.current)
        // Saved and read back: the same kind.
        val back = Keyring.fromJson(ring.toJson()) { _, _, _ -> phone }!!
        assertTrue(!back.perProfile)
        assertArrayEquals(k2, back.currentKek("work"))
        // Refused at pairing as in a later delivery: a box whose keys lack a part, or are for another device id.
        val delivered = delivery(phone, mapOf("k1" to k1), "k1")
        val refused = mapOf(
            "keys without the one-time key" to box(delivered.without("epk")),
            "keys without the current key id" to box(delivered.without("current")),
            "keys for another device id" to box(delivery(phone, mapOf("k1" to k1), "k1", deviceId = "d2")),
            "no device id" to delivered,
        ) + if (pq) mapOf("keys without the ML-KEM part" to box(delivered.without("pq"))) else emptyMap()
        refused.forEach { (name, answer) ->
            assertThrows("pq=$pq: $name", CryptoException::class.java) { paired(phone, answer) }
        }
    }

    /** Pairing again may change the kind: the new pairing has the new kind and none of the old pairing's keys. */
    @Test
    fun pairingAgainMayChangeTheKind() = modes.forEach { pq ->
        val k1 = SsmpCrypto.newKey()
        val before = device(pq, "old")
        val old = paired(before, box(delivery(before, mapOf("k1" to k1), "k1")))
        val after = device(pq, "new")
        val new = paired(after, box(deviceId = "d2"))
        assertTrue(!old.perProfile && new.perProfile)
        assertTrue(!new.hasKeys("home") && new.kek("k1", "home") == null && new.kek("k1") == null)
        // And the other way round: from keys per profile to one key set.
        new.take(delivery(after, mapOf("h1" to k1), "h1", deviceId = "d2"), "home")
        val third = device(pq, "third")
        val again = paired(third, box(delivery(third, mapOf("k2" to k1), "k2", deviceId = "d3"), deviceId = "d3"))
        assertTrue(!again.perProfile && again.kek("h1", "home") == null)
        assertEquals("k2", again.currentId("home"))
    }

    /** A pairing saved before servers with keys per profile existed is a server with one key set. */
    @Test
    fun pairingSavedByAnEarlierVersionIsOneKeySet() {
        val phone = device(false, "alias-1")
        val k1 = SsmpCrypto.newKey()
        val saved = buildJsonObject {
            put("deviceId", "d1"); put("keyAlias", "alias-1")
            put("serverKey", SsmpCrypto.b64e(SsmpCrypto.publicBytes(static.public)))
            put("keks", buildJsonObject { put("k1", SsmpCrypto.b64e(k1)) }); put("current", "k1")
        }.toString()
        val back = Keyring.fromJson(saved) { _, _, _ -> phone }!!
        assertTrue(!back.perProfile)
        assertEquals("k1", back.current)
        assertArrayEquals(k1, back.currentKek("default"))
        assertArrayEquals(k1, back.kek("k1", "any"))
    }

    /**
     * A pairing box with only the device id is from a server with keys per profile: no keys until a profile's
     * delivery, each profile has its own set, and one profile's keys are never found for another.
     */
    @Test
    fun keysPerProfile() = modes.forEach { pq ->
        val phone = device(pq, "alias-1")
        val h1 = SsmpCrypto.newKey(); val h2 = SsmpCrypto.newKey(); val w1 = SsmpCrypto.newKey()
        val ring = paired(phone, box())
        assertTrue(ring.perProfile)
        assertEquals("d1", ring.deviceId)
        assertEquals(pq, ring.pq)
        for (profile in listOf("home", "work", "")) {
            assertTrue(!ring.hasKeys(profile))
            assertEquals("", ring.currentId(profile))
            assertThrows(CryptoException::class.java) { ring.currentKek(profile) }
        }
        ring.take(delivery(phone, mapOf("h1" to h1), "h1"), "home")
        assertTrue(ring.hasKeys("home") && !ring.hasKeys("work"))
        assertNull(ring.kek("h1", "work"))
        // Both profiles name a key "k": each one finds its own.
        ring.take(delivery(phone, mapOf("w1" to w1, "k" to w1), "w1"), "work")
        ring.take(delivery(phone, mapOf("h1" to h1, "k" to h1), "h1"), "home")
        assertEquals("h1", ring.currentId("home")); assertEquals("w1", ring.currentId("work"))
        assertArrayEquals(h1, ring.currentKek("home")); assertArrayEquals(w1, ring.currentKek("work"))
        assertArrayEquals(h1, ring.kek("k", "home")); assertArrayEquals(w1, ring.kek("k", "work"))
        assertNull(ring.kek("w1", "home")); assertNull(ring.kek("h1", "work")); assertNull(ring.kek("h1"))
        assertEquals("", ring.current) // no key set of the whole server
        // A message of one profile does not open with the other profile's keys.
        val env = SsmpCrypto.sealEnvelope("h1", h1, "hi".toByteArray()) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
        assertEquals("hi", String(SsmpCrypto.openEnvelope(env, { ring.kek(it, "home") }) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }))
        assertThrows(SsmpCrypto.UnknownKey::class.java) {
            SsmpCrypto.openEnvelope(env, { ring.kek(it, "work") }) { SsmpCrypto.msgAad("c", "m", "agent", "text", it) }
        }
        // A rotation in one profile leaves the other as it was; the old key stays for stored chats.
        ring.take(delivery(phone, mapOf("h1" to h1, "h2" to h2), "h2"), "home")
        assertEquals("h2", ring.currentId("home")); assertArrayEquals(h1, ring.kek("h1", "home"))
        assertEquals("w1", ring.currentId("work")); assertNull(ring.kek("h2", "work"))
        // Refused as with one key set, and nothing changes: no ML-KEM part, another device id, another phone's keys.
        val h3 = SsmpCrypto.newKey()
        val rotation = mapOf("h2" to h2, "h3" to h3)
        val refused = mapOf(
            "made for another device id" to delivery(phone, rotation, "h3", deviceId = "d2"),
            "locked to another phone's keys" to delivery(device(pq), rotation, "h3"),
            "without keys" to delivery(phone, rotation, "h3").without("keys"),
        ) + if (pq) mapOf("without the ML-KEM part" to delivery(phone, rotation, "h3").without("pq")) else emptyMap()
        refused.forEach { (name, answer) ->
            assertThrows("pq=$pq: $name", CryptoException::class.java) { ring.take(answer, "home") }
            assertEquals("h2", ring.currentId("home"))
            assertNull(ring.kek("h3", "home"))
        }
        // Saved and read back: the kind and every profile's set.
        val back = Keyring.fromJson(ring.toJson()) { _, _, _ -> phone }!!
        assertTrue(back.perProfile)
        assertEquals("h2", back.currentId("home")); assertEquals("w1", back.currentId("work"))
        assertArrayEquals(h1, back.kek("h1", "home")); assertArrayEquals(w1, back.currentKek("work"))
        assertNull(back.kek("w1", "home"))
        assertTrue(!back.hasKeys("new"))
        // A profile added later gets its set after being read back.
        back.take(delivery(phone, mapOf("n1" to h3), "n1"), "new")
        assertArrayEquals(h3, back.currentKek("new"))
        assertEquals("h2", back.currentId("home"))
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
