package app.purpie.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest

/**
 * What must be refused: the "refused" cases of the shared vectors (changed, cut, moved or mixed-up data; the same
 * list runs in Izmir and on iOS), files at the sizes where the chunk count changes, and random values.
 */
class RefusedVectorsTest {
    private val v: JsonObject = Json.parseToJsonElement(
        javaClass.classLoader!!.getResource("izmir-vectors.json")!!.readText()).jsonObject // all vectors
    private val refused = v["refused"]!!.jsonObject // the cases that must be refused, by kind

    /** A string field of a vector. */
    private fun JsonObject.s(key: String) = this[key]!!.jsonPrimitive.content

    /** Hex → bytes. */
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** SHA-256 as hex. */
    private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    /** The cases of one kind. */
    private fun cases(kind: String) = refused[kind]!!.jsonArray.map { it.jsonObject }

    /** [run] must throw [CryptoException] (nothing else, so callers that catch it never crash). */
    private fun refuses(kind: String, case: JsonObject, run: () -> Unit) {
        try {
            run()
        } catch (e: CryptoException) {
            return
        } catch (e: Exception) {
            fail("$kind: ${case.s("name")}: ${e.javaClass.simpleName} instead of CryptoException")
        }
        fail("$kind: ${case.s("name")}: was accepted")
    }

    /** A changed, cut or foreign AES-256-GCM blob does not open. */
    @Test
    fun changedBlobs() {
        assertTrue(cases("unseal").isNotEmpty())
        cases("unseal").forEach { c ->
            refuses("unseal", c) { IzmirCrypto.unseal(hex(c.s("key")), hex(c.s("blob")), c.s("aad")) }
        }
    }

    /** An envelope does not open as another message, with another key, or when a part is changed or missing. */
    @Test
    fun changedEnvelopes() {
        assertTrue(cases("envelope").isNotEmpty())
        cases("envelope").forEach { c ->
            val keks = c["keks"]!!.jsonObject.mapValues { hex(it.value.jsonPrimitive.content) }
            refuses("envelope", c) {
                IzmirCrypto.openEnvelope(c["envelope"]!!.jsonObject, keks::get) {
                    IzmirCrypto.msgAad(c.s("conversation_id"), c.s("message_id"), c.s("sender"), c.s("type"), it)
                }
            }
        }
    }

    /** A file whose chunks are swapped, repeated, changed, cut or of another file does not open. */
    @Test
    fun changedFiles() {
        val base = IzmirCrypto.b64d(v["file"]!!.jsonObject.s("blob"))
        assertTrue(cases("file").isNotEmpty())
        cases("file").forEach { c ->
            // The blob is given whole, or as byte ranges of the "file" vector's blob with one bit changed.
            val blob = c["blob"]?.let { IzmirCrypto.b64d(it.jsonPrimitive.content) } ?: run {
                val parts = c["parts"]!!.jsonArray.map { p -> base.copyOfRange(p.jsonArray[0].jsonPrimitive.int, p.jsonArray[1].jsonPrimitive.int) }
                val joined = parts.fold(ByteArray(0)) { all, part -> all + part }
                c["flip"]?.takeIf { it !is JsonNull }?.jsonPrimitive?.int?.let { at -> joined[at] = (joined[at].toInt() xor 1).toByte() }
                joined
            }
            refuses("file", c) { IzmirCrypto.unsealFile(hex(c.s("key")), c.s("file_id"), blob) }
        }
    }

    /** A damaged or foreign pairing text is refused. */
    @Test
    fun damagedPairingTexts() {
        assertTrue(cases("pairing_text").isNotEmpty())
        cases("pairing_text").forEach { c -> refuses("pairing text", c) { IzmirCrypto.parsePairing(c.s("text")) } }
    }

    /** Files at the sizes where the chunk count changes seal to Izmir's bytes (fixed IVs) and open again. */
    @Test
    fun fileSizes() {
        v["file_sizes"]!!.jsonArray.map { it.jsonObject }.forEach { c ->
            val key = hex(c.s("key"))
            val plain = ByteArray(c.s("plain_size").toInt()) { (it % 251).toByte() }
            assertEquals(c.s("name"), c.s("plain_sha256"), sha256(plain))
            val ivs = c["ivs"]!!.jsonArray.map { hex(it.jsonPrimitive.content) }
            val blob = ivs.indices.fold(ByteArray(0)) { all, i ->
                val part = plain.copyOfRange(i * IzmirCrypto.CHUNK_BYTES, minOf(plain.size, (i + 1) * IzmirCrypto.CHUNK_BYTES))
                all + IzmirCrypto.seal(key, part, IzmirCrypto.chunkAad(c.s("file_id"), i, i == ivs.size - 1), ivs[i])
            }
            assertEquals(c.s("name"), c.s("blob_sha256"), sha256(blob))
            assertArrayEquals(c.s("name"), plain, IzmirCrypto.unsealFile(key, c.s("file_id"), blob))
            val own = IzmirCrypto.sealFile(key, c.s("file_id"), plain) // random IVs: the size is what can be compared
            assertEquals(c.s("name"), c.s("blob_size").toInt(), own.size)
            assertArrayEquals(c.s("name"), plain, IzmirCrypto.unsealFile(key, c.s("file_id"), own))
        }
    }

    /** Random values are new every time: two seals of the same text differ and both open; keys and nonces differ. */
    @Test
    fun randomValuesAreNew() {
        val key = hex(v["aes_gcm"]!!.jsonObject.s("key"))
        val one = IzmirCrypto.seal(key, "same".toByteArray(), "aad")
        val two = IzmirCrypto.seal(key, "same".toByteArray(), "aad")
        assertFalse(one.contentEquals(two))
        assertFalse(one.copyOf(IzmirCrypto.IV_BYTES).contentEquals(two.copyOf(IzmirCrypto.IV_BYTES)))
        assertEquals("same", String(IzmirCrypto.unseal(key, two, "aad")))
        assertFalse(IzmirCrypto.newKey().contentEquals(IzmirCrypto.newKey()))
        assertTrue(IzmirCrypto.newNonce() != IzmirCrypto.newNonce())
    }
}
