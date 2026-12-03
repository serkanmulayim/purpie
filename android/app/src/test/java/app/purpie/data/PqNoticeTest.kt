package app.purpie.data

import app.purpie.ServerUi
import app.purpie.crypto.IzmirCrypto
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The "pair again for post-quantum cryptography" notice and the wording of the PQC lines. */
class PqNoticeTest {
    private val new = IzmirCrypto.PQ_MIN_SDK // Android 17: the first system with PQC in this app
    private val old = IzmirCrypto.PQ_MIN_SDK - 1 // Android 16
    private val classic = ServerUi("s1", "Home", "https://h:8790", pqOffered = true) // a P-256 pairing; Hermes offers PQC

    /** Shown only when the phone supports PQC, the pairing does not use it and the Hermes offers it. */
    @Test
    fun shownOnlyWhenAllThreeHold() {
        val stamp = PqNotice.stamp("1.0", new)
        for (phone in listOf(true, false)) for (pairing in listOf(true, false)) for (hermes in listOf(true, false)) {
            assertEquals("phone=$phone pairing=$pairing hermes=$hermes", phone && !pairing && hermes,
                PqNotice.shown(phone, pairing, hermes, closedStamp = "", stamp = stamp))
        }
    }

    /** The phone became capable (a system update): the notice appears for a classic pairing. */
    @Test
    fun appearsAfterTheSystemUpdate() {
        assertFalse(classic.pqNotice(old, "1.0"))
        assertTrue(classic.pqNotice(new, "1.0"))
        assertTrue(classic.pqNotice(new + 1, "1.0"))
    }

    /** A Hermes whose Python lacks the algorithms (its health answer says so) never triggers the notice. */
    @Test
    fun neverForAHermesWithoutTheAlgorithms() {
        assertFalse(classic.copy(pqOffered = false).pqNotice(new, "1.0"))
        assertFalse(ServerUi("s1", "Home", "https://h:8790").pqNotice(new, "1.0")) // before any health answer
    }

    /** A pairing that already uses PQC needs no notice. */
    @Test
    fun neverForAPostQuantumPairing() {
        assertFalse(classic.copy(postQuantum = true).pqNotice(new, "1.0"))
    }

    /** Closed: it stays away, until the app is updated or the system version changes. */
    @Test
    fun closedUntilAppOrSystemChanges() {
        val closed = classic.copy(pqNoticeClosed = PqNotice.stamp("1.0", new))
        assertFalse(closed.pqNotice(new, "1.0"))
        assertTrue(closed.pqNotice(new, "1.1")) // app updated
        assertTrue(closed.pqNotice(new + 1, "1.0")) // system updated
        assertFalse(closed.copy(pqNoticeClosed = PqNotice.stamp("1.1", new)).pqNotice(new, "1.1")) // closed again
    }

    /** One notice per Hermes: closing one leaves the other. */
    @Test
    fun onePerHermes() {
        val servers = listOf(classic, classic.copy(id = "s2", name = "Work"), classic.copy(id = "s3", postQuantum = true))
        assertEquals(listOf("s1", "s2"), servers.filter { it.pqNotice(new, "1.0") }.map { it.id })
        val afterClose = servers.map { if (it.id == "s1") it.copy(pqNoticeClosed = PqNotice.stamp("1.0", new)) else it }
        assertEquals(listOf("s2"), afterClose.filter { it.pqNotice(new, "1.0") }.map { it.id })
    }

    /** The closed state is saved with the Hermes; a saved Hermes from before the notice existed has none. */
    @Test
    fun closedStateIsSavedPerHermes() {
        val json = Json { ignoreUnknownKeys = true }
        val before = """{"id":"s1","name":"Home","url":"https://h:8790","deviceId":"d1","sealedKeys":"x","tlsPin":"p"}"""
        val loaded = json.decodeFromString(SavedServer.serializer(), before)
        assertEquals("", loaded.pqNoticeClosed)
        val closed = loaded.copy(pqNoticeClosed = PqNotice.stamp("1.0", new))
        val again = json.decodeFromString(SavedServer.serializer(), json.encodeToString(SavedServer.serializer(), closed))
        assertEquals("1.0|$new", again.pqNoticeClosed)
    }

    /** The texts: "post-quantum cryptography (PQC)" on first mention, "PQC" after that. */
    @Test
    fun wording() {
        assertEquals("Your device now supports post-quantum cryptography (PQC). Pair again to use it.", PqNotice.TEXT)
        assertTrue(PqNotice.REQUIRED.startsWith("This Hermes accepts only phones with post-quantum cryptography (PQC)."))
        assertTrue(PqNotice.REQUIRED.contains("Android 17 or newer"))
        val lines = listOf(
            classic.copy(postQuantum = true).postQuantumLine(new),
            classic.copy(postQuantum = true, pqSoftwareDsa = true).postQuantumLine(new),
            classic.postQuantumLine(old), classic.postQuantumLine(new), classic.copy(pqOffered = false).postQuantumLine(new))
        for (line in lines) {
            assertEquals(line, 1, Regex("post-quantum").findAll(line.lowercase()).count())
            assertTrue(line, line.contains("post-quantum cryptography (PQC)"))
        }
        assertTrue(lines[0].startsWith("This pairing uses post-quantum cryptography (PQC): ML-KEM-1024 and ML-DSA-87, together with P-256."))
        assertTrue(lines[1].contains("key store cannot hold an ML-DSA key"))
        assertTrue(lines[2].endsWith("This phone does not support PQC (it needs Android 17 or newer)."))
        assertTrue(lines[3].endsWith("This phone and this Hermes support PQC: tap Pair again to use it."))
        assertTrue(lines[4].contains("This Hermes does not support PQC"))
        for (line in lines.drop(2)) assertTrue(line.startsWith("This pairing does not use post-quantum cryptography (PQC); it uses P-256."))
    }
}
