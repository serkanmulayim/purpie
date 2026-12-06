package app.purpie.crypto

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Settings text about where a pairing's keys are kept. */
class KeyPlacesTest {
    /** A post-quantum pairing with its ML-DSA key in the Keystore: each key with its own place. */
    @Test
    fun namesThePlaceOfEachKey() {
        val line = KeyPlaces(KeyPlace.STRONGBOX, KeyPlace.TEE, KeyPlace.TEE, postQuantum = true).line()
        assertTrue(line, line.contains("ML-DSA-87 signing key: the processor's trusted environment (TEE)."))
        assertTrue(line, line.contains("ML-KEM-1024 key: software (Android's key store has no ML-KEM), saved encrypted " +
            "by an AES key in the StrongBox security chip."))
        assertTrue(line, line.contains("P-256 keys: the processor's trusted environment (TEE)."))
        assertTrue(line, line.contains("A software key can be copied"))
    }

    /** A phone whose Keystore makes no ML-DSA key: both post-quantum keys are named as software keys. */
    @Test
    fun saysWhenTheSigningKeyIsSoftware() {
        val line = KeyPlaces(KeyPlace.TEE, KeyPlace.TEE, null, postQuantum = true).line()
        assertTrue(line, line.contains("ML-DSA-87 signing key and ML-KEM-1024 key: software"))
        assertFalse(line, line.contains("ML-DSA-87 signing key: "))
    }

    /** A Keystore that holds its keys in software is named as that, not as hardware. */
    @Test
    fun doesNotCallSoftwareHardware() {
        val line = KeyPlaces(KeyPlace.SOFTWARE, KeyPlace.SOFTWARE, KeyPlace.SOFTWARE, postQuantum = true).line()
        assertFalse(line, line.contains("chip.") || line.contains("(TEE)."))
        assertTrue(line, line.contains("P-256 keys: software."))
    }

    /** A P-256 pairing has no post-quantum keys to name. */
    @Test
    fun aP256PairingNamesNoPostQuantumKey() {
        val line = KeyPlaces(KeyPlace.TEE, KeyPlace.TEE, null, postQuantum = false).line()
        assertFalse(line, line.contains("ML-"))
    }
}
