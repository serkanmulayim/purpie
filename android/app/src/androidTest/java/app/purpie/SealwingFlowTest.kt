package app.purpie

import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app against a real Sealwing, a server with keys per profile (run through shared/scripts/sealwing_e2e.sh, which
 * starts it with the profiles home and work and an echo model).
 */
@RunWith(AndroidJUnit4::class)
class SealwingFlowTest : EchoTestCase() {
    /** Skip unless the Sealwing script runs this test. */
    @Before
    fun setUpSealwing() {
        assumeTrue("Run through shared/scripts/sealwing_e2e.sh (needs Sealwing).",
            InstrumentationRegistry.getArguments().getString("sealwing") == "1")
    }

    /** From Home: a new chat in [profile], [text] sent and the model's echo read, then back to Home. */
    private fun say(profile: String, text: String) {
        tap(hasTestTag("profile-$profile"))
        tapIcon("New chat")
        wait(messageBox, 10, "a new chat opens").performTextInput(text)
        tapIcon("Send")
        waitForText("Delivered")
        waitForText("echo: $text", 30)
        tapIcon("Back")
        tapIcon("Back")
        waitForText("Profiles")
    }

    /**
     * Pairing succeeds although the answer brings no keys, and Home shows both profiles; a message is sent and read in
     * each; after a key rotation in one profile and with a profile added on the server, every profile still works.
     */
    @Test
    fun profilesWithTheirOwnKeys() {
        launch()
        wait(pairingField, 30, "the first start shows Add an agent").performTextInput(nextCode())
        typeAddress()
        tap("Pair")
        waitForText("Profiles", 40)
        wait(hasTestTag("profile-home"), 40, "the profile home is not listed")
        wait(hasTestTag("profile-work"), 10, "the profile work is not listed")
        say("home", "home one")
        say("work", "work one")
        // The script saw both messages in Sealwing's log: it rotates home's key, then adds a profile. When the
        // profile is listed, the rotation is done.
        wait(hasTestTag("profile-later"), 120, "the profile added on the server is not listed")
        say("home", "home two")
        say("work", "work two")
        say("later", "later one")
    }
}
