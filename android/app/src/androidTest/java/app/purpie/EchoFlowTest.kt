package app.purpie

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.intent.Intents
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.espresso.intent.matcher.IntentMatchers.hasData
import androidx.test.espresso.matcher.ViewMatchers.withContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.purpie.crypto.SsmpCrypto
import app.purpie.data.ChatPalette
import app.purpie.data.LockAfter
import app.purpie.data.PqNotice
import org.hamcrest.Matchers.allOf
import org.hamcrest.Matchers.startsWith
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The app's main flows against the echo gateway, one per test, each from a fresh start (the same as on iOS). */
@RunWith(AndroidJUnit4::class)
class EchoFlowTest : EchoTestCase() {
    /** Pairing by hand: the pairing text and the address typed in, then Home shows the profile; Settings lists the
     * paired the server by its address. */
    @Test
    fun pairByHandShowsTheProfile() {
        launch()
        pairByHand()
        tapIcon("Settings")
        waitForText("$host:$port")
    }

    /** Pairing by scanning: the scanner's stand-in reads the code (which carries the address). */
    @Test
    fun pairByScanningQr() {
        TestHooks.scannedCode = nextCode()
        launch()
        tap("Scan QR code")
        waitForHome()
    }

    /** A message goes to Delivered, the Markdown reply arrives, and its statistics open. */
    @Test
    fun chatReplyAndStatistics() {
        launch()
        pairByHand()
        openNewChat()
        send("Merhaba from the test")
        waitForText("Delivered")
        waitForEcho("Merhaba from the test")
        waitForText("characters") // the Markdown table of the echo
        tapIcon("About this reply")
        waitForText("Response time", 10)
        waitForText("Model", 10)
        tapIcon("Close")
    }

    /** An approval card arrives, a tap answers it, and the agent gets the answer. */
    @Test
    fun approvalCard() {
        launch()
        pairByHand()
        openNewChat()
        send("approve")
        waitForText("Approval needed")
        tap(textStartsWith("Allow") and hasClickAction())
        waitForText("Approval answer")
    }

    /** A multiple-choice question: a tap on an option is what the agent receives. */
    @Test
    fun choiceCard() {
        launch()
        pairByHand()
        openNewChat()
        send("choose")
        waitForText("Which colour?")
        tap("Green")
        waitForText("Clarify answer")
    }

    /** A file goes up encrypted and comes back down: it is sent, delivered, and a tap hands the decrypted copy to
     * a viewer app (the file picker and the viewer are stand-ins). */
    @Test
    fun fileRoundTrip() {
        launch()
        pairByHand()
        openNewChat()
        val picked = Intent().setData(testFile("purpie-test.txt", FILE_TEXT))
        Intents.intending(hasAction(Intent.ACTION_OPEN_DOCUMENT))
            .respondWith(Instrumentation.ActivityResult(Activity.RESULT_OK, picked))
        tapIcon("Attach a file")
        waitForText("purpie-test.txt")
        tapIcon("Send")
        waitForText("Delivered")
        waitForText("tap to open")
        tap(hasText("purpie-test.txt") and hasClickAction())
        var opened: Intent? = null // what the app asks a viewer to show
        waitUntil(30, "the file is handed to a viewer app") {
            opened = Intents.getIntents().firstOrNull { it.action == Intent.ACTION_CHOOSER }
                ?.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            opened != null
        }
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val content = context.contentResolver.openInputStream(opened!!.data!!)!!.use { it.readBytes().decodeToString() }
        assertEquals("the viewer gets the decrypted file", FILE_TEXT, content)
    }

    /** Slash commands: typing "/" lists the agent's commands; a picked one is completed in the box. */
    @Test
    fun slashCommands() {
        launch()
        pairByHand()
        openNewChat()
        compose.onNode(messageBox).performTextInput("/")
        tap(textStartsWith("/") and hasClickAction(), 15)
        val text = typed(compose.onNode(messageBox))
        assertTrue("the command is completed in the message box: “$text”", text.startsWith("/") && text.length > 2)
    }

    /** The message bar: the emoji panel puts an emoji in the box; the send button replaces the mic while there is
     * text; the grayed-out mic says that voice messages are off (the echo profile has none). */
    @Test
    fun messageBar() {
        launch()
        pairByHand()
        openNewChat()
        assertFalse("an empty box shows the mic, not send", shows(hasContentDescription("Send")))
        tapIcon("Emoji")
        waitUntil(20, "the emoji panel shows 😀") { // the panel is an Android view that loads its emoji first
            runCatching { // each emoji is described as "😀 emoji"; a miss is tried again, without Espresso's report
                onView(withContentDescription(startsWith("😀"))).withFailureHandler { e, _ -> throw e }.perform(click())
            }.isSuccess
        }
        waitUntil(10, "the emoji is in the message box") { typed(compose.onNode(messageBox)) == "😀" }
        wait(hasContentDescription("Send"), 5, "text in the box shows send")
        tapIcon("Keyboard")
        compose.onNode(messageBox).performTextClearance()
        wait(hasContentDescription("Voice messages are off"), 5, "the mic says that voice messages are off")
    }

    /** A chat can be renamed and deleted from the chat list (long-press). */
    @Test
    fun renameAndDeleteChat() {
        launch()
        pairByHand()
        openNewChat()
        val first = unique("first chat")
        send(first)
        waitForText("Delivered")
        tapIcon("Back")
        wait(chatRow(first)).performTouchInput { longClick() }
        tap("Rename")
        val renamed = unique("Renamed")
        wait(hasSetTextAction(), 5).performTextReplacement(renamed)
        tap("Save")
        wait(chatRow(renamed), 20, "the new name is shown").performTouchInput { longClick() }
        tap("Delete") // in the long-press menu
        tap("Delete") // in the question that follows
        waitGone(chatRow(renamed), 20, "the chat is deleted")
    }

    /**
     * A profile can be renamed from Home (long-press): the name is saved on the agent's machine without the spaces
     * around it, Home shows it at once and after a restart of the app, and a blank name cannot be saved.
     */
    @Test
    fun renameProfile() {
        launch()
        pairByHand()
        wait(profileRow).performTouchInput { longClick() }
        tap("Rename")
        val before = typed(wait(hasSetTextAction(), 5)) // the name until now, put back at the end
        assertTrue(before.isNotBlank())
        wait(hasSetTextAction(), 5).performTextReplacement("   ")
        compose.onNode(hasText("Save") and hasClickAction()).assertIsNotEnabled()
        val renamed = unique("Office")
        wait(hasSetTextAction(), 5).performTextReplacement("  $renamed ")
        tap("Save")
        wait(hasText(renamed), 20, "Home shows the new name")
        relaunch()
        waitForHome()
        wait(hasText(renamed), 20, "the new name is kept after a restart")
        // A long name is cut at 40 characters, the longest the server accepts.
        wait(profileRow).performTouchInput { longClick() }
        tap("Rename")
        assertEquals(renamed, typed(wait(hasSetTextAction(), 5)))
        wait(hasSetTextAction(), 5).performTextReplacement("")
        wait(hasSetTextAction(), 5).performTextInput("x".repeat(45))
        assertEquals(40, typed(wait(hasSetTextAction(), 5)).length)
        tap("Cancel")
        waitForText(renamed)
        // The old name again (the other tests use the same gateway).
        wait(profileRow).performTouchInput { longClick() }
        tap("Rename")
        wait(hasSetTextAction(), 5).performTextReplacement(before)
        tap("Save")
        wait(hasText(before), 20, "Home shows the old name again")
    }

    /** Chats are kept on the phone: after a restart of the app the chat is there. */
    @Test
    fun chatsSurviveRestart() {
        launch()
        pairByHand()
        openNewChat()
        val text = unique("kept on the phone")
        send(text)
        waitForText("Delivered")
        relaunch()
        waitForHome()
        tap(profileRow)
        tap(chatRow(text))
        wait(messageBox, 10)
        waitForText(text)
    }

    /** Settings: the light palette applies at once and stays after a restart of the app. */
    @Test
    fun lightPaletteIsKept() {
        val light = hasText(ChatPalette.LIGHT.label) and isSelectable()
        launch()
        pairByHand()
        tapIcon("Settings")
        tap(light)
        compose.onNode(light).assertIsSelected()
        relaunch()
        waitForHome()
        tapIcon("Settings")
        wait(light).assertIsSelected()
    }

    /**
     * Settings → App lock (the unlock's stand-in answers for the system dialog): turning it on asks first, and the
     * time choice is kept. After a restart only the lock screen shows; a failed unlock keeps it closed, a passed
     * one opens Home. Turned off, a restart opens Home at once.
     */
    @Test
    fun appLock() {
        val fiveMinutes = hasText(LockAfter.MIN5.label) and isSelectable()
        TestHooks.auth = false
        launch()
        pairByHand()
        tapIcon("Settings")
        tap("Lock Purpie")
        compose.waitForIdle()
        assertFalse("a failed check must not turn the lock on", shows(fiveMinutes))
        TestHooks.auth = true
        tap("Lock Purpie")
        tap(fiveMinutes)
        compose.onNode(fiveMinutes).assertIsSelected()
        TestHooks.auth = false
        relaunch()
        waitForText("Purpie is locked")
        tap("Unlock")
        compose.waitForIdle()
        assertTrue("a failed unlock keeps the lock screen", shows(hasText("Purpie is locked")))
        assertFalse("no content behind the lock screen", shows(profileRow))
        TestHooks.auth = true
        tap("Unlock")
        waitForHome()
        tapIcon("Settings")
        wait(fiveMinutes).assertIsSelected()
        tap("Lock Purpie")
        waitGone(fiveMinutes)
        relaunch()
        waitForHome()
    }

    /**
     * Settings: the switch "Notify through ntfy" asks the server for this phone's own topic (the echo gateway has the
     * notifications on without an ntfy program, see e2e.sh). The server and topic can be copied, the button opens
     * the ntfy app at exactly that server and topic, the test says why nothing was sent, the topic is the same
     * after a restart, and turning the switch off makes the server forget it: on again gives a new topic.
     */
    @Test
    fun ntfySettings() {
        val server = "https://purpie-e2e.example.ts.net:8443"
        launch()
        pairByHand()
        tapIcon("Settings")
        tap(NTFY_SWITCH)
        waitForText("Server: $server")
        val topic = ntfyTopic()
        assertTrue("not a topic the agent makes: $topic", Regex("^sealish-[a-z0-9]{12}$").matches(topic))
        tap("Copy topic")
        assertEquals(topic, clipboardText())
        tap("Copy server")
        assertEquals(server, clipboardText())
        Intents.intending(hasAction(Intent.ACTION_VIEW)).respondWith(Instrumentation.ActivityResult(Activity.RESULT_OK, null))
        tap("Open in ntfy")
        Intents.intended(allOf(hasAction(Intent.ACTION_VIEW),
            hasData(Uri.parse("ntfy://purpie-e2e.example.ts.net:8443/$topic?display=Purpie"))))
        tap("Send a test notification")
        waitForText("Not sent: no ntfy program at") // the server's own reason reaches the person
        relaunch()
        waitForHome()
        tapIcon("Settings")
        waitForText("Topic: $topic") // still on, and the same topic
        tap(NTFY_SWITCH) // off: the details go away and the server forgets the topic
        waitGone(textWith("Topic: sealish-"))
        tap(NTFY_SWITCH)
        waitForText("Topic: sealish-")
        assertFalse("The agent kept the topic of a phone that turned its notifications off", ntfyTopic() == topic)
    }

    /** A tap on an ntfy notification (the link purpie://open) brings the paired app to the front, on Home. */
    @Test
    fun ntfyTapLinkOpensTheApp() {
        launch()
        pairByHand()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // What Android finds for the link: only Purpie's own activity.
        val link = Intent(Intent.ACTION_VIEW, Uri.parse("purpie://open")).addCategory(Intent.CATEGORY_BROWSABLE)
        val found = context.packageManager.queryIntentActivities(link.setPackage(context.packageName), 0)
        assertEquals(listOf(MainActivity::class.java.name), found.map { it.activityInfo.name })
        // Opened with extras that name a chat (as another app could send them): they are not read.
        context.startActivity(link.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra(Notifications.EXTRA_SERVER, "x").putExtra(Notifications.EXTRA_PROFILE, "default")
            .putExtra(Notifications.EXTRA_CONVERSATION, "c1"))
        waitForHome()
        assertTrue(shows(profileRow))
    }

    /** the agent restarts: the chat says "Back online" when it answers again, and a new message is echoed. */
    @Test
    fun restartShowsStatusLines() {
        launch()
        pairByHand()
        openNewChat()
        send(unique("before the restart"))
        waitForText("Delivered")
        restartGateway(downSeconds = 8)
        waitForText("Back online", 120)
        val after = unique("after the restart")
        send(after)
        waitForEcho(after, 40)
    }

    /** Forgetting the agent removes it and its chats; the app is back at Add an agent. */
    @Test
    fun forgetAgent() {
        launch()
        pairByHand()
        openServerSettings()
        tap("Forget this agent")
        tap("Forget")
        wait(pairingField, 15, "back at Add an agent")
    }

    /** Post-quantum pairing (Android 17 or newer; the server always offers it): a chat works, and after a restart of
     * the app (the stored keys are read back) Settings shows the mode. */
    @Test
    fun postQuantumPairing() {
        assumeTrue("Post-quantum pairing needs Android 17 or newer.", Build.VERSION.SDK_INT >= SsmpCrypto.PQ_MIN_SDK)
        launch()
        pairByHand()
        openNewChat()
        val text = unique("post-quantum")
        send(text)
        waitForText("Delivered")
        waitForEcho(text)
        relaunch()
        waitForHome()
        openServerSettings()
        waitForText("This pairing uses post-quantum cryptography (PQC): ML-KEM-1024")
        assertFalse("nothing to suggest: it already uses PQC", shows(hasText(PqNotice.TEXT)))
    }

    /** The same kind of pairing code on a phone older than Android 17 (the app is told to act as one): the pairing
     * screen says that this phone pairs with P-256, it pairs and chats, and Settings says it is not post-quantum. */
    @Test
    fun olderSystemPairsWithP256() {
        pairAsOlderSystem()
        openNewChat()
        val text = unique("older system")
        send(text)
        waitForEcho(text)
        tapIcon("Back")
        tapIcon("Back")
        waitForHome()
        assertFalse("this system cannot do PQC: nothing to suggest", shows(hasText(PqNotice.TEXT)))
        openServerSettings()
        waitForText("This pairing does not use post-quantum cryptography (PQC); it uses P-256. This phone does not support PQC")
        assertFalse(shows(hasText(PqNotice.TEXT)))
    }

    /** The phone becomes capable (the app stops acting as an older system, like after a system update): one
     * notice on Home and in Settings suggests pairing again. Closed, it stays away, also after a restart, and
     * nothing is blocked. Pairing again from Settings then gives a pairing with PQC, and no notice. */
    @Test
    fun pairAgainNoticeWhenThePhoneSupportsPqc() {
        assumeTrue("PQC needs Android 17 or newer.", Build.VERSION.SDK_INT >= SsmpCrypto.PQ_MIN_SDK)
        val notice = hasText(PqNotice.TEXT)
        pairAsOlderSystem()
        assertFalse(shows(notice))
        TestHooks.sdk = null // this phone supports PQC now
        relaunch()
        waitForHome()
        wait(notice, 40, "the notice appears on Home at app start")
        // It does not block the app: a chat works while it is shown.
        openNewChat()
        val text = unique("notice shown")
        send(text)
        waitForEcho(text)
        tapIcon("Back")
        tapIcon("Back")
        waitForHome()
        // Settings shows the same notice; its button opens the pair-again screen of that agent.
        tapIcon("Settings")
        wait(notice)
        tap("Pair again")
        wait(pairingField, 15, "Pair again opens the pairing screen")
        tapIcon("Back") // leaving the pairing screen leads to Home
        waitForHome()
        // Closed: gone on Home and in Settings, and still gone after a restart of the app.
        tap("Close")
        waitGone(notice, 10)
        tapIcon("Settings")
        waitForText("$host:$port")
        assertFalse(shows(notice))
        relaunch()
        waitForHome()
        Thread.sleep(5000) // longer than the notice took to appear before
        compose.waitForIdle()
        assertFalse("a closed notice stays closed", shows(notice))
        // The Settings line still says how to get PQC, and pairing again there gives it.
        openServerSettings()
        assertFalse(shows(notice))
        waitForText("This phone and this agent support PQC: tap Pair again to use it.")
        tap("Pair again")
        wait(pairingField, 15).performTextInput(nextCode())
        waitForText("Pairs with post-quantum cryptography (PQC).")
        tap("Pair")
        waitForHome()
        assertFalse(shows(notice))
        openServerSettings()
        waitForText("This pairing uses post-quantum cryptography (PQC): ML-KEM-1024")
    }

    /** This phone's ntfy topic as Settings shows it now. */
    private fun ntfyTopic(): String = wait(textStartsWith("Topic: sealish-")).fetchSemanticsNode().config
        .getOrNull(SemanticsProperties.Text).orEmpty().first { it.text.startsWith("Topic: ") }.text.removePrefix("Topic: ")

    /** What the clipboard holds now. */
    private fun clipboardText(): String {
        var text = ""
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val clipboard = InstrumentationRegistry.getInstrumentation().targetContext
                .getSystemService(android.content.ClipboardManager::class.java)
            text = clipboard.primaryClip?.getItemAt(0)?.text?.toString() ?: ""
        }
        return text
    }

    /** From Home: Settings, then the page of the paired agent. */
    private fun openServerSettings() {
        tapIcon("Settings")
        tap(textWith("$host:$port") and hasClickAction())
        waitForText("This phone")
    }

    /** Start as a phone older than Android 17 and pair from the usual kind of code: the pairing screen says that
     * this phone pairs without PQC. Ends on Home. */
    private fun pairAsOlderSystem() {
        TestHooks.sdk = SsmpCrypto.PQ_MIN_SDK - 1
        launch()
        wait(pairingField, 30).performTextInput(nextCode())
        waitForText("Pairs without post-quantum cryptography (PQC): this phone uses P-256")
        typeAddress()
        tap("Pair")
        waitForHome()
    }

    companion object {
        const val FILE_TEXT = "Purpie test file\n" // content of the file sent in fileRoundTrip
        const val NTFY_SWITCH = "Notify through ntfy (experimental)" // the switch in Settings
    }
}
