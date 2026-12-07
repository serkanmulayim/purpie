package app.purpie

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.util.Log
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.intent.Intents
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.rules.RuleChain
import org.junit.rules.TestName
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.io.File
import java.util.UUID

/**
 * Base of the UI tests that run the whole app against a real the server: the echo gateway (sealish repo:
 * tools/echo_gateway.py) answers instead of a model. `android/scripts/e2e.sh` starts it and passes, as
 * instrumentation arguments, the pairing codes (pairing, comma-separated), the address (host, port) and how much
 * longer to wait on slow machines (scale). Without `pairing` the tests are skipped (a plain
 * `connectedAndroidTest` has no gateway).
 *
 * Every test runs in its own process on an app without data (Android Test Orchestrator), so tests do not depend
 * on each other or their order.
 */
abstract class EchoTestCase {
    private val names = TestName() // the running test method's name
    val compose = createEmptyComposeRule() // finds and drives the app's Compose UI

    // After a test: a screenshot when it failed, then close the app and the intent stand-ins.
    private val watcher = object : TestWatcher() {
        /** Keep what the screen showed at the failure. */
        override fun failed(e: Throwable, description: Description) = snap("failed")

        /** Close the app and stop standing in for other apps. */
        override fun finished(description: Description) {
            runCatching { scenario?.close() }
            runCatching { Intents.release() }
            TestHooks.scannedCode = null
            TestHooks.sdk = null
            TestHooks.auth = null
        }
    }

    @get:Rule val rules: RuleChain = RuleChain.outerRule(names).around(watcher).around(compose)

    private var scenario: ActivityScenario<MainActivity>? = null // the running app
    private val instrumentation: Instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val arguments get() = InstrumentationRegistry.getArguments()
    private var codesUsed = 0 // pairing codes this test took so far

    /** Host and port of the gateway (the emulator reaches the computer's port through `adb reverse`). */
    val host: String get() = arguments.getString("host") ?: "127.0.0.1"
    val port: String get() = arguments.getString("port") ?: "8797"

    /** Waits are this many times longer (TIMEOUT_SCALE of e2e.sh, for slow machines). */
    private val scale: Double get() = arguments.getString("scale")?.toDoubleOrNull() ?: 1.0

    /** Skip without a gateway; stand in for other apps' screens (file picker, viewers). */
    @Before
    fun setUpGateway() {
        assumeTrue("Run through android/scripts/e2e.sh (needs Sealish's echo gateway).", arguments.getString("pairing") != null)
        Intents.init()
        // Whatever another app is asked to show (e.g. a file viewer) is recorded, not opened.
        Intents.intending(hasAction(Intent.ACTION_CHOOSER)).respondWith(Instrumentation.ActivityResult(Activity.RESULT_OK, null))
    }

    // -- starting the app ---------------------------------------------------------

    /** Start the app (the first start of a test finds no data). */
    fun launch() {
        scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    /** Close the app's screen and start it again, keeping what it stored (chats, keys, settings). */
    fun relaunch() {
        scenario?.close()
        launch()
    }

    /**
     * The next unused pairing code (each works once). Every test has its own [CODES_PER_TEST] codes in the list,
     * found by the test's position among the class's tests, because each test runs in a new process.
     */
    fun nextCode(): String {
        val codes = (arguments.getString("pairing") ?: "").split(",")
        val tests = javaClass.methods.filter { it.isAnnotationPresent(org.junit.Test::class.java) }.map { it.name }.sorted()
        val index = tests.indexOf(names.methodName) * CODES_PER_TEST + codesUsed
        if (codesUsed >= CODES_PER_TEST || index !in codes.indices) fail("e2e.sh made too few pairing codes (raise CODES)")
        codesUsed += 1
        return codes[index]
    }

    /** A text no other test uses, e.g. "kept 3f2a". */
    fun unique(prefix: String): String = "$prefix ${UUID.randomUUID().toString().take(4)}"

    /** Save a screenshot as <test>-<name>.png where the build collects extra test output. */
    fun snap(name: String) {
        runCatching {
            val dir = arguments.getString("additionalTestOutputDir") ?: return
            val image = instrumentation.uiAutomation.takeScreenshot() ?: return
            File(dir).mkdirs()
            File(dir, "${names.methodName}-$name.png").outputStream().use { image.compress(Bitmap.CompressFormat.PNG, 90, it) }
        }
    }

    // -- finding and waiting (explicit conditions, no fixed sleeps) ---------------

    /** Some text of the node starts with [prefix]. */
    fun textStartsWith(prefix: String) = SemanticsMatcher("a text starts with \"$prefix\"") { node ->
        node.config.getOrNull(SemanticsProperties.Text).orEmpty().any { it.text.startsWith(prefix) }
    }

    /** A node showing text that contains [fragment]. */
    fun textWith(fragment: String) = hasText(fragment, substring = true)

    /** The text typed in an input field. */
    fun typed(node: SemanticsNodeInteraction): String =
        node.fetchSemanticsNode().config.getOrNull(SemanticsProperties.EditableText)?.text ?: ""

    /** Whether something matching [matcher] is on screen now. */
    fun shows(matcher: SemanticsMatcher): Boolean = compose.onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty()

    /** Wait until [matcher] matches something, at most [seconds] (times the scale); returns the first match. */
    fun wait(matcher: SemanticsMatcher, seconds: Int = 20, message: String = ""): SemanticsNodeInteraction {
        waitUntil(seconds, message.ifEmpty { "nothing shows: ${matcher.description}" }) { shows(matcher) }
        return compose.onAllNodes(matcher).onFirst()
    }

    /** Wait until a text containing [fragment] is on screen. */
    fun waitForText(fragment: String, seconds: Int = 20) = wait(textWith(fragment), seconds, "no text containing “$fragment”")

    /** Wait until nothing matches [matcher] any more. */
    fun waitGone(matcher: SemanticsMatcher, seconds: Int = 20, message: String = "") =
        waitUntil(seconds, message.ifEmpty { "still shown: ${matcher.description}" }) { !shows(matcher) }

    /** Wait until [condition] holds, failing with [message] after [seconds] (times the scale). */
    fun waitUntil(seconds: Int, message: String, condition: () -> Boolean) {
        try {
            compose.waitUntil((seconds * 1000 * scale).toLong()) { runCatching(condition).getOrDefault(false) }
        } catch (e: androidx.compose.ui.test.ComposeTimeoutException) {
            throw AssertionError("$message (waited ${(seconds * scale).toInt()} s)", e)
        }
    }

    /** Tap the button or row labelled [text] (scrolled into view first when its page scrolls). */
    fun tap(text: String) = tap(hasText(text) and hasClickAction())

    /** Tap the icon button described as [description]. */
    fun tapIcon(description: String) = tap(hasContentDescription(description) and hasClickAction())

    /** Wait for a match of [matcher], scroll it into view when possible, and tap it. */
    fun tap(matcher: SemanticsMatcher, seconds: Int = 20) {
        val node = wait(matcher, seconds)
        runCatching { node.performScrollTo() } // only inside scrolling pages
        node.performClick()
    }

    // -- steps shared by the tests ------------------------------------------------

    /** The pairing-text field of "Add an agent". */
    val pairingField get() = hasText(PAIRING_FIELD) and hasSetTextAction()

    /** The message box of a chat. */
    val messageBox get() = hasSetTextAction()

    /** The row of the echo gateway's profile on Home. */
    val profileRow get() = hasTestTag("profile-default")

    /** Pair by pasting the pairing text and typing the address, then wait for Home with the echo profile. */
    fun pairByHand() {
        wait(pairingField, 30, "the first start shows Add an agent").performTextInput(nextCode())
        typeAddress()
        tap("Pair")
        waitForHome()
    }

    /** Type the gateway's host and port into the address fields. */
    fun typeAddress() {
        compose.onNode(hasText("Host name or IP") and hasSetTextAction()).performTextInput(host)
        compose.onNode(hasText("Port") and hasSetTextAction()).performTextReplacement(port)
    }

    /** Wait for Home with the echo profile. */
    fun waitForHome() {
        waitForText("Profiles", 40)
        wait(profileRow, 40, "the profile list arrives")
    }

    /** From Home: open the profile and start a new chat. */
    fun openNewChat() {
        tap(profileRow)
        tapIcon("New chat")
        wait(messageBox, 10, "a new chat opens")
    }

    /** Type [text] in the message box and send it. */
    fun send(text: String) {
        compose.onNode(messageBox).performTextInput(text)
        tapIcon("Send")
    }

    /** Wait for the echo gateway's reply to [text]. */
    fun waitForEcho(text: String, seconds: Int = 30) = waitForText("Echo: $text", seconds)

    /** The chat-list row whose title contains [fragment]. */
    fun chatRow(fragment: String) = textWith(fragment) and hasClickAction()

    /** Ask e2e.sh (it reads the log) to restart the echo gateway, down for [downSeconds]. */
    fun restartGateway(downSeconds: Int = 3) {
        Log.i(CONTROL_TAG, "restart $downSeconds")
    }

    /** A small text file the stand-in file picker returns; its content is [text]. */
    fun testFile(name: String, text: String): Uri {
        val dir = File(instrumentation.targetContext.cacheDir, "e2e").apply { mkdirs() }
        return Uri.fromFile(File(dir, name).apply { writeText(text) })
    }

    companion object {
        const val CODES_PER_TEST = 3 // pairing codes reserved for each test (e2e.sh makes this many per test)
        const val PAIRING_FIELD = "Pairing text (ssmp1.…)" // label of the pairing-text field
        const val CONTROL_TAG = "PurpieE2E" // log tag e2e.sh watches for requests
    }
}
