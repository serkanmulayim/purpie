import XCTest

/// The app's main flows against the echo gateway, one per test, each from a fresh start.
final class EchoFlowTests: EchoTestCase {
    /// Pairing by hand: the pairing text and the address typed in, then Home shows the profile; the connection test
    /// reports the pinned the server.
    func testPairByHand() {
        launchFresh()
        wait(app.textFields["Pairing text (ssmp1.…)"], 15)
        snap("add-hermes")
        pairByHand()
        snap("home")
        app.buttons["settings"].tap()
        waitForText("127.0.0.1")
        snap("settings")
    }

    /// Pairing by scanning: the scanner stands in for the camera and reads the code (which carries the address).
    func testPairByScanningQR() {
        launchFresh(["PURPIE_UITEST_QR": nextCode()])
        wait(app.buttons["scanQR"], 15).tap()
        waitForHome()
        snap("home")
    }

    /// A message goes Sending → Delivered, the agent types, the Markdown reply arrives, and its statistics open.
    func testChatReplyAndStatistics() {
        launchFresh()
        pairByHand()
        openNewChat()
        send("Merhaba from the test")
        waitForText("Delivered")
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'Merhaba from the test'")), atLeast: 2)
        waitForText("characters") // the Markdown table of the echo
        snap("reply")
        wait(app.buttons["stats"]).tap()
        wait(app.staticTexts["Response time"], 5)
        let model = app.staticTexts["Model"]
        for _ in 0..<4 where !model.isHittable { app.swipeUp() } // the last row may be below a half-height sheet
        wait(model, 5)
        snap("statistics")
        app.buttons["Done"].tap()
    }

    /// An approval card arrives, a tap answers it, and the agent gets the answer.
    func testApprovalCard() {
        launchFresh()
        pairByHand()
        openNewChat()
        send("approve")
        wait(app.staticTexts["Approval needed"])
        snap("card")
        wait(app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Allow'")).firstMatch, 5).tap()
        waitForText("Approval answer")
        snap("answered")
    }

    /// A multiple-choice question: a tap on an option is what the agent receives.
    func testChoiceCard() {
        launchFresh()
        pairByHand()
        openNewChat()
        send("choose")
        waitForText("Which colour?")
        wait(app.buttons["Green"], 5).tap()
        waitForText("Clarify answer")
        snap("answered")
    }

    /// A file goes up encrypted and comes back down: it is sent, delivered, and opens in Quick Look after the app
    /// downloads and decrypts it again.
    func testFileRoundTrip() {
        launchFresh(["PURPIE_UITEST_ATTACH": "purpie-test.txt"])
        pairByHand()
        openNewChat()
        wait(app.buttons["attachCamera"], 5)
        app.buttons["attachFile"].tap()
        wait(app.buttons["File"], 5).tap()
        waitForText("purpie-test.txt")
        app.buttons["send"].tap()
        waitForText("Delivered")
        let file = wait(app.buttons["file-purpie-test.txt"])
        waitForText("tap to open")
        snap("sent")
        file.tap()
        waitForAnyText("Purpie test file", 20) // Quick Look shows the decrypted content
        snap("opened")
    }

    /// Slash commands: typing "/" lists the agent's commands; a picked one is completed in the box.
    func testSlashCommands() {
        launchFresh()
        pairByHand()
        openNewChat()
        let box = app.textFields["message"]
        box.tap()
        box.typeText("/")
        let first = wait(app.buttons.matching(NSPredicate(format: "label BEGINSWITH '/'")).firstMatch, 10, "commands are listed")
        snap("commands")
        first.tap()
        XCTAssertTrue((box.value as? String ?? "").hasPrefix("/"), "the command is completed in the message box")
    }

    /// The message bar: the emoji panel puts an emoji in the box; the send button replaces the mic while there is
    /// text; the grayed-out mic says why voice messages are off (the echo profile has none).
    func testMessageBar() {
        launchFresh()
        pairByHand()
        openNewChat()
        XCTAssertFalse(app.buttons["send"].exists, "an empty box shows the mic, not send")
        app.buttons["emoji"].tap()
        wait(app.otherElements["emojiPanel"].exists ? app.otherElements["emojiPanel"] : app.scrollViews["emojiPanel"], 5)
        app.buttons["😀"].firstMatch.tap()
        XCTAssertEqual(app.textFields["message"].value as? String, "😀")
        wait(app.buttons["send"], 5, "text in the box shows send")
        snap("emoji")
        app.buttons["emoji"].tap() // back to the keyboard
        app.textFields["message"].typeText(XCUIKeyboardKey.delete.rawValue)
        wait(app.images["mic"].exists ? app.images["mic"] : app.otherElements["mic"], 5).tap()
        waitForText("Voice messages are off")
        snap("voice-off")
    }

    /// A chat can be renamed and deleted from the chat list (long-press).
    func testRenameAndDeleteChat() {
        launchFresh()
        pairByHand()
        openNewChat()
        let first = unique("first chat")
        send(first)
        waitForText("Delivered")
        app.buttons["back"].tap()
        wait(chatRow(first)).press(forDuration: 1.2)
        wait(app.buttons["Rename"], 5).tap()
        let name = wait(app.alerts.textFields.firstMatch, 5)
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: first.count + 2))
        let renamed = unique("Renamed")
        name.typeText(renamed)
        app.alerts.buttons["Save"].tap()
        let row = wait(chatRow(renamed), 20, "the new name is shown")
        snap("renamed")
        row.press(forDuration: 1.2)
        wait(app.buttons["Delete"], 5).tap()
        wait(app.alerts.buttons["Delete"], 5).tap()
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: chatRow(renamed))
        XCTAssertEqual(XCTWaiter.wait(for: [gone], timeout: 20 * scale), .completed, "the chat is deleted")
        snap("deleted")
    }

    /// A profile can be renamed from Home (long-press): the name is saved on the agent's machine without the spaces
    /// around it, Home shows it at once and after a restart of the app, and a blank name is not saved.
    func testRenameProfile() {
        launchFresh()
        pairByHand()
        let row = app.buttons["profile-default"]
        /// Open the rename question and replace the name in its field with [text]; returns the name it showed.
        func typeName(_ text: String) -> String {
            row.press(forDuration: 1.2)
            wait(app.buttons["Rename"], 5).tap()
            let field = wait(app.alerts.textFields.firstMatch, 5)
            let shown = field.value as? String ?? ""
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: shown.count + 2) + text)
            return shown
        }
        let before = typeName("   ") // the name until now, put back at the end
        XCTAssertFalse(before.isEmpty)
        app.alerts.buttons["Save"].tap()
        waitForText("Enter a name for the profile")
        XCTAssertTrue(row.label.contains(before), "a blank name is not saved")
        let renamed = unique("Office")
        XCTAssertEqual(typeName("  \(renamed) "), before)
        app.alerts.buttons["Save"].tap()
        waitForText(renamed)
        snap("profile-renamed")
        relaunch()
        waitForHome()
        waitForText(renamed)
        // The old name again (the other tests use the same gateway).
        XCTAssertEqual(typeName(before), renamed)
        app.alerts.buttons["Save"].tap()
        waitForText(before)
    }

    /// Chats are kept on the device: after a restart the chat is there at once.
    func testChatsSurviveRestart() {
        launchFresh()
        pairByHand()
        openNewChat()
        let text = unique("kept on the device")
        send(text)
        waitForText("Delivered")
        relaunch()
        waitForHome()
        app.buttons["profile-default"].tap()
        wait(chatRow(text)).tap()
        waitForText(text)
        snap("after-restart")
    }

    /// Settings: the light palette applies at once and stays after a restart.
    func testLightPaletteIsKept() {
        launchFresh()
        pairByHand()
        app.buttons["settings"].tap()
        wait(app.buttons["palette-LIGHT"]).tap()
        XCTAssertEqual(app.buttons["palette-LIGHT"].value as? String, "selected")
        snap("light")
        relaunch()
        waitForHome()
        app.buttons["settings"].tap()
        XCTAssertEqual(wait(app.buttons["palette-LIGHT"]).value as? String, "selected", "the choice is kept")
        snap("light-after-restart")
    }

    /// Settings: the switch "Notify through ntfy" asks the server for this device's own topic (the echo gateway has the
    /// notifications on without an ntfy program, see e2e.sh). Server and topic can be copied, the test says why
    /// nothing was sent, the topic is the same after a restart, and turning the switch off makes the server forget it:
    /// on again gives a new topic. There is no "Open in ntfy" on iOS.
    func testNtfySettings() {
        launchFresh()
        pairByHand()
        app.buttons["settings"].tap()
        flipNtfySwitch()
        waitForText("Server: https://purpie-e2e.example.ts.net:8443")
        let topic = ntfyTopic()
        XCTAssertNotNil(topic.range(of: "^sealish-[a-z0-9]{12}$", options: .regularExpression), "not a topic the agent makes: \(topic)")
        XCTAssertFalse(app.buttons["Open in ntfy"].exists)
        snap("ntfy")
        let copy = app.buttons["Copy topic"]
        for _ in 0..<4 where !copy.isHittable { app.swipeUp() }
        copy.tap()
        waitForAnyText("Copied")
        let test = app.buttons["Send a test notification"]
        for _ in 0..<4 where !test.isHittable { app.swipeUp() }
        test.tap()
        waitForText("Not sent: no ntfy program at") // the server's own reason reaches the person
        relaunch()
        waitForHome()
        app.buttons["settings"].tap()
        waitForText("Topic: \(topic)") // still on, and the same topic
        flipNtfySwitch() // off: the details go away and the server forgets the topic
        let shown = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Topic: sealish-")).firstMatch
        XCTAssertTrue(shown.waitForNonExistence(timeout: 10 * scale), "the topic is still shown")
        flipNtfySwitch()
        XCTAssertNotEqual(ntfyTopic(), topic, "The agent kept the topic of a device that turned its notifications off")
    }

    /// A tap on an ntfy notification (the link purpie://open) brings the paired app to the front, on Home.
    func testNtfyTapLinkOpensTheApp() throws {
        // The Mac has no Home button to press and no "Open" question: this test is for iPhone and iPad.
        #if targetEnvironment(macCatalyst)
        throw XCTSkip("Not run against the Mac app.")
        #else
        launchFresh()
        pairByHand()
        XCUIDevice.shared.press(.home)
        XCUIDevice.shared.system.open(URL(string: "purpie://open")!)
        let ask = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Open"]
        if ask.waitForExistence(timeout: 3) { ask.tap() } // iOS may ask before it opens another app's link
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15 * scale), "the link did not open Purpie")
        waitForHome()
        #endif
    }

    /// Flip the ntfy switch in Settings (scrolling to it first).
    private func flipNtfySwitch() { flipSwitch("notify-ntfy") }

    /// Flip the Settings switch [id], scrolled into view first.
    private func flipSwitch(_ id: String) {
        let toggle = wait(app.switches[id])
        for _ in 0..<8 where !toggle.isHittable { app.swipeUp() }
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
    }

    /// Settings → App lock (PURPIE_UITEST_AUTH answers for the system dialog): a failed check does not turn it on;
    /// turned on, the time choice is kept. After a restart only the lock screen shows; a failed unlock keeps it
    /// closed, a passed one opens Home. Turned off, a restart opens Home at once.
    func testAppLock() {
        let pass = ["PURPIE_UITEST_AUTH": "1"], refuse = ["PURPIE_UITEST_AUTH": "0"]
        var fiveMinutes: XCUIElement { app.buttons["lock-after-MIN5"] } // of the app as started last
        launchFresh(refuse)
        pairByHand()
        app.buttons["settings"].tap()
        flipSwitch("app-lock")
        XCTAssertFalse(fiveMinutes.waitForExistence(timeout: 2), "a failed check must not turn the lock on")
        relaunch(pass)
        waitForHome()
        app.buttons["settings"].tap()
        flipSwitch("app-lock")
        wait(fiveMinutes).tap()
        XCTAssertEqual(fiveMinutes.value as? String, "selected")
        relaunch(refuse)
        waitForText("Purpie is locked")
        app.buttons["unlock"].tap()
        XCTAssertTrue(app.staticTexts["Purpie is locked"].exists, "a failed unlock keeps the lock screen")
        XCTAssertFalse(app.buttons["settings"].exists, "no content behind the lock screen")
        snap("locked")
        relaunch(pass)
        waitForHome()
        app.buttons["settings"].tap()
        for _ in 0..<8 where !fiveMinutes.isHittable { app.swipeUp() }
        XCTAssertEqual(wait(fiveMinutes).value as? String, "selected", "the choice is kept")
        flipSwitch("app-lock")
        XCTAssertFalse(fiveMinutes.waitForExistence(timeout: 2), "off: the time choices are gone")
        relaunch()
        waitForHome()
    }

    /// This device's ntfy topic as Settings shows it now.
    private func ntfyTopic() -> String {
        let text = wait(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Topic: sealish-")).firstMatch)
        return String(text.label.dropFirst("Topic: ".count))
    }

    /// the agent restarts: the chat says it is not reachable while it is down, then "Back online" (a new boot id).
    func testRestartShowsStatusLines() {
        launchFresh()
        pairByHand()
        openNewChat()
        send(unique("before the restart"))
        waitForText("Delivered")
        restartGateway(downSeconds: 8)
        waitForText("Back online", 60)
        snap("back-online")
        send(unique("after the restart"))
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'after the restart'")), atLeast: 2, 30)
    }

    /// Forgetting the agent removes it and its chats; the app is back at Add an agent.
    func testForgetAgent() {
        launchFresh()
        pairByHand()
        app.buttons["settings"].tap()
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch).tap()
        wait(app.buttons["Forget this agent"]).tap()
        wait(app.alerts.buttons["Forget"], 5).tap()
        wait(app.textFields["Pairing text (ssmp1.…)"], 10, "back at Add an agent")
        snap("forgotten")
    }

    /// Post-quantum pairing (iOS 26 or newer; the server always offers it): the pairing screen says so, a chat works,
    /// and after a restart of the app (the stored keys are read back) Settings shows the mode.
    func testPostQuantumPairing() throws {
        guard #available(iOS 26.0, *) else { throw XCTSkip("Post-quantum pairing needs iOS 26 or newer.") }
        launchFresh()
        pairByHand()
        openNewChat()
        let text = unique("post-quantum")
        send(text)
        waitForText("Delivered")
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", text)), atLeast: 2)
        relaunch()
        waitForHome()
        app.buttons["settings"].tap()
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch).tap()
        waitForText("This pairing uses post-quantum cryptography (PQC): ML-KEM-1024")
        XCTAssertFalse(app.staticTexts["pq-notice"].exists) // nothing to suggest: it already uses PQC
        snap("settings-post-quantum")
    }

    /// The same kind of pairing code on a system older than iOS 26 (the app is told to act as one): the pairing
    /// screen says that this device pairs with P-256, it pairs and chats, and Settings says it is not post-quantum.
    func testOlderSystemPairsWithP256() {
        pairAsOlderSystem(snapNote: true)
        openNewChat()
        let text = unique("older system")
        send(text)
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", text)), atLeast: 2)
        app.buttons["back"].firstMatch.tap()
        app.buttons["back"].firstMatch.tap()
        XCTAssertFalse(app.staticTexts["pq-notice"].exists) // this system cannot do PQC: nothing to suggest
        wait(app.buttons["settings"]).tap()
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch).tap()
        waitForText("This pairing does not use post-quantum cryptography (PQC); it uses P-256. This device does not support PQC")
        snap("settings-p256")
    }

    /// The device becomes capable (the app stops acting as an older system, like after a system update): one
    /// notice on Home and in Settings suggests pairing again. Closed, it stays away, also after a restart, and
    /// nothing is blocked. Pairing again from Settings then gives a pairing with PQC, and no notice.
    func testPairAgainNoticeWhenTheDeviceSupportsPqc() throws {
        guard #available(iOS 26.0, *) else { throw XCTSkip("PQC needs iOS 26 or newer.") }
        pairAsOlderSystem()
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        relaunch() // without the old-system switch: this device supports PQC now
        waitForHome()
        let notice = wait(app.staticTexts["pq-notice"], 30, "the notice appears on Home at app start")
        XCTAssertEqual(notice.label, "Your device now supports post-quantum cryptography (PQC). Pair again to use it.")
        snap("pq-notice-home")
        // It does not block the app: a chat works while it is shown.
        openNewChat()
        let text = unique("notice shown")
        send(text)
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", text)), atLeast: 2)
        app.buttons["back"].firstMatch.tap()
        app.buttons["back"].firstMatch.tap()
        // Settings shows the same notice; its button opens the pair-again screen of that agent.
        wait(app.buttons["settings"]).tap()
        XCTAssertEqual(wait(app.staticTexts["pq-notice"]).label, notice.label)
        snap("pq-notice-settings")
        app.buttons["pq-notice-pair"].tap()
        wait(app.textFields["Pairing text (ssmp1.…)"], 15, "Pair again opens the pairing screen")
        app.buttons["back"].firstMatch.tap() // leaving the pairing screen leads to Home
        waitForHome()
        // Closed: gone on Home and in Settings, and still gone after a restart of the app.
        wait(app.buttons["pq-notice-close"]).tap()
        XCTAssertTrue(app.staticTexts["pq-notice"].waitForNonExistence(timeout: 5))
        app.buttons["settings"].tap()
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch)
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        relaunch()
        waitForHome()
        sleep(5) // longer than the notice took to appear before
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        // The Settings line still says how to get PQC, and pairing again there gives it.
        app.buttons["settings"].tap()
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch).tap()
        waitForText("This device and this agent support PQC: tap Pair again to use it.")
        wait(app.buttons["Pair again"]).tap()
        let field = wait(app.textFields["Pairing text (ssmp1.…)"], 15)
        field.tap()
        field.typeText(nextCode())
        waitForText("Pairs with post-quantum cryptography (PQC).")
        app.buttons["pair"].tap()
        waitForHome()
        XCTAssertFalse(app.staticTexts["pq-notice"].exists)
        app.buttons["settings"].tap()
        wait(app.buttons.matching(NSPredicate(format: "label CONTAINS '127.0.0.1'")).firstMatch).tap()
        waitForText("This pairing uses post-quantum cryptography (PQC): ML-KEM-1024")
        snap("settings-after-pair-again")
    }

    /// Start fresh as a system older than iOS 26 and pair from the usual kind of code: the pairing screen says
    /// that this device pairs without PQC. Ends on Home.
    private func pairAsOlderSystem(snapNote: Bool = false) {
        launchFresh(["PURPIE_UITEST_OLD_SYSTEM": "1"])
        let field = wait(app.textFields["Pairing text (ssmp1.…)"], 15)
        field.tap()
        field.typeText(nextCode())
        waitForText("Pairs without post-quantum cryptography (PQC): this device uses P-256")
        if snapNote { snap("pairing-note") }
        let hostField = app.textFields["Host name or IP"]
        hostField.tap()
        hostField.typeText(host)
        if port != "8790" {
            let portField = app.textFields["Port"]
            portField.tap()
            portField.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 5) + port)
        }
        app.buttons["pair"].tap()
        waitForHome()
    }
}
