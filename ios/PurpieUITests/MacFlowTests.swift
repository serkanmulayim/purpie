import XCTest

/// What the Mac app (the same app built with Mac Catalyst) does differently, against the echo gateway. Run with
/// `MAC=1 ios/scripts/e2e.sh`: the tests use this Mac's keyboard and pointer. The tested build has its own id
/// (app.purpie.test), so an installed Purpie keeps its pairing and chats.
final class MacFlowTests: EchoTestCase {
    /// These tests are for the Mac app only.
    override func setUpWithError() throws {
        try super.setUpWithError()
        #if !targetEnvironment(macCatalyst)
        throw XCTSkip("For the Mac app: MAC=1 ios/scripts/e2e.sh.")
        #endif
    }

    /// Quit the tested app: left open, its window (paired with the test gateway) is taken for the installed Purpie.
    override func tearDown() {
        super.tearDown()
        app?.terminate()
    }

    /// A text box with several lines (the pairing text, the message box) is a text view on the Mac.
    private func box(_ id: String) -> XCUIElement { app.textViews[id] }

    /// Pair by pasting the pairing text only: the address is inside the code, so the address fields stay empty.
    private func pairByPasting() {
        let field = wait(box("Pairing text (izmir1.…)"), 15, "the first start shows Add a Hermes")
        field.click()
        // Pasted, as a person does it (typing some 200 characters through this Mac's keyboard loses some when
        // anything else is typed meanwhile). The clipboard gets its text back afterwards.
        let kept = UIPasteboard.general.string
        UIPasteboard.general.string = nextCode()
        app.menuBars.menuBarItems["Edit"].click() // the tests' Command and Shift keys do not reach a Mac Catalyst app
        wait(app.menuItems["Paste"], 5).click()
        wait(app.staticTexts.containing(NSPredicate(format: "label BEGINSWITH '✓ Code'")).firstMatch, 10, "the pasted code was not read")
        UIPasteboard.general.string = kept ?? ""
        XCTAssertEqual(app.textFields["Host name or IP"].value as? String ?? "", "", "the address field was filled in")
        wait(app.buttons["pair"]).click()
        waitForHome()
    }

    /// From Home: open the profile and start a new chat.
    private func newChat() -> XCUIElement {
        app.buttons["profile-default"].click()
        wait(app.buttons["newChat"]).click()
        return wait(box("message"), 5)
    }

    /// The pairing screen has no QR scanning: section 4 is the pasted text, and pasting it alone pairs.
    func testPairingIsByPastedTextOnly() {
        launchFresh()
        wait(app.staticTexts["4 · Paste the pairing text"], 15)
        XCTAssertFalse(app.buttons["scanQR"].exists, "the Mac app offers QR scanning")
        XCTAssertFalse(app.staticTexts["4 · Scan the QR code"].exists)
        snap("add-hermes")
        pairByPasting()
        snap("home")
    }

    /// Return sends the message and empties the box; the message bar has the attach button and no camera button.
    func testReturnSends() {
        launchFresh()
        pairByPasting()
        let message = newChat()
        XCTAssertTrue(app.buttons["attachFile"].exists || app.descendants(matching: .any)["attachFile"].exists)
        XCTAssertFalse(app.descendants(matching: .any)["attachCamera"].exists, "the Mac app shows a camera button")
        XCTAssertTrue(app.descendants(matching: .any)["mic"].exists, "no mic button")
        message.click()
        message.typeText("Sent with Return\n")
        waitForText("Delivered")
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'Sent with Return'")), atLeast: 2)
        XCTAssertEqual(message.value as? String ?? "", "", "the message box was not emptied")
        snap("sent")
    }

    /// Shift+Return starts a new line and sends nothing; Return then sends both lines as one message.
    func testShiftReturnStartsANewLine() {
        launchFresh()
        pairByPasting()
        let message = newChat()
        message.click()
        message.typeText("first line")
        message.typeKey(.return, modifierFlags: .shift)
        message.typeText("second line")
        XCTAssertFalse(app.staticTexts["Delivered"].exists, "Shift+Return sent the message")
        let typed = message.value as? String ?? ""
        XCTAssertTrue(typed.lowercased().contains("first line\nsecond line"), "no new line in the box: \(typed.debugDescription)")
        message.typeKey(.return, modifierFlags: [])
        waitForText("Delivered")
        waitForCount(app.staticTexts.containing(NSPredicate(format: "label CONTAINS[c] 'second line'")), atLeast: 2)
    }
}
