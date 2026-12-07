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
        wait(app.buttons["newChat"], 30, "pairing reaches the window with the chat list")
    }

    /// Start a new chat from the sidebar (the echo gateway has one profile, so there is no profile row to click).
    private func newChat() -> XCUIElement {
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

    /// The window shows the chat list and the open chat side by side: a sent message makes a row on the left while
    /// the chat stays open, a click on the row opens that chat again, search hides rows that do not match, and
    /// Settings comes back to the same chat.
    func testChatListStaysNextToTheChat() {
        launchFresh()
        pairByPasting()
        XCTAssertTrue(app.staticTexts["noChatOpen"].exists, "no hint while no chat is open")
        XCTAssertFalse(app.buttons["back"].exists, "a back button in the Mac window")
        let title = unique("side")
        let message = newChat()
        message.click()
        message.typeText(title + "\n")
        waitForText("Delivered")
        let row = wait(chatRow(title), 20, "the new chat is not in the list on the left")
        XCTAssertTrue(message.exists, "the chat closed")
        snap("window")
        wait(app.buttons["newChat"]).click() // another, empty chat: the first is no longer shown on the right
        row.click()
        waitForText("Delivered")
        let search = app.textFields["searchChats"]
        search.click()
        search.typeText("nothing has this name")
        XCTAssertFalse(chatRow(title).waitForExistence(timeout: 2), "search did not hide the chat")
        app.buttons["settings"].click()
        wait(app.buttons["back"]).click()
        XCTAssertTrue(wait(box("message"), 5).exists, "Settings did not come back to the chat")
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
