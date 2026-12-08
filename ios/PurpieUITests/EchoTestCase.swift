import XCTest

/// Base of the UI tests that run the whole app against a real the server: the echo gateway (sealish repo:
/// tools/echo_gateway.py) answers instead of a model. `ios/scripts/e2e.sh` starts it and passes, through TEST_RUNNER_
/// variables, one pairing code per test (PAIRING, comma-separated), the address (HOST, PORT) and a screenshot folder
/// (SHOTS). Without PAIRING the tests are skipped (a plain `xcodebuild test` has no gateway).
///
/// Every test starts the app from nothing (PURPIE_UITEST_RESET), so tests do not depend on each other or their order.
class EchoTestCase: XCTestCase {
    private static var codesUsed = 0 // pairing codes handed out so far (each works once)
    var app: XCUIApplication! // the app under test
    private var shot = 0 // screenshots taken by this test

    /// The test's environment from e2e.sh.
    var env: [String: String] { ProcessInfo.processInfo.environment }

    /// Skip without a gateway; otherwise stop at the first failure.
    override func setUpWithError() throws {
        continueAfterFailure = false
        guard env["PAIRING"] != nil else { throw XCTSkip("Run through ios/scripts/e2e.sh (needs Sealish's echo gateway).") }
    }

    /// A screenshot of the end state, kept in the result bundle (also on failure).
    override func tearDown() {
        if app != nil { snap("end") }
        super.tearDown()
    }

    /// Start the app from nothing, with extra launch [environment] (the hardware stand-ins).
    func launchFresh(_ environment: [String: String] = [:]) {
        app = XCUIApplication()
        app.launchEnvironment = ["PURPIE_UITEST_RESET": "1"].merging(environment) { _, new in new }
        app.launch()
    }

    /// Start the app again keeping what it stored (chats on the device, keys, settings), with extra launch
    /// [environment] (the hardware stand-ins).
    func relaunch(_ environment: [String: String] = [:]) {
        app.terminate()
        app = XCUIApplication()
        app.launchEnvironment = environment
        app.launch()
    }

    /// The next unused pairing code.
    func nextCode() -> String {
        let codes = (env["PAIRING"] ?? "").split(separator: ",").map(String.init)
        guard Self.codesUsed < codes.count else {
            XCTFail("e2e.sh made too few pairing codes (raise CODES)")
            return ""
        }
        defer { Self.codesUsed += 1 }
        return codes[Self.codesUsed]
    }

    /// Host and port of the gateway.
    var host: String { env["HOST"] ?? "127.0.0.1" }
    var port: String { env["PORT"] ?? "8790" }

    /// Save a screenshot as <test>-<n>-<name>.png in SHOTS (if set) and attach it to the result.
    func snap(_ name: String) {
        let image = XCUIScreen.main.screenshot()
        let attachment = XCTAttachment(screenshot: image)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        shot += 1
        guard let dir = env["SHOTS"], !dir.isEmpty else { return }
        let test = testName()
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try? image.pngRepresentation.write(to: URL(fileURLWithPath: "\(dir)/\(test)-\(shot)-\(name).png"))
    }

    /// The test method's name, e.g. "testApprovalCard".
    private func testName() -> String {
        name.split(separator: " ").last.map { String($0.dropLast()) } ?? "test"
    }

    // MARK: - Waiting (explicit conditions, no fixed sleeps)

    /// Waits are this many times longer (TIMEOUT_SCALE from e2e.sh; slower CI machines use 3).
    var scale: Double { Double(env["TIMEOUT_SCALE"] ?? "") ?? 1 }

    /// Wait until [element] exists.
    @discardableResult
    func wait(_ element: XCUIElement, _ timeout: TimeInterval = 20, _ message: String = "") -> XCUIElement {
        XCTAssertTrue(element.waitForExistence(timeout: timeout * scale), message.isEmpty ? "\(element) did not appear" : message)
        return element
    }

    /// Wait until a text containing [fragment] is on screen.
    @discardableResult
    func waitForText(_ fragment: String, _ timeout: TimeInterval = 20) -> XCUIElement {
        wait(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", fragment)).firstMatch, timeout,
             "no text containing “\(fragment)”")
    }

    /// Wait until any element (also inside web views, e.g. Quick Look) shows text containing [fragment].
    func waitForAnyText(_ fragment: String, _ timeout: TimeInterval = 20) {
        let query = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", fragment, fragment))
        wait(query.firstMatch, timeout, "nothing shows “\(fragment)”")
    }

    /// The chat-list row whose title contains [fragment] (other tests' chats are on the same gateway).
    /// Letter case is ignored: the Mac capitalizes the first typed letter.
    func chatRow(_ fragment: String) -> XCUIElement {
        app.buttons.matching(identifier: "chatRow").matching(NSPredicate(format: "label CONTAINS[c] %@", fragment)).firstMatch
    }

    /// A text no other test uses, e.g. "kept 3F2A".
    func unique(_ prefix: String) -> String { "\(prefix) \(UUID().uuidString.prefix(4))" }

    /// Wait until [query] matches at least [count] elements.
    func waitForCount(_ query: XCUIElementQuery, atLeast count: Int, _ timeout: TimeInterval = 20) {
        let done = XCTNSPredicateExpectation(predicate: NSPredicate(format: "count >= %d", count), object: query)
        XCTAssertEqual(XCTWaiter.wait(for: [done], timeout: timeout * scale), .completed, "fewer than \(count) matches")
    }

    /// Restart the echo gateway, down for [seconds] (e2e.sh does it); returns when it serves again.
    func restartGateway(downSeconds: Int = 3) {
        guard let control = env["CONTROL"] else { XCTFail("Run through ios/scripts/e2e.sh (no CONTROL folder)."); return }
        let done = URL(fileURLWithPath: control).appendingPathComponent("restarted")
        try? FileManager.default.removeItem(at: done)
        try? String(downSeconds).write(toFile: "\(control)/down-seconds", atomically: true, encoding: .utf8)
        FileManager.default.createFile(atPath: "\(control)/restart", contents: Data())
        let back = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in FileManager.default.fileExists(atPath: done.path) },
                                             object: nil)
        XCTAssertEqual(XCTWaiter.wait(for: [back], timeout: 90), .completed, "the gateway did not come back")
    }

    // MARK: - Steps shared by the tests

    /// Pair by pasting the pairing text and typing the address, then wait for Home with [profile] (the echo profile).
    func pairByHand(profile: String = "default") {
        let field = wait(app.textFields["Pairing text (ssmp1.…)"], 15, "the first start shows Add an agent")
        field.tap()
        field.typeText(nextCode())
        let hostField = app.textFields["Host name or IP"]
        hostField.tap()
        hostField.typeText(host)
        if port != "8790" { // the field starts at the server's default port
            let portField = app.textFields["Port"]
            portField.tap()
            portField.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 5) + port)
        }
        app.buttons["pair"].tap()
        waitForHome(profile: profile)
    }

    /// Wait for Home with [profile] (the echo profile) listed.
    func waitForHome(profile: String = "default") {
        wait(app.staticTexts["Profiles"], 30, "pairing reaches Home")
        wait(app.buttons["profile-\(profile)"], 30, "the profile list arrives")
    }

    /// On the Mac, pair by pasting the pairing text only: the address is inside the code, so the address fields stay
    /// empty.
    func pairByPasting() {
        let field = wait(app.textViews["Pairing text (ssmp1.…)"], 15, "the first start shows Add an agent")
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

    /// From Home: open the profile and start a new chat.
    func openNewChat() {
        app.buttons["profile-default"].tap()
        wait(app.buttons["newChat"]).tap()
        wait(app.textFields["message"], 5)
    }

    /// Type [text] in the message box and send it.
    func send(_ text: String) {
        let box = app.textFields["message"]
        box.tap()
        box.typeText(text)
        app.buttons["send"].tap()
    }
}
