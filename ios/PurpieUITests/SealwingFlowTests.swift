import XCTest

/// The app against a real Sealwing, a server with keys per profile (run through shared/scripts/sealwing_e2e.sh, which
/// starts it with the profiles home and work and an echo model). The same test runs on iOS and as the Mac app.
final class SealwingFlowTests: EchoTestCase {
    /// Skip unless the Sealwing script runs this test.
    override func setUpWithError() throws {
        try super.setUpWithError()
        guard env["SEALWING"] == "1" else { throw XCTSkip("Run through shared/scripts/sealwing_e2e.sh (needs Sealwing).") }
    }

    /// Quit the tested Mac app: left open, its window is taken for the installed Purpie.
    override func tearDown() {
        super.tearDown()
        #if targetEnvironment(macCatalyst)
        app?.terminate()
        #endif
    }

    /// A new chat in [profile], [text] sent and the model's echo read; on iOS, back to Home afterwards.
    private func say(_ profile: String, _ text: String) {
        #if targetEnvironment(macCatalyst)
        wait(app.buttons["profile-\(profile)"]).click()
        wait(app.buttons["newChat"]).click()
        let message = wait(app.textViews["message"], 5)
        message.click()
        message.typeText(text + "\n")
        #else
        wait(app.buttons["profile-\(profile)"]).tap()
        wait(app.buttons["newChat"]).tap()
        wait(app.textFields["message"], 5)
        send(text)
        #endif
        waitForText("Delivered")
        waitForText("echo: \(text)", 30)
        #if !targetEnvironment(macCatalyst)
        app.buttons["back"].tap()
        wait(app.buttons["back"], 5).tap()
        wait(app.staticTexts["Profiles"], 10)
        #endif
    }

    /// Pairing succeeds although the answer brings no keys, and both profiles are listed; a message is sent and read in
    /// each; after a key rotation in one profile and with a profile added on the server, every profile still works.
    func testProfilesWithTheirOwnKeys() {
        launchFresh()
        #if targetEnvironment(macCatalyst)
        pairByPasting()
        #else
        pairByHand(profile: "home")
        #endif
        wait(app.buttons["profile-home"], 30, "the profile home is not listed")
        wait(app.buttons["profile-work"], 10, "the profile work is not listed")
        snap("profiles")
        say("home", "Home one")
        say("work", "Work one")
        // The script saw both messages in Sealwing's log: it rotates home's key, then adds a profile. When the profile
        // is listed, the rotation is done.
        wait(app.buttons["profile-later"], 120, "the profile added on the server is not listed")
        say("home", "Home two")
        say("work", "Work two")
        say("later", "Later one")
        snap("after-rotation")
    }
}
