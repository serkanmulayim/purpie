import Foundation
import Testing
@testable import PurpieKit

/// Which synced messages notify, and what the notification says.
struct NotifyTextTests {
    /// An opened wire message from [sender] with [type] and [body].
    private func msg(_ sender: String, _ type: String, _ body: String) -> JSON {
        try! JSON.parse(#"{"id":"m1","conversation_id":"c1","sender":"\#(sender)","type":"\#(type)","body":\#(body)}"#)
    }

    /// Replies notify as plain text under "profile · chat"; the user's own messages and statistics do not.
    @Test func repliesAndTitles() {
        let n = NotifyText.content(msg("agent", "text", ###"{"text":"## Done\n**All** `good`"}"###), profileName: "Home",
                                   titles: ["c1": "Lights"], prefs: NotifyPrefs())
        #expect(n == NotifyContent(conversationId: "c1", title: "Home · Lights", text: "Done\nAll good", card: false))
        #expect(NotifyText.content(msg("user", "text", #"{"text":"hi"}"#), profileName: "Home", titles: [:], prefs: NotifyPrefs()) == nil)
        #expect(NotifyText.content(msg("agent", "metrics", "{}"), profileName: "Home", titles: [:], prefs: NotifyPrefs()) == nil)
    }

    /// With the app lock on, a notification shows neither the message nor the chat's name.
    @Test func lockedShowsNoContent() {
        let reply = NotifyText.content(msg("agent", "text", #"{"text":"The door code is 4711"}"#), profileName: "Home",
                                       titles: ["c1": "Door codes"], prefs: NotifyPrefs(), locked: true)
        #expect(reply == NotifyContent(conversationId: "c1", title: "Home", text: "New message", card: false))
        let approval = NotifyText.content(msg("agent", "card", #"{"kind":"approval","state":"open","text":"Run rm -rf /srv?"}"#),
                                          profileName: "Home", titles: ["c1": "Door codes"], prefs: NotifyPrefs(), locked: true)
        #expect(approval == NotifyContent(conversationId: "c1", title: "Home", text: "The agent is waiting for your answer", card: true))
        #expect(NotifyText.content(msg("agent", "file", #"{"name":"passwords.txt"}"#), profileName: "Home", titles: [:],
                                   prefs: NotifyPrefs(), locked: true)?.text == "New message")
    }

    /// Open approvals notify as cards; pickers and closed cards do not; each kind follows its switch.
    @Test func cardsAndSwitches() {
        let approval = msg("agent", "card", #"{"kind":"approval","state":"open","text":"Run rm?"}"#)
        #expect(NotifyText.content(approval, profileName: "Home", titles: [:], prefs: NotifyPrefs())?.card == true)
        #expect(NotifyText.content(approval, profileName: "Home", titles: [:], prefs: NotifyPrefs(approvals: false)) == nil)
        let picker = msg("agent", "card", #"{"kind":"model","state":"open","text":"Pick"}"#)
        #expect(NotifyText.content(picker, profileName: "Home", titles: [:], prefs: NotifyPrefs()) == nil)
        let reply = msg("agent", "text", #"{"text":"hi"}"#)
        #expect(NotifyText.content(reply, profileName: "Home", titles: [:], prefs: NotifyPrefs(replies: false)) == nil)
    }
}
