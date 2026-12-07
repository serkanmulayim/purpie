import Foundation
import Testing
@testable import PurpieKit

/// Parse a JSON object literal (test shorthand).
private func js(_ text: String) -> JSON { try! JSON.parse(text) }

/// The voice message as sent: a file marked voice.
private func recording(_ seq: Int64, _ id: String = "v1", created: Double = 100) -> Event {
    Event(seq: seq, kind: "message", data: js(#"{"id":"\#(id)","conversation_id":"c1","sender":"user","type":"file","status":"delivered","created":\#(created),"body":{"file_id":"f-\#(id)","key":"k","name":"voice-\#(id).ogg","mime":"audio/ogg","size":2048,"caption":"","voice":true}}"#))
}

/// The same message once the agent has turned it into text.
private func transcript(_ seq: Int64, _ id: String = "v1", created: Double = 100) -> Event {
    Event(seq: seq, kind: "message", data: js(#"{"id":"\#(id)","conversation_id":"c1","sender":"user","type":"transcript","status":"delivered","created":\#(created),"body":{"text":"What is the weather?"}}"#))
}

/// The user's voice message: a recording first, then the text the agent heard (the server's message type transcript).
struct VoiceTranscriptTests {
    /// The transcript replaces the recording in place: same bubble, now the user's text, marked as spoken.
    @Test func transcriptReplacesTheRecording() {
        let before = ServerChats().apply([recording(1)])
        #expect(before.itemsOf("c1").first?.file?.voice == true)
        let items = before.apply([transcript(2)]).itemsOf("c1")
        #expect(items.count == 1)
        let item = items[0]
        #expect(item.id == "v1" && item.type == "text" && item.text == "What is the weather?")
        #expect(item.fromUser && item.spoken && item.file == nil)
        #expect(item.delivery == .delivered && item.order == 100)
    }

    /// A typed message is not marked as spoken.
    @Test func typedTextIsNotSpoken() {
        let typed = Event(seq: 1, kind: "message", data: js(#"{"id":"t1","conversation_id":"c1","sender":"user","type":"text","status":"sent","created":1.0,"body":{"text":"hi"}}"#))
        #expect(ServerChats().apply([typed]).itemsOf("c1").first?.spoken == false)
    }

    /// Only recordings that are replaced by their text are named for removal from the device.
    @Test func replacedRecordingsAreNamedOnce() {
        let chats = ServerChats().apply([recording(1, "v1"), recording(2, "v2")])
        #expect(chats.replacedRecordings([transcript(3, "v1")]) == ["f-v1"])
        #expect(chats.replacedRecordings([recording(4, "v2")]).isEmpty) // still a recording
        #expect(chats.replacedRecordings([transcript(5, "unknown")]).isEmpty)
        #expect(chats.apply([transcript(3, "v1")]).replacedRecordings([transcript(6, "v1")]).isEmpty) // already text
    }

    /// "Converting to text" shows for a minute after the user's own voice message was sent, and only for that.
    @Test func convertingForOneMinuteAfterSending() {
        let mine = ServerChats().apply([recording(1, created: 100)]).itemsOf("c1")[0]
        #expect(mine.convertingLeft(now: 100) == voiceConvertSeconds)
        #expect(mine.convertingLeft(now: 140) == 20)
        #expect(mine.convertingLeft(now: 160) == 0) // no text came: a plain recording again
        #expect(mine.convertingLeft(now: 90) == voiceConvertSeconds) // a clock a little behind: never more than a minute
        // Not while it is still being sent, not the agent's voice notes, not other files, not text.
        let voice = FileRef(fileId: "", key: "", name: "voice.ogg", mime: "audio/ogg", size: 1, caption: "", thumb: nil, voice: true)
        let sending = ChatItem(id: "s1", conversationId: "c1", fromUser: true, type: "file", text: "", order: sendingOrder,
                               delivery: .sending, file: voice)
        #expect(sending.convertingLeft(now: 100) == 0)
        let fromAgent = ChatItem(id: "h1", conversationId: "c1", fromUser: false, type: "file", text: "", order: 100, file: mine.file)
        #expect(fromAgent.convertingLeft(now: 100) == 0)
        let document = FileRef(fileId: "f", key: "k", name: "a.pdf", mime: "application/pdf", size: 1, caption: "", thumb: nil, voice: false)
        #expect(ChatItem(id: "d1", conversationId: "c1", fromUser: true, type: "file", text: "", order: 100, file: document)
            .convertingLeft(now: 100) == 0)
        #expect(ChatItem(id: "t1", conversationId: "c1", fromUser: true, type: "text", text: "hi", order: 100)
            .convertingLeft(now: 100) == 0)
    }
}
