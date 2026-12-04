import Foundation
import Testing
@testable import PurpieKit

/// What a fake Izmir holds for the notification routes, as Izmir serves them.
final class FakeNotifications: @unchecked Sendable {
    var enabled = true // the Hermes has notifications on
    var topic: String? // this device's topic (nil = switch off)
    var tested = false // a test was asked for (the next one is refused: one per minute)
    var ntfyProblem = "" // why the ntfy server cannot send ("" = it can)
    var sendTopic = "izmir-a1b2c3d4e5f6" // the topic given out

    /// An error answer in Izmir's form.
    func error(_ code: Int, _ name: String, _ message: String) -> (Int, String) {
        (code, #"{"error":{"code":"\#(name)","message":"\#(message)"}}"#)
    }

    /// The answer to one "METHOD /path", or nil for a route that is not a notification route.
    func route(_ call: String) -> (Int, String)? {
        switch call {
        case "GET /v1/profiles": // an Izmir from before, or off: no "notifications" field
            return (200, #"{"profiles":[{"id":"default","name":"Home"}]"# + (enabled ? #","notifications":true}"# : "}"))
        case "PUT /v1/notifications":
            guard enabled else { return error(409, "notifications_off", "This Hermes has no notifications through ntfy.") }
            topic = topic ?? sendTopic
            return (200, #"{"ntfy":{"url":"https://my-hermes.example.ts.net:8443","topic":"\#(topic!)","later_field":1}}"#)
        case "DELETE /v1/notifications":
            topic = nil
            return (200, #"{"ntfy":null}"#)
        case "POST /v1/notifications/test":
            if !enabled || topic == nil { return error(409, "notifications_off", "Notifications are off for this phone.") }
            if tested { return error(429, "rate_limited", "One test notification per minute.") }
            tested = true
            return (200, #"{"sent":\#(ntfyProblem.isEmpty),"problem":"\#(ntfyProblem)"}"#)
        default: return nil
        }
    }
}

/// The notification calls against a fake Izmir that checks every request's signature and signs every answer:
/// the switch on (PUT), off (DELETE), the test, and every refusal Izmir has for them.
struct NotificationsApiTests {
    let base = "https://\(UUID().uuidString.lowercased()).test:8790" // fake base URL, its own per test
    let server = FakeIzmir() // the fake Izmir (pairing, signatures)
    let state = FakeNotifications() // its notification routes

    /// A paired client of the fake Izmir.
    func paired() async throws -> IzmirApi {
        let pairing = try await IzmirApi(base, http: server).pair(server.pairingText(), deviceName: "iPhone", device: SoftwareDeviceKeys())
        server.routes = { [state] in state.route($0) }
        return IzmirApi(base, keyring: pairing.keyring, http: server)
    }

    /// The switch on: the device names itself with values of Izmir's fixed lists and gets its own topic; again, the same.
    @Test func turningOnGivesThisDevicesTopic() async throws {
        let api = try await paired()
        let sub = try await api.notificationsOn()
        #expect(sub == NtfySubscription(url: "https://my-hermes.example.ts.net:8443", topic: "izmir-a1b2c3d4e5f6"))
        let request = try #require(server.seen.last)
        #expect(request.httpMethod == "PUT" && request.url?.path == "/v1/notifications")
        #expect(request.value(forHTTPHeaderField: "X-Izmir-Signature") != nil)
        let body = try JSON.parse(request.httpBody ?? Data())
        #expect(body == obj(("client", "purpie"), ("platform", "ios")))
        #expect(try await api.notificationsOn() == sub) // asking again changes nothing
    }

    /// The switch off: Izmir forgets the topic; a test is refused then, and on again works.
    @Test func turningOffForgetsTheTopic() async throws {
        let api = try await paired()
        _ = try await api.notificationsOn()
        try await api.notificationsOff()
        #expect(server.seen.last?.httpMethod == "DELETE" && server.seen.last?.url?.path == "/v1/notifications")
        #expect(state.topic == nil)
        await #expect { try await api.notificationsTest() } throws: { e in
            (e as? ApiError)?.code == 409 && (e as? ApiError)?.message == "Notifications are off for this phone."
        }
        try await api.notificationsOff() // off twice is fine
        #expect(try await api.notificationsOn() != nil)
    }

    /// A Hermes without ntfy: the profile list says so, and the switch gets nothing (no error to show).
    @Test func aHermesWithoutNtfyGivesNothing() async throws {
        let api = try await paired()
        #expect(try await api.profileList().notifications)
        state.enabled = false
        let list = try await api.profileList()
        #expect(!list.notifications && list.profiles.map(\.id) == ["default"])
        #expect(try await api.notificationsOn() == nil)
    }

    /// The test: sent, not sent with Izmir's reason, and at most one per minute.
    @Test func theTestSaysWhatHappened() async throws {
        let api = try await paired()
        _ = try await api.notificationsOn()
        #expect(try await api.notificationsTest() == NotificationsTestOut(sent: true, problem: ""))
        await #expect { try await api.notificationsTest() } throws: { e in
            (e as? ApiError)?.code == 429 && (e as? ApiError)?.message == "One test notification per minute."
        }
        state.tested = false
        state.ntfyProblem = "the ntfy program is not installed"
        #expect(try await api.notificationsTest() == NotificationsTestOut(sent: false, problem: "the ntfy program is not installed"))
    }

    /// A topic that is not of Izmir's form is dropped: nothing to show.
    @Test func anUnexpectedTopicIsDropped() async throws {
        let api = try await paired()
        state.sendTopic = "izmir-a1b2c3d4?secure=false"
        #expect(try await api.notificationsOn() == nil)
    }

    /// An answer that Izmir did not sign is never used: a topic from someone else on the path is refused.
    @Test func aForgedAnswerIsRefused() async throws {
        let api = try await paired()
        server.forgeNext = true
        await #expect(throws: NetError.self) { try await api.notificationsOn() }
        server.forgeNext = true
        await #expect(throws: NetError.self) { try await api.notificationsTest() }
    }
}
