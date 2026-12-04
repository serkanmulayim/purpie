import Foundation
import Testing
@testable import PurpieKit

/// What Izmir sends for the ntfy app is used only when every part has exactly the expected form.
struct NtfySubscriptionTests {
    /// The answer of Izmir with these parts.
    func out(url: String = "https://my-hermes.example.ts.net:8443", topic: String = "izmir-a1b2c3d4e5f6") -> JSON {
        obj(("url", .string(url)), ("topic", .string(topic)))
    }

    /// A complete answer becomes a subscription; fields a later Izmir adds are ignored.
    @Test func acceptsWhatIzmirSends() {
        #expect(NtfySubscription.of(out()) == NtfySubscription(url: "https://my-hermes.example.ts.net:8443", topic: "izmir-a1b2c3d4e5f6"))
        #expect(NtfySubscription.of(out(url: "https://my-hermes.example.ts.net"))?.url == "https://my-hermes.example.ts.net")
        #expect(NtfySubscription.of(obj(("url", "https://h.ts.net"), ("topic", "izmir-a1b2c3d4"), ("later", 1))) != nil)
    }

    /// Nothing that is not an https address of host and port, or not a topic Izmir makes, gets through.
    @Test func refusesEverythingElse() {
        #expect(NtfySubscription.of(nil) == nil)
        #expect(NtfySubscription.of(.null) == nil)
        #expect(NtfySubscription.of(obj(("topic", "izmir-a1b2c3d4e5f6"))) == nil)
        #expect(NtfySubscription.of(obj(("url", "https://host"))) == nil)
        #expect(NtfySubscription.of(obj(("url", 1), ("topic", "izmir-a1b2c3d4e5f6"))) == nil)
        // The address: https, host and port, nothing else. No plain http: the topic would travel readable.
        let urls = ["", "my-hermes.example.ts.net:8443", "http://my-hermes.example.ts.net:8443", "ftp://host", "ntfy://host",
                    "https://host/", "https://host/path", "https://host?x=1", "https://user@host", "https://user:pw@host",
                    "https://host:8443#frag", "https://ho st", "https://HOST", "https://host:", "https://host:123456",
                    "https://-host", "https://host-", "https://", "javascript://host", "https://host\n", "https://host\r\nX: 1",
                    "https://host%2Fevil", "https://[::1]:8443"]
        for value in urls { #expect(NtfySubscription.of(out(url: value)) == nil, "accepted address: \(value)") }
        // The topic: only one Izmir makes.
        let topics = ["", "izmir-", "izmir-short", "purpie-a1b2c3d4e5f6", "izmir-A1B2C3D4E5F6", "izmir-a1b2c3d4/x", "izmir-a1b2c3d4?b=c",
                      "izmir-a1b2c3d4&secure=false", "izmir-a1b2 c3d4", "izmir-a1b2c3d4\n", "izmir-" + String(repeating: "x", count: 33),
                      "izmir-tøpicabcd", " izmir-a1b2c3d4e5f6", "izmir-a1b2c3d4,izmir-zzzzzzzz", "izmir-a1b2c3d4#x", "izmir-a1b2c3d4%2f"]
        for value in topics { #expect(NtfySubscription.of(out(topic: value)) == nil, "accepted topic: \(value)") }
    }

    /// Only the exact link of a notification tap is this app's own; nothing can ride on it.
    @Test func onlyTheExactTapLinkCounts() {
        #expect(NtfySubscription.opens("purpie://open"))
        for value in [nil, "", "purpie://open/", "purpie://open?chat=1", "purpie://open#x", "purpie://chat/c1", "PURPIE://open",
                      "purpie://open ", "https://open", "purpie:open"] as [String?] {
            #expect(!NtfySubscription.opens(value), "accepted: \(value ?? "nil")")
        }
    }
}
