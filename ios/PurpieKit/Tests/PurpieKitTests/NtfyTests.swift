import Foundation
import Testing
@testable import PurpieKit

/// What Izmir sends for the ntfy app is used only when every part has exactly the expected form.
struct NtfyTests {
    /// The answer of Izmir with these parts.
    func out(url: String = "https://host:8443", topic: String = "purpie", user: String = "phone", password: String = "pw") -> JSON {
        obj(("url", .string(url)), ("topic", .string(topic)), ("user", .string(user)), ("password", .string(password)))
    }

    /// A complete answer becomes a subscription, and its link opens the ntfy app at that server and topic.
    @Test func acceptsTheExpectedForm() {
        let sub = NtfySubscription.of(out(url: "https://my-hermes.example.ts.net:8443/", topic: "purpie-1a2b", password: "s3cret"))
        #expect(sub == NtfySubscription(url: "https://my-hermes.example.ts.net:8443", topic: "purpie-1a2b", user: "phone", password: "s3cret"))
        #expect(sub?.link == "ntfy://my-hermes.example.ts.net:8443/purpie-1a2b?display=Purpie")
        let plain = NtfySubscription.of(out(url: "http://10.0.0.5:2586", topic: "t", user: "", password: ""))
        #expect(plain?.link == "ntfy://10.0.0.5:2586/t?display=Purpie&secure=false")
        #expect(NtfySubscription.of(obj(("url", "https://host"), ("topic", "t"))) == NtfySubscription(url: "https://host", topic: "t", user: "", password: ""))
    }

    /// Nothing that could change where the link leads, or add to it, gets through.
    @Test func refusesEverythingElse() {
        #expect(NtfySubscription.of(nil) == nil)
        #expect(NtfySubscription.of(.null) == nil)
        #expect(NtfySubscription.of(obj(("topic", "t"))) == nil)
        let bad: [JSON] = [
            out(url: ""), out(url: "host:8443"), out(url: "ftp://host"), out(url: "https://host/path"),
            out(url: "https://host?x=1"), out(url: "https://user@host"), out(url: "https://host:8443#frag"),
            out(url: "https://ho st"), out(url: "javascript://host"), out(url: "https://host\n"),
            out(topic: ""), out(topic: "a/b"), out(topic: "a?b=c"), out(topic: "a&secure=false"), out(topic: "a b"),
            out(topic: String(repeating: "x", count: 65)), out(topic: "tøpic"), out(topic: "topic\n"),
            out(user: "a b"), out(user: "a:b"), out(user: "a\nb"),
            out(password: "a b"), out(password: "a\r\nX-Header: 1"),
        ]
        for value in bad { #expect(NtfySubscription.of(value) == nil, "accepted: \(value)") }
    }
}
