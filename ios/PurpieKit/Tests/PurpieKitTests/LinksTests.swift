import Foundation
import Testing
@testable import PurpieKit

/// Which links from a message open.
struct LinksTests {
    /// Web and mail links open; another app's scheme, a phone call, a file or a script do not.
    @Test func onlyWebAndMailLinksOpen() {
        for good in ["https://example.com/a?b=1", "http://example.com", "HTTPS://EXAMPLE.COM", "mailto:someone@example.com"] {
            #expect(Links.allowed(URL(string: good)!), "\(good)")
        }
        for bad in ["shortcuts://run-shortcut?name=x", "tel:+15550100", "sms:+15550100", "file:///etc/passwd",
                    "javascript:alert(1)", "purpie://open", "x-apple-reminderkit://", "relative/path", "data:text/html,x"] {
            #expect(!Links.allowed(URL(string: bad)!), "\(bad)")
        }
    }
}
