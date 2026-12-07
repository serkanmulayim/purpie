import Foundation
import Security
import Testing
@testable import PurpieKit

/// The two kinds of certificate check: pinned to the server's own certificate, or, for an agent paired through an HTTPS
/// proxy (e.g. Cloudflare Tunnel), the system's check against public certificate authorities and the host name.
struct HttpsCheckTests {
    let der: Data // an agent-like self-signed certificate (DER)

    /// Load the test certificate.
    init() throws {
        let pem = try String(contentsOf: resource("ssmp-test-cert.pem"), encoding: .utf8)
        der = Data(base64Encoded: pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined())!
    }

    /// A trust object for the test certificate, checked the way HTTPS checks a server named [host].
    private func trust(host: String = "ssmp.example.com") -> SecTrust {
        var trust: SecTrust?
        SecTrustCreateWithCertificates(SecCertificateCreateWithData(nil, der as CFData)!,
                                       SecPolicyCreateSSL(true, host as CFString), &trust)
        return trust!
    }

    /// A direct the agent: only the pinned certificate passes. Through a proxy: the system decides and the pin does not count.
    @Test func theDecisionFollowsTheProxyMark() {
        let pin = SsmpCrypto.sha256(der)
        var other = pin
        other[0] &+= 1
        #expect(trustDecision(trust(), pin: pin, proxy: false) == .accept)
        #expect(trustDecision(trust(), pin: other, proxy: false) == .refuse)
        #expect(trustDecision(trust(), pin: pin, proxy: true) == .systemCheck) // not accepted because of the pin
        #expect(trustDecision(trust(), pin: other, proxy: true) == .systemCheck)
    }

    /// The system's check, which the proxy route uses, refuses a certificate that no public authority signed.
    @Test func theSystemCheckRefusesASelfSignedCertificate() {
        var error: CFError?
        #expect(!SecTrustEvaluateWithError(trust(), &error))
        #expect(error != nil)
    }

    /// The mark is saved with the agent; an agent saved before the mark existed is a pinned one.
    @Test func theMarkIsSavedPerAgent() throws {
        let before = #"{"id":"s1","name":"Home","url":"https://h:8790","deviceId":"d1","sealedKeys":"x","tlsPin":"p"}"#
        var loaded = try JSONDecoder().decode(SavedServer.self, from: Data(before.utf8))
        #expect(loaded.tlsProxy == nil)
        loaded.url = "https://ssmp.example.com:443"
        loaded.tlsProxy = true
        let again = try JSONDecoder().decode(SavedServer.self, from: try JSONEncoder().encode(loaded))
        #expect(again.tlsProxy == true && again == loaded)
        let made = SavedServer(id: "s2", name: "Work", url: "u", deviceId: "d", sealedKeys: "k", tlsPin: "p", tlsProxy: true)
        #expect(made.tlsProxy == true)
    }

    /// An address without a port: the server's own port, or 443 for an agent behind an HTTPS proxy.
    @Test func defaultPorts() throws {
        #expect(Address.defaultPort(proxy: false) == "8790")
        #expect(Address.defaultPort(proxy: true) == "443")
        #expect(try Address.url("ssmp.example.com", Address.defaultPort(proxy: true)).get() == "https://ssmp.example.com:443")
        // A port in the address itself wins, as the server's setup writes it into the pairing code.
        #expect(try Address.url("ssmp.example.com:443", Address.defaultPort(proxy: false)).get() == "https://ssmp.example.com:443")
        #expect(try Address.url("ssmp.example.com:8443", Address.defaultPort(proxy: true)).get() == "https://ssmp.example.com:8443")
    }

    /// Settings says which certificate check an agent uses.
    @Test func settingsLine() {
        #expect(HttpsCheck.line(proxy: false) == HttpsCheck.pinned)
        #expect(HttpsCheck.line(proxy: true) == HttpsCheck.proxy)
        #expect(HttpsCheck.pinned.contains("only the agent's own certificate"))
        #expect(HttpsCheck.proxy.contains("public certificate authorities") && HttpsCheck.proxy.contains("encrypted between this device and the agent"))
        #expect(HttpsCheck.pairingNote.contains("HTTPS proxy"))
    }
}
