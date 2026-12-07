import Foundation
import Security

/// True when [trust]'s leaf certificate has the SHA-256 [pin] (of its DER bytes).
public func certificateMatches(_ trust: SecTrust, pin: Data) -> Bool {
    guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else { return false }
    return SsmpCrypto.sha256(SecCertificateCopyData(leaf) as Data) == pin
}

/// What a session does with the certificate a server presents.
public enum TrustDecision: Equatable, Sendable {
    case accept // the pinned certificate: use it
    case refuse // not the pinned certificate: end the connection
    case systemCheck // leave it to the system: public certificate authorities and the host name
}

/// The decision for [trust]. With [proxy] (an agent paired through an HTTPS proxy) the system checks the certificate
/// and [pin] does not count: the device sees the proxy's certificate, not the server's. Else only the pinned one passes.
public func trustDecision(_ trust: SecTrust, pin: Data, proxy: Bool) -> TrustDecision {
    if proxy { return .systemCheck }
    return certificateMatches(trust, pin: pin) ? .accept : .refuse
}

/// HTTPS to one the server. It trusts exactly one certificate: the one whose SHA-256 is the pin from the pairing QR. The server's
/// certificate is self-signed, so no certificate authority and no host name are checked; the pin already proves the
/// server. For an agent paired through an HTTPS proxy (e.g. Cloudflare Tunnel) the system's check is used instead.
public final class PinnedSession: NSObject, Transport, URLSessionDelegate, @unchecked Sendable {
    private let pin: Data // SHA-256 of the server's certificate
    private let proxy: Bool // paired through an HTTPS proxy: the system checks the certificate, the pin is not used
    private var session: URLSession! // set once in init
    private let lock = NSLock() // guards mismatched
    private var mismatched = false // the last refused certificate was not the pinned one

    /// A session for one the server; [readTimeout] is above the longest sync wait (25 s).
    public init(pin: Data, proxy: Bool = false, readTimeout: TimeInterval = 40) {
        self.pin = pin
        self.proxy = proxy
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = readTimeout
        config.timeoutIntervalForResource = max(readTimeout, 300) // large uploads
        config.waitsForConnectivity = false
        config.urlCache = nil
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }

    /// Send one request through the session.
    public func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let e as URLError where e.code == .cancelled && lock.withLock({ mismatched }) {
            throw NetError("This is not the agent you paired with (certificate differs).")
        }
        guard let http = response as? HTTPURLResponse else { throw NetError("Not an HTTP answer.") }
        var headers: [String: String] = [:]
        for (k, v) in http.allHeaderFields { headers[String(describing: k)] = String(describing: v) }
        return (http.statusCode, headers, data)
    }

    /// Accept the server only when its certificate is the pinned one; through a proxy, let the system check it.
    public func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let decision = trustDecision(trust, pin: pin, proxy: proxy)
        lock.withLock { mismatched = decision == .refuse }
        switch decision {
        case .accept: completionHandler(.useCredential, URLCredential(trust: trust))
        case .refuse: completionHandler(.cancelAuthenticationChallenge, nil) // not the agent this device paired with
        case .systemCheck: completionHandler(.performDefaultHandling, nil)
        }
    }

    /// End the session (its server was forgotten or moved).
    public func close() { session.invalidateAndCancel() }
}
