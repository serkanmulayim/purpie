import Foundation
import Security

/// True when [trust]'s leaf certificate has the SHA-256 [pin] (of its DER bytes).
public func certificateMatches(_ trust: SecTrust, pin: Data) -> Bool {
    guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else { return false }
    return IzmirCrypto.sha256(SecCertificateCopyData(leaf) as Data) == pin
}

/// HTTPS that trusts exactly one certificate: the one whose SHA-256 is the pin from the pairing QR. Izmir's certificate
/// is self-signed, so no certificate authority and no host name are checked; the pin already proves the server.
public final class PinnedSession: NSObject, Transport, URLSessionDelegate, @unchecked Sendable {
    private let pin: Data // SHA-256 of Izmir's certificate
    private var session: URLSession! // set once in init
    private let lock = NSLock() // guards mismatched
    private var mismatched = false // the last refused certificate was not the pinned one

    /// A session for one Izmir; [readTimeout] is above the longest sync wait (25 s).
    public init(pin: Data, readTimeout: TimeInterval = 40) {
        self.pin = pin
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = readTimeout
        config.timeoutIntervalForResource = max(readTimeout, 300) // large uploads
        config.waitsForConnectivity = false
        config.urlCache = nil
        session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }

    /// Send one request through the pinned session.
    public func send(_ request: URLRequest) async throws -> (Int, [String: String], Data) {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let e as URLError where e.code == .cancelled && lock.withLock({ mismatched }) {
            throw NetError("This is not the Izmir you paired with (certificate differs).")
        }
        guard let http = response as? HTTPURLResponse else { throw NetError("Not an HTTP answer.") }
        var headers: [String: String] = [:]
        for (k, v) in http.allHeaderFields { headers[String(describing: k)] = String(describing: v) }
        return (http.statusCode, headers, data)
    }

    /// Accept the server only when its certificate is the pinned one.
    public func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let ok = certificateMatches(trust, pin: pin)
        lock.withLock { mismatched = !ok }
        if ok {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil) // not the Izmir this device paired with
        }
    }

    /// End the session (its server was forgotten or moved).
    public func close() { session.invalidateAndCancel() }
}
