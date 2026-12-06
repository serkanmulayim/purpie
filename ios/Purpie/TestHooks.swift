import Foundation
import PurpieKit

/// Switches the UI tests set through the launch environment, standing in for hardware the Simulator lacks. Debug
/// builds only: a release build has none of them.
enum TestHooks {
    #if DEBUG
    private static let env = ProcessInfo.processInfo.environment // the launch environment

    /// Start from nothing: no paired Hermes, settings, cached chats, files or keys (PURPIE_UITEST_RESET=1).
    static func resetIfAsked() {
        guard env["PURPIE_UITEST_RESET"] == "1" else { return }
        if let id = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: id) }
        Keychain.deleteAll()
        let fm = FileManager.default
        let support = AppFolders.support
        for name in ["chat-cache.db", "chat-cache.db-wal", "chat-cache.db-shm", "file-cache"] {
            try? fm.removeItem(at: support.appendingPathComponent(name))
        }
    }

    /// What the QR scanner reads instead of using the camera (PURPIE_UITEST_QR=<pairing text>).
    static var scannedCode: String? { env["PURPIE_UITEST_QR"] }

    /// A file to attach instead of opening the Files picker (PURPIE_UITEST_ATTACH=<name>): a small text file.
    static var attachment: URL? {
        guard let name = env["PURPIE_UITEST_ATTACH"] else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        try? Data("Purpie test file: end-to-end encrypted both ways.\n".utf8).write(to: url)
        return url
    }

    /// Act as a system older than iOS 26: pair with P-256 and say so (PURPIE_UITEST_OLD_SYSTEM=1).
    static var oldSystem: Bool { env["PURPIE_UITEST_OLD_SYSTEM"] == "1" }

    /// What the app lock's unlock gives instead of showing the system dialog (PURPIE_UITEST_AUTH=1 passes, 0 fails).
    static var authResult: Bool? { env["PURPIE_UITEST_AUTH"].map { $0 == "1" } }
    #else
    /// Release builds: nothing to reset.
    static func resetIfAsked() {}
    /// Release builds: the camera is used.
    static var scannedCode: String? { nil }
    /// Release builds: the Files picker is used.
    static var attachment: URL? { nil }
    /// Release builds: the real system version decides.
    static var oldSystem: Bool { false }
    /// Release builds: the system dialog is shown.
    static var authResult: Bool? { nil }
    #endif
}

/// Where the app keeps its files (the chat cache and downloaded files).
enum AppFolders {
    /// iPhone and iPad: the app's own Application Support folder. The Mac app is not in a sandbox, so that folder is
    /// the one every Mac app shares: there it is a folder named after the app's id inside it.
    static let support: URL = {
        let fm = FileManager.default
        let shared = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        guard Platform.isMac, let id = Bundle.main.bundleIdentifier else { return shared }
        let own = shared.appendingPathComponent(id)
        if !fm.fileExists(atPath: own.path) {
            try? fm.createDirectory(at: own, withIntermediateDirectories: true)
            // The first Mac builds kept their files in the shared folder itself: the app with the real id takes them over.
            if id == "app.purpie" {
                for name in ["chat-cache.db", "chat-cache.db-wal", "chat-cache.db-shm", "file-cache"] {
                    try? fm.moveItem(at: shared.appendingPathComponent(name), to: own.appendingPathComponent(name))
                }
            }
        }
        return own
    }()
}
