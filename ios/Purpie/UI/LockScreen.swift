import LocalAuthentication
import PurpieKit
import SwiftUI

/// Asks the person to prove who they are with Face ID, Touch ID or the device passcode.
@MainActor
enum DeviceAuth {
    private static var asking = false // one system dialog at a time

    /// Whether this device has a passcode to ask for.
    static var available: Bool {
        TestHooks.authResult != nil || LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    /// Show the system's dialog with [reason]; true when the person passed, false when they did not or closed it.
    static func ask(_ reason: String) async -> Bool {
        if let result = TestHooks.authResult { return result } // a UI test: no system dialog
        guard !asking else { return false }
        asking = true
        defer { asking = false }
        return (try? await LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }
}

/// Shown in place of every screen while the app lock is closed: asks once by itself, and again with the button.
struct LockScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    @Environment(\.scenePhase) private var phase // on screen or not
    @State private var asked = false // the dialog was shown by itself once for this lock

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(c.accent)
            Text("Purpie is locked").font(.headline).foregroundStyle(c.text)
            Button("Unlock") { unlock() }.buttonStyle(.borderedProminent).accessibilityIdentifier("unlock")
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(c.background.ignoresSafeArea())
        // Ask by itself only once the app is in front; the dialog itself makes the app inactive and active again,
        // so a closed dialog is not shown a second time.
        .onChange(of: phase, initial: true) { _, now in
            if now == .active, !asked { asked = true; unlock() }
        }
    }

    /// Ask, and open the app when the person passed.
    private func unlock() {
        Task { if await DeviceAuth.ask("Unlock Purpie") { model.unlock() } }
    }
}

/// Covers the app while it is not in front and the app lock is on, so the app switcher shows no content.
struct LockCover: View {
    @Environment(\.chat) private var c // colors

    var body: some View {
        ZStack {
            c.background.ignoresSafeArea()
            Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(c.accent)
        }
    }
}
