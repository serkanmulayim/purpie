import PurpieKit
import QuickLook
import SwiftUI
import UserNotifications

/// The app: one window showing [RootView], background refresh, and notification taps.
@main
struct PurpieApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate // notification taps
    @State private var model: AppModel // app logic and state
    @Environment(\.scenePhase) private var phase // on screen or not

    /// Start the app (UI tests may ask for a clean start first).
    init() {
        TestHooks.resetIfAsked()
        _model = State(initialValue: AppModel())
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .onAppear { delegate.model = model }
                .onChange(of: phase, initial: true) { _, now in
                    model.setForeground(now == .active)
                    if now == .background { model.appHidden() } // the app lock's time away starts
                }
                // A tap on an ntfy notification opens purpie://open: iOS brings the app to the front. Nothing of
                // a link is read, so no link (from the ntfy app or any other app) leads anywhere inside the app.
                .onOpenURL { _ in }
        }
        .backgroundTask(.appRefresh(Notifier.refreshTask)) { await Notifier.backgroundCheck() }
    }
}

/// Opens the chat of a tapped notification; notifications are not shown while the app is on screen.
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor weak var model: AppModel? // set when the window appears

    /// Become the notification delegate.
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    /// A notification was tapped: open its chat.
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let s = info["server"] as? String, let p = info["profile"] as? String, let c = info["conversation"] as? String else { return }
        await MainActor.run { model?.openChat(s, p, c) }
    }

    /// While the app is open, the chat itself shows what arrived.
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions { [] }
}

/// A window above everything the app shows (sheets and full-screen views included). It hides the content while the
/// app is not in front and the app lock is on.
@MainActor
final class PrivacyCover {
    static let shared = PrivacyCover() // the one cover of the app
    private var window: UIWindow? // the cover's window while it is shown

    /// Show the cover with [content], or take it away.
    func set<V: View>(_ shown: Bool, content: () -> V) {
        guard shown else {
            window?.isHidden = true
            window = nil
            return
        }
        guard window == nil,
              let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first else { return }
        let cover = UIWindow(windowScene: scene)
        cover.windowLevel = .alert + 1 // above sheets, full-screen views and alerts
        cover.rootViewController = UIHostingController(rootView: content())
        cover.isUserInteractionEnabled = false
        cover.isHidden = false
        window = cover
    }
}

/// Root: picks the screen from state, and shows errors, the notice banner and short confirmations.
struct RootView: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.scenePhase) private var phase // on screen or not

    var body: some View {
        @Bindable var m = model
        let c = model.palette.colors
        ZStack(alignment: .top) {
            c.background.ignoresSafeArea()
            if !model.loaded {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if model.locked {
                LockScreen() // nothing else is drawn, also no notice or error
            } else {
                screen
            }
            if let text = model.notice, !model.locked {
                if case .chat = model.screen {
                    // Inside a chat the status lines show it instead.
                    Color.clear.frame(width: 0, height: 0).task(id: text) { model.dismissNotice() }
                } else {
                    NoticeBanner(text: text) { model.dismissNotice() }
                        .task(id: text) { // closes by itself; a new notice starts the time again
                            try? await Task.sleep(for: .seconds(noticeShownSeconds))
                            if model.notice == text { model.dismissNotice() }
                        }
                }
            }
            if let toast = model.toast, !model.locked {
                Text(toast).font(.subheadline).multilineTextAlignment(.center).padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Capsule().fill(.regularMaterial)).frame(maxHeight: .infinity, alignment: .bottom)
                    .padding(.horizontal, 24).padding(.bottom, 90).transition(.opacity)
            }
            if model.lock.on, phase != .active { LockCover() } // no content in the app switcher
        }
        // The same cover in a window above everything: a sheet or a full-screen view is drawn above this view, so
        // the cover in it alone would leave an open sheet's content in the app switcher's picture.
        .onChange(of: model.lock.on && phase != .active, initial: true) { _, covered in
            PrivacyCover.shared.set(covered) { LockCover().environment(\.chat, c) }
        }
        .environment(\.chat, c)
        .tint(c.accent)
        .preferredColorScheme(c.dark ? .dark : .light)
        .alert("Something went wrong", isPresented: Binding(get: { model.error != nil && !model.locked }, set: { if !$0 { model.dismissError() } })) {
            Button("OK") { model.dismissError() }
        } message: { Text(model.error ?? "") }
        .sheet(item: Binding(get: { model.shareURL.map(IdentifiedURL.init) }, set: { m.shareURL = $0?.url })) { item in
            ShareSheet(url: item.url)
        }
        .quickLookPreview($m.previewURL)
        .gesture(DragGesture(minimumDistance: 30).onEnded { g in // swipe right from the left edge: back
            if !Platform.isMac, !model.locked, g.startLocation.x < 30, g.translation.width > 80, abs(g.translation.height) < 60 { model.back() }
        })
    }

    /// The current screen.
    @ViewBuilder private var screen: some View {
        switch model.screen {
        // The Mac window shows the three levels at once: the agent, profiles and chats on the left, the chat on the right.
        case .home where Platform.isMac, .conversations where Platform.isMac, .chat where Platform.isMac: MacWindow()
        case .home: HomeScreen()
        case let .addServer(repairId): AddServerScreen(repairId: repairId)
        case let .conversations(s, p): ConversationsScreen(serverId: s, profile: p)
        case let .chat(s, p, c): ChatScreen(serverId: s, profile: p, conversationId: c).id(c)
        case .settings: SettingsScreen()
        case let .serverSettings(s, _): ServerSettingsScreen(serverId: s).id(s)
        }
    }
}

/// How long a notice banner stays before closing by itself (seconds).
let noticeShownSeconds = 4.0

/// A URL that sheets can present.
struct IdentifiedURL: Identifiable {
    let url: URL // the file
    var id: String { url.path }
}

/// The system share sheet for one file: Save to Files, AirDrop, other apps.
struct ShareSheet: UIViewControllerRepresentable {
    let url: URL // the plain temporary copy

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

/// A passing notice from the agent (e.g. it is restarting) at the top of the screen, with a close button.
struct NoticeBanner: View {
    let text: String // the notice
    let onClose: () -> Void // close it

    var body: some View {
        HStack {
            Text(text).font(.subheadline)
            Spacer(minLength: 4)
            Button(action: onClose) { Image(systemName: "xmark").padding(6) }.accessibilityLabel("Close")
        }
        .padding(.leading, 14).padding(.trailing, 4).padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 14).fill(.thickMaterial).shadow(radius: 6))
        .padding(.horizontal, 12).padding(.top, 8)
    }
}
