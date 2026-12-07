import PurpieKit
import SwiftUI

/// Screen with a back button, a title and scrollable content.
struct Page<Content: View>: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    let title: String // bar title
    var onBack: (() -> Void)? // back action, if any
    @ViewBuilder var content: () -> Content // the page

    var body: some View {
        VStack(spacing: 0) {
            TopBar(onBack: onBack) { Text(title).font(.headline).lineLimit(1) }
            if model.busy { ProgressView().progressViewStyle(.linear).tint(c.accent) }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) { content() }.foregroundStyle(c.text).padding(.bottom, 32)
                    .frame(maxWidth: 900).frame(maxWidth: .infinity) // readable lines on a wide iPad
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }
}

/// A text field in the palette's colors, with a small label above it.
struct Field: View {
    @Environment(\.chat) private var c // colors
    let label: String // what to enter
    @Binding var text: String // the value
    var secure = false // hide the typing (passphrase)
    var keyboard: UIKeyboardType = .default // keyboard kind
    var lines = 1 // more than 1: grows up to this many lines

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(c.secondary)
            Group {
                if secure { SecureField("", text: $text) }
                else if lines > 1 { TextField("", text: $text, axis: .vertical).lineLimit(2...lines) }
                else { TextField("", text: $text) }
            }
            .keyboardType(keyboard).textInputAutocapitalization(.never).autocorrectionDisabled()
            .accessibilityIdentifier(label)
            .padding(10).background(RoundedRectangle(cornerRadius: 10).strokeBorder(c.divider.opacity(2)))
        }
        .padding(.horizontal, 16).padding(.vertical, 6)
    }
}

/// Host (Tailscale name or IP) and port fields.
struct AddressFields: View {
    @Binding var host: String // host name or IP
    @Binding var port: String // port number

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            Field(label: "Host name or IP", text: $host, keyboard: .URL)
            Field(label: "Port", text: Binding(get: { port }, set: { port = String($0.filter(\.isNumber).prefix(5)) }), keyboard: .numberPad)
                .frame(width: 120)
        }
    }
}

/// Result line of "Test connection" / "Save".
struct TestResult: View {
    @Environment(AppModel.self) private var model // app state

    var body: some View {
        if let text = model.connectionTest {
            Text(text).font(.subheadline).padding(.horizontal, 16).padding(.vertical, 8).accessibilityIdentifier("connectionTest")
        }
    }
}

/// What differs between the iPhone and iPad app and the same app built for the Mac (Mac Catalyst).
enum Platform {
    /// This build is the Mac app: pairing is by pasted text only, and the message bar has no camera button.
    static var isMac: Bool {
        #if targetEnvironment(macCatalyst)
        true
        #else
        false
        #endif
    }
}

/// Pair an agent: scan the QR from `hermes sealish pair` (or paste its text); the address is usually inside.
struct AddServerScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    let repairId: String? // pairing an existing entry again
    @State private var pairing = "" // QR content or pasted text
    @State private var host = "" // optional address override
    @State private var port = String(Address.defaultPort) // port of the override
    @State private var name = "" // name in this app
    @State private var passphrase = "" // only when the agent has a pairing passphrase
    @State private var scanning = false // the QR scanner is open

    var body: some View {
        let repairing = model.servers.first { $0.id == repairId }
        let parsed = Result { try SsmpCrypto.parsePairing(pairing) }
        Page(title: repairing.map { "Pair \($0.name) again" } ?? "Add an agent",
             onBack: model.servers.isEmpty ? nil : { model.back() }) {
            SectionTitle(text: "1 · On the agent's machine")
            Note(text: "Set up the agent, then show a pairing QR. One QR pairs this device with every profile of that agent.")
            Text("Hermes (Sealish plugin):\nhermes plugins install serkanmulayim/sealish\nhermes sealish setup\n" +
                 "hermes gateway restart\nhermes sealish pair\n\nSealwing:\nsealwing setup\nsealwing run\nsealwing pair")
                .font(.footnote.monospaced()).textSelection(.enabled).padding(.horizontal, 16).padding(.vertical, 4)
            SectionTitle(text: "2 · Name in this app (optional)")
            Field(label: "e.g. Home (default: the address)", text: $name)
            SectionTitle(text: "3 · Passphrase (only if your agent has one)")
            Field(label: "Pairing passphrase", text: $passphrase, secure: true)
            // The Mac app has no scanning: the pairing text is copied from the terminal and pasted (section 4 there).
            if !Platform.isMac {
                SectionTitle(text: "4 · Scan the QR code")
                Note(text: "Point the camera at the QR from `hermes sealish pair`. The address, code and keys are inside: this " +
                     "device pairs as soon as the scan succeeds.")
                Button("Scan QR code") { scanning = true }.buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
                    .accessibilityIdentifier("scanQR")
                    .padding(.horizontal, 16).padding(.vertical, 8)
            }
            SectionTitle(text: Platform.isMac ? "4 · Paste the pairing text" : "5 · Or enter it by hand")
            Note(text: "Paste the text printed under the QR (ssmp1.…). Leave the address empty: it is inside the code (for " +
                 "example your agent's Tailscale name). Fill it in only when the code has none, or when this device reaches " +
                 "the agent at another address, such as 127.0.0.1 through an SSH tunnel.")
            Field(label: "Pairing text (ssmp1.…)", text: Binding(get: { pairing },
                                                                  set: { pairing = $0.trimmingCharacters(in: .whitespacesAndNewlines) }), lines: 4)
            if !pairing.isEmpty {
                switch parsed {
                case let .success(p):
                    Note(text: (p.address.isEmpty ? "✓ Code \(p.code). It has no address: enter it below."
                                : "✓ Code \(p.code) for \(p.address)") + (p.salt != nil ? " Needs the passphrase (section 3)." : "")
                         + (p.proxy ? HttpsCheck.pairingNote : "")
                         // the server pairs in post-quantum mode with devices that support it: say which way this one will pair.
                         + (p.pqFingerprint == nil ? "" : PqNotice.pairingNote(deviceSupports: AppModel.pqSupported)))
                case let .failure(e):
                    Note(text: "✗ \((e as? LocalizedError)?.errorDescription ?? "\(e)")")
                }
            }
            AddressFields(host: $host, port: $port)
            HStack(spacing: 12) {
                Button("Test connection") {
                    let p = try? parsed.get()
                    let proxy = p?.proxy ?? false
                    // The code's own address may name no port: a proxy answers on 443, not on the server's port.
                    model.testConnection(host.isEmpty ? (p?.address ?? "") : host, host.isEmpty ? Address.defaultPort(proxy: proxy) : port,
                                         pin: p?.tlsPin, salt: p?.salt, passphrase: passphrase, proxy: proxy)
                }
                .buttonStyle(OutlineButtonStyle()).accessibilityIdentifier("testConnection")
                Button("Pair") { model.pair(pairing, host: host, port: port, name: name, repairId: repairId, passphrase: passphrase) }
                    .buttonStyle(PrimaryButtonStyle()).disabled(model.busy || (try? parsed.get()) == nil)
                    .accessibilityIdentifier("pair")
            }
            .padding(.horizontal, 16).padding(.vertical, 6)
            TestResult()
            Note(text: "A code works once and for 5 minutes. Messages, chat names and files are encrypted between " +
                 "this device and the agent.")
        }
        .onAppear { if name.isEmpty { name = repairing?.name ?? "" } }
        .fullScreenCover(isPresented: $scanning) {
            QRScannerView { text in
                scanning = false
                scanned(text)
            } onCancel: { scanning = false }
        }
    }

    /// A QR was read: pair at once when everything is inside, otherwise say what is missing.
    private func scanned(_ text: String) {
        pairing = text
        guard let p = try? SsmpCrypto.parsePairing(text) else {
            model.showError("This QR is not an SSMP pairing code.")
            return
        }
        if p.address.isEmpty {
            model.showError("This code has no address: enter it in section 5.")
        } else if p.salt != nil, passphrase.trimmingCharacters(in: .whitespaces).isEmpty {
            model.showError("This agent has a pairing passphrase: enter it in section 3, then tap Pair.")
        } else {
            model.pair(text, host: "", port: port, name: name, repairId: repairId, passphrase: passphrase)
        }
    }
}

/// Where Purpie releases are published.
private let releasesURL = URL(string: "https://github.com/serkanmulayim/purpie/releases")!

/// App settings: paired agent deployments, colors, chats on this device, notifications and About. New user-facing
/// options belong here.
struct SettingsScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    @State private var kept: Int64 = 0 // bytes of downloaded files on this device

    var body: some View {
        let back: Screen = { if case let .settings(b) = model.screen { return b }; return .home }()
        Page(title: "Settings", onBack: { model.go(back) }) {
            SectionTitle(text: "Agents")
            PqNotices()
            if model.servers.isEmpty { Note(text: "No paired agent.") }
            ForEach(model.servers) { s in
                Button { model.go(.serverSettings(serverId: s.id, back: model.screen)) } label: {
                    HStack(spacing: 12) {
                        OnlineDot(online: s.online)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(s.name).foregroundStyle(c.text)
                            Text("\(s.url.replacingOccurrences(of: "https://", with: "")) · " +
                                 (s.profiles.isEmpty ? "no profiles" : s.profiles.map(\.name).joined(separator: ", ")))
                                .font(.footnote).foregroundStyle(c.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right").foregroundStyle(c.secondary)
                    }
                    .padding(.horizontal, 16).padding(.vertical, 10).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            Button("Add an agent") { model.go(.addServer()) }.padding(.horizontal, 16).padding(.vertical, 6)
            Separator().padding(.top, 8)

            SectionTitle(text: "Chat colors")
            ForEach(ChatPalette.allCases, id: \.self) { p in PaletteRow(palette: p, selected: model.palette == p) { model.setPalette(p) } }
            Separator().padding(.top, 8)

            SectionTitle(text: "Chats on this device")
            Note(text: "Purpie keeps the newest messages of each chat on this device, still encrypted as received, so chats open " +
                 "at once and can be read offline. Older messages load from the agent while you scroll up.")
            Note(text: "Messages kept per chat:")
            HStack(spacing: 8) {
                ForEach(Prefs.cacheLimits, id: \.self) { n in Chip(label: String(n), selected: model.cacheLimit == n) { model.setCacheLimit(n) } }
            }
            .padding(.horizontal, 16).padding(.vertical, 4)
            Note(text: "Keep downloaded files:")
            HStack(spacing: 8) {
                ForEach(KeepFiles.allCases, id: \.self) { k in Chip(label: k.label, selected: model.keepFiles == k) { model.setKeepFiles(k) } }
            }
            .padding(.horizontal, 16).padding(.vertical, 4)
            Note(text: "Files stay encrypted on this device, up to \(FileStore.maxBytes / (1024 * 1024)) MB in all (now " +
                 "\(sizeText(kept))), and are downloaded again when needed. To keep a copy elsewhere, long-press a file: Share or save…")
            Button("Clear cached chats and files") { model.clearCache() }.buttonStyle(OutlineButtonStyle()).disabled(model.busy)
                .padding(.horizontal, 16).padding(.vertical, 8)
            Note(text: "Deletes the chats and files stored on this device; they are fetched again from the agent.")
            TestResult()
            Separator().padding(.top, 8)

            SectionTitle(text: "App lock")
            NotifyRow(title: "Lock Purpie",
                      note: "Ask for Face ID, Touch ID or this device's passcode when Purpie opens. While it is on, " +
                        "Purpie's content is hidden in the app switcher.",
                      on: model.lock.on) { on in
                // Turning it on or off asks first: only the device's owner changes it.
                guard DeviceAuth.available else {
                    model.showError("Set a passcode on this device first (Settings → Face ID & Passcode).")
                    return
                }
                Task {
                    if await DeviceAuth.ask(on ? "Turn on the app lock" : "Turn off the app lock") {
                        var l = model.lock; l.on = on; model.setLock(l)
                    }
                }
            }
            .accessibilityIdentifier("app-lock")
            if model.lock.on {
                Note(text: "Ask again after Purpie was off the screen for:")
                HStack(spacing: 8) {
                    ForEach(LockAfter.allCases, id: \.self) { a in
                        Chip(label: a.label, selected: model.lock.after == a) { var l = model.lock; l.after = a; model.setLock(l) }
                            .accessibilityIdentifier("lock-after-\(a.rawValue)")
                            .accessibilityValue(model.lock.after == a ? "selected" : "")
                    }
                }
                .padding(.horizontal, 16).padding(.vertical, 4)
                Note(text: "Notifications still arrive while Purpie is locked; opening one asks for the unlock first.")
            }
            Separator().padding(.top, 8)

            SectionTitle(text: "Notifications")
            NotifyRow(title: "Check in the background",
                      note: "While Purpie is closed, iOS lets it check for news now and then (iOS decides when, usually " +
                        "every 15 minutes or more). Replies and approvals then arrive as notifications.",
                      on: model.notify.background) { var n = model.notify; n.background = $0; model.setNotify(n) }
            NotifyRow(title: "New replies", note: "Notify when the agent replies", on: model.notify.replies) {
                var n = model.notify; n.replies = $0; model.setNotify(n)
            }
            NotifyRow(title: "Approvals and questions", note: "Notify when the agent waits for your answer", on: model.notify.approvals) {
                var n = model.notify; n.approvals = $0; model.setNotify(n)
            }
            NotifyRow(title: "Notify through ntfy (experimental)",
                      note: "Shows \"You have messages in Purpie\" while Purpie is closed, at once. Needs the ntfy app and " +
                        "Tailscale on this device, and ntfy turned on in the agent (Hermes: hermes sealish ntfy on).",
                      on: model.notify.ntfy) { var n = model.notify; n.ntfy = $0; model.setNotify(n) }
                .accessibilityIdentifier("notify-ntfy")
            if model.notify.ntfy { NtfyDetails() }
            Separator().padding(.top, 8)

            SectionTitle(text: "About")
            Text("Version \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?") " +
                 "(build \(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"))")
                .padding(.horizontal, 16).padding(.vertical, 4)
            Link("All releases", destination: releasesURL).padding(.horizontal, 16).padding(.vertical, 4)
            Note(text: "Talks directly to your agent (Sealwing, or Hermes with the Sealish plugin) over SSMP, the Sealwing secure " +
                 "messaging protocol; there is no Purpie server.")
            Note(text: "Messages, chat names and files are encrypted between this device and the agent, inside HTTPS with " +
                 "the agent's own certificate (or a proxy's public one, when the agent is set up that way). " +
                 SealingKey.settingsLine)
            Note(text: "Without background checks, Purpie syncs only while it is open.")
        }
        .task { kept = await model.keptFilesSize() }
    }
}

/// One server: change how it is reached, see this device, or forget it.
struct ServerSettingsScreen: View {
    @Environment(AppModel.self) private var model // app state
    let serverId: String // the server
    @State private var host = "" // its host
    @State private var port = "" // its port
    @State private var confirmForget = false // the forget dialog is open

    var body: some View {
        if let server = model.servers.first(where: { $0.id == serverId }) {
            let back: Screen = { if case let .serverSettings(_, b) = model.screen { return b }; return .home }()
            Page(title: server.name, onBack: { model.go(back) }) {
                SectionTitle(text: "Address")
                AddressFields(host: $host, port: $port)
                HStack(spacing: 12) {
                    Button("Test connection") { model.testConnection(host, port, pin: model.pinOf(serverId), proxy: model.proxyOf(serverId)) }.buttonStyle(OutlineButtonStyle())
                    Button("Save") { model.saveServerConnection(serverId, host: host, port: port) }.buttonStyle(PrimaryButtonStyle())
                        .disabled(model.busy)
                }
                .padding(.horizontal, 16).padding(.vertical, 6)
                TestResult()
                Separator().padding(.top, 16)
                SectionTitle(text: "This device")
                Note(text: server.online ? "Online." : (server.problem ?? "Connecting…"))
                Note(text: server.httpsLine)
                Note(text: server.postQuantumLine(supported: AppModel.pqSupported))
                Note(text: "Profiles: " + (server.profiles.isEmpty ? "none served" : server.profiles.map { "\($0.name) (\($0.id))" }
                    .joined(separator: ", ")) + ". A profile appears here once the agent serves it.")
                Note(text: "To lock this device out from the agent's side (Hermes): `hermes sealish devices`, then `hermes sealish revoke <id>`.")
                HStack(spacing: 12) {
                    Button("Pair again") { model.go(.addServer(repairId: serverId)) }.buttonStyle(OutlineButtonStyle())
                    Button("Forget this agent") { confirmForget = true }.buttonStyle(OutlineButtonStyle(danger: true))
                }
                .padding(.horizontal, 16).padding(.vertical, 8)
            }
            .onAppear { (host, port) = Address.parts(server.url) }
            .alert("Forget \(server.name)?", isPresented: $confirmForget) {
                Button("Forget", role: .destructive) { model.forgetServer(serverId) }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Removes it and all its profiles from this device, with unsent messages, and revokes this device on the agent when it can be reached. Chats stay on the agent's machine.")
            }
        }
    }
}

/// Per the agent: this device's ntfy server and topic with copy buttons, how to subscribe, and a test. iOS has no link
/// that makes the ntfy app subscribe, so the values are copied into it by hand.
struct NtfyDetails: View {
    @Environment(AppModel.self) private var model // app state

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let rows = model.ntfy {
                if rows.isEmpty {
                    Note(text: "No reachable agent sends ntfy notifications. With Hermes, on the agent's machine: hermes sealish ntfy on, " +
                         "then hermes gateway restart.")
                }
                ForEach(rows) { row in
                    let sub = row.subscription
                    PlainNote(text: "\(row.server): in the ntfy app tap +, turn on \"Use another server\", and enter")
                    CopyRow(label: "Server", value: sub.url)
                    CopyRow(label: "Topic", value: sub.topic)
                    Button("Send a test notification") { Task { await model.testNtfy(row.id) } }
                        .buttonStyle(OutlineButtonStyle()).padding(.horizontal, 16).padding(.vertical, 4)
                    if let test = row.test { PlainNote(text: "\(row.server): \(test)") }
                }
                if !rows.isEmpty {
                    Note(text: "The topic belongs to this device only. Turning this off makes the agent forget it.")
                }
            } else {
                Note(text: "Asking the agent for this device's ntfy topic…")
            }
        }
        .task(id: model.servers.map { s in "\(s.id):\(s.ntfy)" }) { await model.loadNtfy() }
    }
}

/// One value to type into another app, shown as plain text, with a button that copies it.
struct CopyRow: View {
    @Environment(AppModel.self) private var model // app state (the "Copied" notice)
    @Environment(\.chat) private var c // colors
    let label: String // what the value is
    let value: String // the value

    var body: some View {
        HStack(spacing: 8) {
            Text(verbatim: "\(label): \(value)").font(.footnote).foregroundStyle(c.secondary).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Copy \(label.lowercased())") {
                UIPasteboard.general.string = value
                model.showToast("Copied")
            }
            .font(.footnote)
        }
        .padding(.horizontal, 16).padding(.vertical, 3)
    }
}

/// A note shown exactly as given: no Markdown and no links, for values that come from an agent.
struct PlainNote: View {
    @Environment(\.chat) private var c // colors
    let text: String // the note

    var body: some View {
        Text(verbatim: text).font(.footnote).foregroundStyle(c.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 3)
    }
}

/// One notification choice with a switch.
struct NotifyRow: View {
    @Environment(\.chat) private var c // colors
    let title: String // the choice
    let note: String // what it does
    let on: Bool // current value
    let change: (Bool) -> Void // new value

    var body: some View {
        Toggle(isOn: Binding(get: { on }, set: change)) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                Text(note).font(.footnote).foregroundStyle(c.secondary)
            }
        }
        .tint(c.accent).padding(.horizontal, 16).padding(.vertical, 8)
    }
}

/// One color design: a mini preview (background, your bubble, the agent's bubble) and its name.
struct PaletteRow: View {
    @Environment(\.chat) private var c // colors of the current palette
    let palette: ChatPalette // the design shown
    let selected: Bool // chosen now
    let pick: () -> Void // choose it

    var body: some View {
        let p = palette.colors
        Button(action: pick) {
            HStack(spacing: 12) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle").foregroundStyle(c.accent).font(.title3)
                VStack(spacing: 4) {
                    RoundedRectangle(cornerRadius: 8).fill(p.agent).frame(width: 56, height: 16).frame(maxWidth: .infinity, alignment: .leading)
                    RoundedRectangle(cornerRadius: 8).fill(p.user).frame(width: 48, height: 16).frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(6).frame(width: 96, height: 52).background(RoundedRectangle(cornerRadius: 12).fill(p.background))
                VStack(alignment: .leading, spacing: 2) {
                    Text(palette.label).foregroundStyle(c.text)
                    Text(palette.note).font(.footnote).foregroundStyle(c.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 16).padding(.vertical, 8).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("palette-\(palette.rawValue)")
        .accessibilityValue(selected ? "selected" : "")
    }
}
