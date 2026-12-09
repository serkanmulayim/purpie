import PurpieKit
import SwiftUI

/// Home: the selected the agent's profiles; tap one for its chats, long-press one to rename or remove it.
struct HomeScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    @State private var renaming: ProfileUi? // profile whose rename dialog is open
    @State private var newName = "" // typed name
    @State private var removing: ProfileUi? // profile whose remove dialog is open

    var body: some View {
        let selected = model.servers.first { $0.id == model.selectedServerId } ?? model.servers.first
        VStack(spacing: 0) {
            TopBar(title: { AgentPicker(selected: selected) }, actions: {
                Button { model.go(.settings(back: .home)) } label: { Image(systemName: "gearshape").font(.title3).frame(width: 40, height: 40) }
                    .accessibilityLabel("Settings").accessibilityIdentifier("settings")
            })
            if model.busy { ProgressView().progressViewStyle(.linear).tint(c.accent) }
            PqNotices()
            if let s = selected {
                if s.unauthorized {
                    PairAgain(server: s)
                } else if s.online && s.profiles.isEmpty {
                    ConfigureProfiles(server: s)
                } else {
                    profiles(s)
                }
            }
            Spacer(minLength: 0)
        }
    }

    /// The profile list of [s], with its reachability.
    @ViewBuilder private func profiles(_ s: ServerUi) -> some View {
        if !s.online {
            Text(s.problem ?? "Connecting…").font(.footnote).foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 8)
        } else if let notice = s.notice {
            Text("⚠ \(notice)").font(.footnote).foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 8)
        }
        SectionTitle(text: "Profiles")
        ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(s.profiles) { p in
                    Button { model.go(.conversations(serverId: s.id, profile: p.id)) } label: {
                        HStack(spacing: 14) {
                            Avatar(name: p.name)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(p.name).font(.headline).foregroundStyle(c.text)
                                let n = model.chats[chatKey(s.id, p.id)]?.conversations.count ?? 0
                                Text(p.online ? "\(n) chat\(n == 1 ? "" : "s")" : (p.problem ?? "Connecting…"))
                                    .font(.footnote).foregroundStyle(c.secondary).lineLimit(2)
                            }
                            Spacer()
                            UnreadBadge(count: model.unreadTotal(s.id, p.id))
                            OnlineDot(online: p.online)
                        }
                        .padding(.horizontal, 16).padding(.vertical, 14).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).accessibilityIdentifier("profile-\(p.id)")
                    .contextMenu {
                        Button { newName = p.name; renaming = p } label: { Label("Rename", systemImage: "pencil") }
                        Button(role: .destructive) { removing = p } label: { Label("Remove from the app", systemImage: "trash") }
                    }
                    Separator().padding(.leading, 70)
                }
            }
        }
        .modifier(ProfileDialogs(serverId: s.id, renaming: $renaming, removing: $removing, newName: $newName))
    }
}

/// The rename and remove dialogs of a profile (Home's list and the Mac sidebar's profile row use them).
struct ProfileDialogs: ViewModifier {
    @Environment(AppModel.self) private var model // app state
    let serverId: String // the agent
    @Binding var renaming: ProfileUi? // profile whose rename dialog is open
    @Binding var removing: ProfileUi? // profile whose remove dialog is open
    @Binding var newName: String // typed name

    func body(content: Content) -> some View {
        content
            .alert("Rename profile", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
                TextField("Name, e.g. Work", text: $newName).autocorrectionDisabled() // no spell checking of what is typed
                Button("Save") {
                    if let p = renaming { model.renameProfile(serverId, p.id, String(newName.prefix(40))) }
                    renaming = nil
                }
                Button("Cancel", role: .cancel) { renaming = nil }
            } message: {
                Text("Saved on the agent's machine: every paired device shows the new name within a minute.")
            }
            .alert("Remove \(removing?.name ?? "") from the app?",
                   isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
                Button("Remove", role: .destructive) {
                    if let p = removing { model.removeProfile(serverId, p.id) }
                    removing = nil
                }
                Button("Cancel", role: .cancel) { removing = nil }
            } message: {
                let setup = removing?.id == "default" ? "hermes sealish setup" : "hermes -p \(removing?.id ?? "") sealish setup"
                Text("The agent stops serving this profile to every paired device, now and after restarts. Its chats stay on the " +
                     "agent's machine. To bring it back with Hermes, run there:\n\n\(setup)\nhermes gateway restart")
            }
    }
}

/// One closable notice per the agent whose pairing could use post-quantum cryptography now (AppModel.pqNotices), with
/// a button that opens the pair-again screen. Shown on Home and in Settings; it never blocks anything.
struct PqNotices: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors

    var body: some View {
        ForEach(model.pqNotices) { s in
            VStack(alignment: .leading, spacing: 4) {
                // The name tells the notices apart when several agents are paired.
                Text((model.servers.count > 1 ? "\(s.name): " : "") + PqNotice.text)
                    .font(.subheadline).foregroundStyle(c.text).frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("pq-notice")
                HStack(spacing: 20) {
                    Spacer()
                    Button("Close") { model.closePqNotice(s.id) }.accessibilityIdentifier("pq-notice-close")
                    Button("Pair again") { model.go(.addServer(repairId: s.id)) }.accessibilityIdentifier("pq-notice-pair")
                }
                .font(.subheadline.weight(.semibold)).tint(c.accent)
            }
            .padding(12)
            .background(c.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 16))
            .padding(.horizontal, 12).padding(.vertical, 6)
        }
    }
}

/// Top-bar title that opens a menu of paired agent deployments (and "Add an agent").
struct AgentPicker: View {
    @Environment(AppModel.self) private var model // app state
    let selected: ServerUi? // shown now

    var body: some View {
        Menu {
            ForEach(model.servers) { s in
                Button { model.selectServer(s.id) } label: {
                    Label("\(s.name) — \(s.url.replacingOccurrences(of: "https://", with: ""))",
                          systemImage: s.id == selected?.id ? "checkmark" : (s.online ? "circle.fill" : "circle"))
                }
            }
            Divider()
            Button { model.go(.addServer()) } label: { Label("Add an agent", systemImage: "plus") }
        } label: {
            HStack(spacing: 8) {
                OnlineDot(online: selected?.online == true)
                Text(selected?.name ?? "Purpie").font(.headline).lineLimit(1)
                Image(systemName: "chevron.down").font(.caption.bold())
            }
            .foregroundStyle(.white)
            .padding(.horizontal, 8).padding(.vertical, 4)
        }
        .accessibilityLabel("Choose agent")
    }
}

/// Round initial for a profile.
struct Avatar: View {
    @Environment(\.chat) private var c // colors
    let name: String // profile name

    var body: some View {
        let initial = name.trimmingCharacters(in: .whitespaces).prefix(1).uppercased()
        Text(initial.isEmpty ? "H" : initial).font(.headline).foregroundStyle(c.onAccentContainer)
            .frame(width: 40, height: 40).background(Circle().fill(c.accentContainer))
    }
}

/// Shown when the agent has no profile with the server enabled: what to run on the agent's machine.
struct ConfigureProfiles: View {
    @Environment(\.chat) private var c // colors
    let server: ServerUi // the reachable the agent

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Configure the agent for profiles").font(.title2.weight(.semibold))
                Text("\(server.name) is reachable, but no profile serves the app yet. With Hermes, enable Sealish on the agent's " +
                     "machine for each profile you want to chat with (they share one port), then restart the gateway:")
                Text("hermes -p <profile> sealish setup\nhermes gateway restart\nhermes -p <profile> sealish status")
                    .font(.footnote.monospaced()).textSelection(.enabled).padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12).fill(c.accentContainer.opacity(0.6)))
                Text("A profile without its own copy of the plugin needs it first: install the plugin for that profile and run " +
                     "`hermes -p <profile> plugins enable sealish`. Profiles appear here within a minute.")
                    .font(.footnote).foregroundStyle(c.secondary)
            }
            .foregroundStyle(c.text).padding(24)
        }
    }
}

/// Shown when the agent refused this device (revoked, or paired before a reset).
struct PairAgain: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    let server: ServerUi // the refusing the agent

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Pair again").font(.title2.weight(.semibold))
            Text("\(server.name) no longer accepts this device (it was revoked, or paired with an older version). Create a new " +
                 "code on the agent's machine (`hermes sealish pair` or `sealwing pair`) and pair again.")
            Button("Pair again") { model.go(.addServer(repairId: server.id)) }.buttonStyle(PrimaryButtonStyle())
        }
        .foregroundStyle(c.text).padding(24).frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Conversations of one profile; long-press one to rename or delete it.
struct ConversationsScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    let serverId: String // the agent
    let profile: String // the profile
    var sidebar = false // the Mac window's left column: no top bar, a search box, the open chat marked
    var selected: String? = nil // the chat open next to the sidebar
    @State private var search = "" // sidebar: only chats whose title contains this
    @State private var renaming: ConversationUi? // chat whose rename dialog is open
    @State private var newName = "" // typed name
    @State private var deleting: ConversationUi? // chat whose delete dialog is open

    var body: some View {
        let server = model.servers.first { $0.id == serverId }
        let prof = server?.profile(profile)
        let all = model.chats[chatKey(serverId, profile)]?.conversationList() ?? []
        let wanted = search.trimmingCharacters(in: .whitespaces)
        let list = wanted.isEmpty ? all : all.filter { $0.title.localizedCaseInsensitiveContains(wanted) }
        VStack(spacing: 0) {
            if sidebar {
                HStack(spacing: 8) {
                    TextField("Search chats", text: $search).textFieldStyle(.roundedBorder).autocorrectionDisabled().accessibilityIdentifier("searchChats")
                    Button { model.newConversation(serverId, profile) } label: {
                        Image(systemName: "square.and.pencil").font(.title3).frame(width: 36, height: 36)
                    }
                    .accessibilityLabel("New chat").accessibilityIdentifier("newChat")
                }
                .padding(.horizontal, 12).padding(.vertical, 8)
            } else {
                TopBar(onBack: { model.go(.home) }) {
                    BarTitle(title: prof?.name ?? profile, subtitle: server?.name, online: prof?.online == true)
                }
                if model.busy { ProgressView().progressViewStyle(.linear).tint(c.accent) }
            }
            if prof?.online == false, let problem = prof?.problem {
                Text(problem).font(.footnote).foregroundStyle(.red).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16).padding(.vertical, 8)
            }
            if all.isEmpty {
                Text(sidebar ? "No conversations yet. Start one with the pencil button." : "No conversations yet. Tap + to start one.")
                    .foregroundStyle(c.text).padding(sidebar ? 16 : 24).frame(maxWidth: .infinity, alignment: .leading)
            } else if list.isEmpty {
                Text("No chat with “\(wanted)” in its name.").font(.footnote).foregroundStyle(c.secondary).padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                Text(Platform.isMac ? "Right-click a chat to rename or delete it." : "Long-press a chat to rename or delete it.")
                    .font(.caption2).foregroundStyle(c.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 16).padding(.top, sidebar ? 0 : 8)
            }
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(list) { conv in row(conv) }
                }
            }
        }
        .overlay(alignment: .bottomTrailing) {
            if !sidebar { // the sidebar has its new-chat button next to the search box
            Button { model.newConversation(serverId, profile) } label: {
                Image(systemName: "plus").font(.title2.weight(.semibold)).foregroundStyle(c.onAccentContainer)
                    .frame(width: 56, height: 56).background(RoundedRectangle(cornerRadius: 16).fill(c.accentContainer).shadow(radius: 3))
            }
            .accessibilityLabel("New chat").accessibilityIdentifier("newChat").padding(20)
            }
        }
        .alert("Rename chat", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name, e.g. Home", text: $newName).autocorrectionDisabled() // no spell checking of what is typed
            Button("Save") {
                if let conv = renaming { model.renameConversation(serverId, profile, conv.id, String(newName.prefix(60))) }
                renaming = nil
            }
            Button("Cancel", role: .cancel) { renaming = nil }
        }
        .alert("Delete this chat?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })) {
            Button("Delete", role: .destructive) {
                if let conv = deleting { model.deleteConversation(serverId, profile, conv.id) }
                deleting = nil
            }
            Button("Cancel", role: .cancel) { deleting = nil }
        } message: {
            Text("“\(deleting?.title ?? "")” is deleted everywhere: its messages and files, the agent's own session history for it, " +
                 "and the copy on every paired device. This cannot be undone.")
        }
    }

    /// One chat row: title, time, unread count; long-press for rename and delete.
    private func row(_ conv: ConversationUi) -> some View {
        let unread = model.unread(serverId, profile, conv.id)
        return VStack(spacing: 0) {
            Button { model.go(.chat(serverId: serverId, profile: profile, conversationId: conv.id)) } label: {
                HStack {
                    Text(conv.title).font(.body.weight(unread > 0 ? .bold : .regular)).foregroundStyle(c.text).lineLimit(1)
                    Spacer(minLength: 12)
                    Text(whenText(conv.updated)).font(.caption).foregroundStyle(unread > 0 ? c.accent : c.secondary)
                    UnreadBadge(count: unread)
                }
                .padding(.horizontal, 16).padding(.vertical, 14).contentShape(Rectangle())
                .background(conv.id == selected ? c.accent.opacity(0.16) : Color.clear) // the chat open on the right
            }
            .buttonStyle(.plain).accessibilityIdentifier("chatRow")
            .contextMenu {
                Button { newName = conv.title; renaming = conv } label: { Label("Rename", systemImage: "pencil") }
                Button(role: .destructive) { deleting = conv } label: { Label("Delete", systemImage: "trash") }
            }
            Separator().padding(.horizontal, 16)
        }
    }
}
