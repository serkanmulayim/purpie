import PurpieKit
import SwiftUI

/// The Mac app's main window, as in desktop chat apps: on the left the paired Hermes (a menu), its profiles (one
/// row each, in a section that folds) and the chats of the chosen profile; on the right the open chat. The iPhone and iPad show these
/// three levels as three screens instead (Home, the chat list, the chat).
struct MacWindow: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    @State private var lastProfile: [String: String] = [:] // Hermes id → the profile last shown for it
    @State private var renaming: ProfileUi? // profile whose rename dialog is open
    @State private var removing: ProfileUi? // profile whose remove dialog is open
    @State private var newName = "" // typed name
    @AppStorage("macProfilesFolded") private var profilesFolded = false // the profile section shows the chosen one only
    private static let sidebarWidth: CGFloat = 330 // width of the left column

    var body: some View {
        // A chat opened from a notification can belong to another Hermes than the chosen one: show that one then.
        let server = model.servers.first { $0.id == shown.server ?? model.selectedServerId } ?? model.servers.first
        let profile = server.flatMap { s in s.profiles.first { $0.id == shown.profile ?? lastProfile[s.id] } ?? s.profiles.first }
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                TopBar(title: { HermesPicker(selected: server) }, actions: {
                    Button { model.go(.settings(back: model.screen)) } label: {
                        Image(systemName: "gearshape").font(.title3).frame(width: 40, height: 40)
                    }
                    .accessibilityLabel("Settings").accessibilityIdentifier("settings")
                })
                if model.busy { ProgressView().progressViewStyle(.linear).tint(c.accent) }
                if let s = server { sidebar(s, profile) }
                Spacer(minLength: 0)
            }
            .frame(width: Self.sidebarWidth)
            Rectangle().fill(c.divider).frame(width: 1)
            detail(server).frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onChange(of: model.screen, initial: true) {
            if let s = shown.server, let p = shown.profile { lastProfile[s] = p }
        }
    }

    /// The Hermes, profile and chat the current screen names (nil where it names none).
    private var shown: (server: String?, profile: String?, chat: String?) {
        switch model.screen {
        case let .conversations(s, p): return (s, p, nil)
        case let .chat(s, p, chat): return (s, p, chat)
        default: return (nil, nil, nil)
        }
    }

    /// Under the Hermes menu: why it is not reachable (if so), the profiles, and the chosen profile's chats.
    @ViewBuilder private func sidebar(_ s: ServerUi, _ profile: ProfileUi?) -> some View {
        if !s.online {
            Text(s.problem ?? "Connecting…").font(.footnote).foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 12).padding(.vertical, 8)
        } else if let notice = s.notice {
            Text("⚠ \(notice)").font(.footnote).foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 12).padding(.vertical, 8)
        }
        if !s.unauthorized, let profile {
            // One profile needs no choice: the section is left out.
            if s.profiles.count > 1 {
                Button { profilesFolded.toggle() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: profilesFolded ? "chevron.right" : "chevron.down").font(.caption2.bold())
                        Text("Profiles").font(.caption.weight(.semibold))
                        Spacer()
                    }
                    .foregroundStyle(c.secondary).padding(.horizontal, 12).padding(.top, 10).padding(.bottom, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel(profilesFolded ? "Show all profiles" : "Show only the chosen profile")
                .accessibilityIdentifier("foldProfiles")
                // Folded, only the chosen profile's row stays, so the chat list starts higher.
                VStack(spacing: 0) {
                    ForEach(s.profiles.filter { !profilesFolded || $0.id == profile.id }) { p in row(s, p, chosen: p.id == profile.id) }
                }
                .modifier(ProfileDialogs(serverId: s.id, renaming: $renaming, removing: $removing, newName: $newName))
                Separator().padding(.top, 6)
            }
            if !profile.online, let problem = profile.problem {
                Text(problem).font(.footnote).foregroundStyle(.red).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12).padding(.vertical, 4)
            }
            ConversationsScreen(serverId: s.id, profile: profile.id, sidebar: true, selected: shown.chat)
                .id(chatKey(s.id, profile.id))
        }
    }

    /// One profile's row: whether it is reachable, its name and unread count; right-click to rename or remove.
    private func row(_ s: ServerUi, _ p: ProfileUi, chosen: Bool) -> some View {
        Button { model.go(.conversations(serverId: s.id, profile: p.id)) } label: {
            HStack(spacing: 8) {
                OnlineDot(online: p.online)
                Text(p.name).font(.subheadline.weight(chosen ? .semibold : .regular)).lineLimit(1)
                Spacer(minLength: 8)
                UnreadBadge(count: model.unreadTotal(s.id, p.id))
            }
            .foregroundStyle(chosen ? c.onAccentContainer : c.text)
            .padding(.horizontal, 10).padding(.vertical, 7)
            .background(RoundedRectangle(cornerRadius: 8).fill(chosen ? c.accentContainer : Color.clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).padding(.horizontal, 8).accessibilityIdentifier("profile-\(p.id)")
        .contextMenu {
            Button { newName = p.name; renaming = p } label: { Label("Rename", systemImage: "pencil") }
            Button(role: .destructive) { removing = p } label: { Label("Remove from the app", systemImage: "trash") }
        }
    }

    /// The right side: the open chat, what to do about a Hermes that cannot be used, or a hint.
    @ViewBuilder private func detail(_ server: ServerUi?) -> some View {
        if case let .chat(s, p, chat) = model.screen {
            ChatScreen(serverId: s, profile: p, conversationId: chat).id(chat)
        } else {
            VStack(spacing: 0) {
                PqNotices()
                if let s = server, s.unauthorized {
                    PairAgain(server: s)
                } else if let s = server, s.online, s.profiles.isEmpty {
                    ConfigureProfiles(server: s)
                } else {
                    Spacer()
                    Text("Choose a chat on the left, or start a new one with the pencil button.")
                        .foregroundStyle(c.secondary).multilineTextAlignment(.center).padding(24)
                        .accessibilityIdentifier("noChatOpen")
                }
                Spacer()
            }
        }
    }
}
