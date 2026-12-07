import PurpieKit
import SwiftUI

/// Colors of one chat look, for light or dark mode (the same values as on Android).
struct ChatColors {
    let background: Color // behind everything (also the list screens)
    let surface: Color // input field, sheets, cards
    let user: Color // your bubbles
    let onUser: Color // text on your bubbles
    let agent: Color // the agent's bubbles
    let onAgent: Color // text on the agent's bubbles
    let agentCode: Color // code blocks and tables inside the agent's bubbles
    let accent: Color // buttons, links, section titles
    let accentContainer: Color // light accent fills (avatars, chips)
    let onAccentContainer: Color // text on accent fills
    let bar: Color // top bars (and behind the status bar)
    let onBar: Color = .white // text and icons on top bars
    let text: Color // main text on the background
    let secondary: Color // notes and captions on the background
    let dark: Bool // dark mode (whatever the device's own setting)

    /// Separator lines between messages, profiles and chats.
    var divider: Color { accent.opacity(0.22) }
}

extension Color {
    /// A color from 0xRRGGBB.
    init(hex: UInt32) {
        self.init(red: Double((hex >> 16) & 0xFF) / 255, green: Double((hex >> 8) & 0xFF) / 255, blue: Double(hex & 0xFF) / 255)
    }
}

extension ChatPalette {
    /// The colors of this mode.
    var colors: ChatColors {
        switch self {
        case .dark:
            return ChatColors(background: Color(hex: 0x26272B), surface: Color(hex: 0x303136), user: Color(hex: 0x3A2468),
                              onUser: .white, agent: Color(hex: 0x18221E), onAgent: .white, agentCode: Color(hex: 0x253530),
                              accent: Color(hex: 0xB794F6), accentContainer: Color(hex: 0x3D2E63),
                              onAccentContainer: Color(hex: 0xEDE7FE), bar: Color(hex: 0x5B21B6), text: .white,
                              secondary: Color.white.opacity(0.65), dark: true)
        case .light:
            return ChatColors(background: Color(hex: 0xF3F2F6), surface: .white, user: Color(hex: 0x7C4DCC), onUser: .white,
                              agent: Color(hex: 0xDCEFE5), onAgent: Color(hex: 0x12261C), agentCode: Color(hex: 0xC5E3D3),
                              accent: Color(hex: 0x6D3FC0), accentContainer: Color(hex: 0xE6DCFA),
                              onAccentContainer: Color(hex: 0x2A1260), bar: Color(hex: 0x7C4DCC), text: Color(hex: 0x1C1B1F),
                              secondary: Color(hex: 0x1C1B1F).opacity(0.6), dark: false)
        }
    }
}

/// The chat colors of the current palette.
private struct ChatColorsKey: EnvironmentKey {
    static let defaultValue = ChatPalette.dark.colors // until the saved choice is read
}

extension EnvironmentValues {
    /// Chat colors of the current palette, for every screen.
    var chat: ChatColors {
        get { self[ChatColorsKey.self] }
        set { self[ChatColorsKey.self] = newValue }
    }
}

/// Green/grey dot for reachability.
struct OnlineDot: View {
    let online: Bool // reachable now

    var body: some View {
        Circle().fill(online ? Color(hex: 0x22C55E) : Color(hex: 0x9CA3AF)).frame(width: 10, height: 10)
    }
}

/// The colored bar at the top of every screen: back button, title (and subtitle), actions.
struct TopBar<Title: View, Actions: View>: View {
    @Environment(\.chat) private var c // colors
    var onBack: (() -> Void)? = nil // back button action, if any
    @ViewBuilder var title: () -> Title // title content
    @ViewBuilder var actions: () -> Actions // buttons on the right

    var body: some View {
        HStack(spacing: 8) {
            if let onBack {
                Button(action: onBack) { Image(systemName: "chevron.left").font(.title3.weight(.semibold)).frame(width: 36, height: 36) }
                    .accessibilityLabel("Back").accessibilityIdentifier("back")
            }
            title().frame(maxWidth: .infinity, alignment: .leading)
            actions()
        }
        .foregroundStyle(c.onBar)
        .padding(.horizontal, 12)
        .frame(minHeight: 52)
        .background(c.bar.ignoresSafeArea(edges: .top))
    }
}

extension TopBar where Actions == EmptyView {
    /// A bar without actions.
    init(onBack: (() -> Void)? = nil, @ViewBuilder title: @escaping () -> Title) {
        self.init(onBack: onBack, title: title, actions: { EmptyView() })
    }
}

/// A title with a smaller second line under it, for top bars.
struct BarTitle: View {
    @Environment(\.chat) private var c // colors
    let title: String // first line
    var subtitle: String? = nil // second line
    var online: Bool? = nil // a reachability dot before it, if set

    var body: some View {
        HStack(spacing: 8) {
            if let online { OnlineDot(online: online) }
            VStack(alignment: .leading, spacing: 0) {
                Text(title).font(.headline).lineLimit(1)
                if let subtitle, !subtitle.isEmpty { Text(subtitle).font(.caption).opacity(0.75).lineLimit(1) }
            }
        }
    }
}

/// Count of unread messages from the agent in a small round badge (nothing when 0; "99+" above 99).
struct UnreadBadge: View {
    @Environment(\.chat) private var c // colors
    let count: Int // unread messages

    var body: some View {
        if count > 0 {
            Text(count > 99 ? "99+" : String(count))
                .font(.caption.bold())
                .foregroundStyle(c.dark ? Color(hex: 0x1B1030) : .white)
                .padding(.horizontal, 7).padding(.vertical, 2)
                .background(Capsule().fill(c.accent))
        }
    }
}

/// Section heading in the accent color.
struct SectionTitle: View {
    @Environment(\.chat) private var c // colors
    let text: String // heading

    var body: some View {
        Text(text).font(.subheadline.weight(.semibold)).foregroundStyle(c.accent)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.top, 16).padding(.bottom, 6)
    }
}

/// Small explanatory text.
struct Note: View {
    @Environment(\.chat) private var c // colors
    let text: String // the note

    var body: some View {
        Text(Self.styled(text)).font(.footnote).foregroundStyle(c.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(.vertical, 3)
    }

    /// The note with its inline marks (`code`, emphasis) but without links. Some notes contain text from a pairing
    /// code or from a server's answer; a link written there must not become something to tap.
    static func styled(_ text: String) -> AttributedString {
        let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        guard var note = try? AttributedString(markdown: text, options: options) else { return AttributedString(text) }
        for range in note.runs.filter({ $0.link != nil }).map(\.range) { note[range].link = nil }
        return note
    }
}

/// A separator line in the palette's divider color.
struct Separator: View {
    @Environment(\.chat) private var c // colors

    var body: some View { Rectangle().fill(c.divider).frame(height: 1) }
}

/// A filled button in the accent color.
struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.chat) private var c // colors
    @Environment(\.isEnabled) private var enabled // grayed out when disabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.medium))
            .padding(.horizontal, 18).padding(.vertical, 10)
            .foregroundStyle(c.dark ? Color(hex: 0x1B1030) : .white)
            .background(Capsule().fill(c.accent.opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.35)))
    }
}

/// An outlined button in the accent color ([danger]: red).
struct OutlineButtonStyle: ButtonStyle {
    @Environment(\.chat) private var c // colors
    @Environment(\.isEnabled) private var enabled // grayed out when disabled
    var danger = false // red text

    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.body.weight(.medium))
            .padding(.horizontal, 18).padding(.vertical, 10)
            .foregroundStyle((danger ? Color.red : c.accent).opacity(enabled ? 1 : 0.4))
            .background(Capsule().strokeBorder(c.divider.opacity(2), lineWidth: 1)
                .background(Capsule().fill(configuration.isPressed ? c.accentContainer.opacity(0.5) : .clear)))
    }
}

/// A selectable chip (settings with a few choices).
struct Chip: View {
    @Environment(\.chat) private var c // colors
    let label: String // text
    let selected: Bool // chosen now
    let action: () -> Void // pick it

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                if selected { Image(systemName: "checkmark").font(.caption.bold()) }
                Text(label).font(.subheadline)
            }
            .padding(.horizontal, 12).padding(.vertical, 7)
            .foregroundStyle(selected ? c.onAccentContainer : c.text)
            .background(RoundedRectangle(cornerRadius: 8).fill(selected ? c.accentContainer : .clear))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(selected ? .clear : c.divider.opacity(2)))
        }
        .buttonStyle(.plain)
    }
}

/// "14:05" for today, otherwise "25 Nov".
func whenText(_ epochSeconds: Double) -> String {
    let date = Date(timeIntervalSince1970: epochSeconds)
    let f = DateFormatter()
    f.dateFormat = Calendar.current.isDateInToday(date) ? "HH:mm" : "d MMM"
    return f.string(from: date)
}

/// "14:05" for an item's time; empty while it is still being sent.
func clock(_ order: Double) -> String {
    if order >= sendingOrder / 2 { return "" }
    let f = DateFormatter()
    f.dateFormat = "HH:mm"
    return f.string(from: Date(timeIntervalSince1970: order))
}

/// "820 KB" / "3.4 MB".
func sizeText(_ bytes: Int64) -> String {
    bytes < 1024 * 1024 ? "\((bytes + 1023) / 1024) KB" : String(format: "%.1f MB", Double(bytes) / 1_048_576)
}
