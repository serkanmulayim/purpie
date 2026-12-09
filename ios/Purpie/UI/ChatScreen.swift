import GameController
import MarkdownUI
import PhotosUI
import PurpieKit
import SwiftUI
import UniformTypeIdentifiers

/// A file picked for sending, waiting in the message box until Send.
private enum Picked: Equatable {
    case file(URL) // from Files (security-scoped)
    case photo(Data, String, String) // from Photos: bytes, name, type

    /// Name shown in the message box.
    var name: String {
        switch self {
        case let .file(url): return url.lastPathComponent
        case let .photo(_, name, _): return name
        }
    }

    /// Size in bytes, or nil when unknown.
    var size: Int64? {
        switch self {
        case let .file(url): return (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map { Int64($0) }
        case let .photo(data, _, _): return Int64(data.count)
        }
    }
}

/// One conversation: full Markdown replies, long-press for copy and statistics, slash-command autocomplete, files and
/// voice messages.
struct ChatScreen: View {
    @Environment(AppModel.self) private var model // app state
    @Environment(\.chat) private var c // colors
    let serverId: String // the agent
    let profile: String // the profile
    let conversationId: String // the chat
    @State private var input = "" // the message being written
    @State private var attached: Picked? // file waiting in the message box
    @State private var selectFor: ChatItem? // message shown in "Select text"
    @State private var statsFor: ChatItem? // message whose statistics sheet is open
    @State private var importing = false // the Files picker is open
    @State private var photo: PhotosPickerItem? // the picked photo, until it is read
    @State private var choosingPhoto = false // the Photos picker is open
    @State private var recorder = VoiceRecorder() // records while the mic button is held
    @State private var recordingSeconds: Int? // seconds recorded, nil when not recording
    @State private var userScrolled = false // older pages load only after the user scrolled
    @FocusState private var focused: Bool // the message box has the keyboard

    var body: some View {
        let key = chatKey(serverId, profile)
        let prof = model.servers.first { $0.id == serverId }?.profile(profile)
        let all = model.chats[key]?.itemsOf(conversationId) ?? []
        let bubbles = all.filter { $0.type != "metrics" }
        let metricsOf = metricsByBubble(all)
        let typing = model.typing[key]?.contains(conversationId) == true
        let olderDone = model.olderDone.contains("\(serverId)/\(profile)/\(conversationId)")
        VStack(spacing: 0) {
            // The Mac window shows the chat list next to the chat: nothing to go back to.
            TopBar(onBack: Platform.isMac ? nil : { model.go(.conversations(serverId: serverId, profile: profile)) }) {
                BarTitle(title: model.chats[key]?.conversations[conversationId]?.title ?? "New chat", subtitle: prof?.name,
                         online: prof?.online == true)
            }
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 0) {
                        if !olderDone, !bubbles.isEmpty {
                            Button("Load older messages") { model.loadOlder(serverId, profile, conversationId) }
                                .padding(8)
                                .onAppear { if userScrolled { model.loadOlder(serverId, profile, conversationId) } }
                        }
                        ForEach(Array(bubbles.enumerated()), id: \.element.id) { index, item in
                            if index > 0 { Separator().padding(.bottom, 14) }
                            bubble(item, hasStats: metricsOf[item.id] != nil)
                            Spacer().frame(height: 10)
                        }
                        if typing {
                            Text("\(prof?.name ?? "Agent") is typing…").italic().font(.callout).foregroundStyle(c.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading).padding(4)
                        }
                        Color.clear.frame(height: 1).id("end")
                    }
                    .padding(12)
                    .frame(maxWidth: 900) // readable lines on a wide iPad
                    .frame(maxWidth: .infinity)
                }
                .defaultScrollAnchor(.bottom)
                .scrollDismissesKeyboard(.interactively)
                .simultaneousGesture(DragGesture().onChanged { _ in userScrolled = true })
                .onChange(of: bubbles.last?.id) { withAnimation { proxy.scrollTo("end", anchor: .bottom) } }
                .onChange(of: typing) { if typing { withAnimation { proxy.scrollTo("end", anchor: .bottom) } } }
            }
            ChatStatusLines(profile: prof, items: all,
                            unanswered: model.unanswered.contains("\(serverId)/\(profile)/\(conversationId)"))
            SlashSuggestions(input: input, commands: prof?.commands ?? []) { input = "/\($0) " }
            composer(voice: prof?.voice == true).frame(maxWidth: 900)
        }
        .background(c.background)
        .onChange(of: model.chats[key]?.newest(conversationId), initial: true) { model.markRead(serverId, profile, conversationId) }
        .onDisappear { recorder.cancel(); model.stopVoice() }
        .sheet(item: $selectFor) { item in SelectTextSheet(text: item.text) }
        .sheet(item: $statsFor) { item in
            if let m = metricsOf[item.id] { StatsSheet(metrics: m) }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            if case let .success(url) = result { attached = .file(url) }
        }
        .photosPicker(isPresented: $choosingPhoto, selection: $photo, matching: .images)
        .fullScreenCover(isPresented: $takingPhoto) {
            CameraPicker { image in
                takingPhoto = false
                if let data = image?.jpegData(compressionQuality: 0.85) {
                    attached = .photo(data, "photo-\(Int(Date().timeIntervalSince1970)).jpg", "image/jpeg")
                }
            }
            .ignoresSafeArea()
        }
        .onChange(of: photo) {
            guard let item = photo else { return }
            Task {
                if let data = try? await item.loadTransferable(type: Data.self) {
                    let type = item.supportedContentTypes.first ?? .jpeg
                    let ext = type.preferredFilenameExtension ?? "jpg"
                    attached = .photo(data, "photo-\(Int(Date().timeIntervalSince1970)).\(ext)", type.preferredMIMEType ?? "image/jpeg")
                }
                photo = nil
            }
        }
    }

    /// One message: a card, or a bubble with its copy, statistics and long-press actions.
    @ViewBuilder private func bubble(_ item: ChatItem, hasStats: Bool) -> some View {
        if let card = item.card {
            CardBubble(item: item, card: card, enabled: !model.busy) { model.answerCard(serverId, profile, item, $0) }
        } else {
            Bubble(item: item, hasStats: hasStats, playing: model.playing == item.id,
                   onRetry: { model.retry(serverId, profile, item) },
                   onInfo: { statsFor = item },
                   onOpen: {
                       if item.file?.voice == true { model.playVoice(serverId, profile, item) } else { model.openFile(serverId, profile, item) }
                   })
                .contextMenu {
                    if item.file != nil {
                        Button { model.shareFile(serverId, profile, item) } label: { Label("Share or save…", systemImage: "square.and.arrow.up") }
                    }
                    Button { copy(item.text) } label: { Label("Copy", systemImage: "doc.on.doc") }
                    Button { selectFor = item } label: { Label("Select text", systemImage: "character.cursor.ibeam") }
                    if hasStats, !item.fromUser {
                        Button { statsFor = item } label: { Label("About this reply", systemImage: "info.circle") }
                    }
                }
        }
    }

    /// Copy text and confirm it.
    private func copy(_ text: String) {
        UIPasteboard.general.string = text
        model.showToast("Copied")
    }

    /// Message bar: the message box with an emoji button, then attach (📎: photo library or file) and camera (📷)
    /// right before one round button: send when there is something to send,
    /// otherwise the mic. Hold the mic to record and release to send; slide left to cancel; slide up to lock (then 🗑
    /// deletes, ↑ sends).
    private func composer(voice: Bool) -> some View {
        let canSend = !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || attached != nil
        let recording = recordingSeconds != nil
        return VStack(alignment: .leading, spacing: 6) {
            if let attached, !recording {
                HStack(spacing: 8) {
                    Image(systemName: "doc").font(.footnote)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(attached.name).font(.subheadline).lineLimit(1)
                        if let size = attached.size { Text(sizeText(size)).font(.caption2) }
                    }
                    .frame(maxWidth: 220, alignment: .leading)
                    Button { self.attached = nil } label: { Image(systemName: "xmark").font(.caption).padding(6) }
                        .accessibilityLabel("Remove attachment")
                }
                .padding(.leading, 10).foregroundStyle(c.onAccentContainer)
                .background(RoundedRectangle(cornerRadius: 12).fill(c.accentContainer)).padding(.leading, 4)
            }
            HStack(alignment: .bottom, spacing: 4) {
                if recording && recordingLocked {
                    Button { cancelRecording() } label: {
                        Image(systemName: "trash").font(.title3).foregroundStyle(.red).frame(width: 44, height: 48)
                    }
                    .accessibilityLabel("Delete recording").accessibilityIdentifier("deleteRecording")
                }
                middle(recording: recording)
                if !recording { // attach and camera right before the mic/send button
                    Menu {
                        Button { choosingPhoto = true } label: { Label("Photo library", systemImage: "photo.on.rectangle") }
                        Button {
                            if let url = TestHooks.attachment { attached = .file(url) } else { importing = true }
                        } label: { Label("File", systemImage: "folder") }
                    } label: {
                        Image(systemName: "paperclip").font(.title3).frame(width: 40, height: 48)
                    }
                    .accessibilityLabel("Attach a file").accessibilityIdentifier("attachFile")
                    if !Platform.isMac { // the Mac app attaches photos as files: the system camera view is iOS only
                        Button {
                            if UIImagePickerController.isSourceTypeAvailable(.camera) { takingPhoto = true }
                            else { model.showToast("This device has no camera.") }
                        } label: {
                            Image(systemName: "camera").font(.title3).frame(width: 40, height: 48)
                        }
                        .accessibilityLabel("Take a photo").accessibilityIdentifier("attachCamera")
                    }
                }
                roundButton(voice: voice, canSend: canSend, recording: recording).padding(.leading, 2)
            }
            if emojiOpen && !recording {
                EmojiPanel { input += $0 }.frame(height: 260)
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 6)
    }

    /// Whether a Shift key is held down right now (Mac app). Asked from the Mac's own modifier-key state, which
    /// UIKit does not offer: AppKit's NSEvent is in every Mac Catalyst app and is reached by name. The keyboard
    /// itself is asked too, in case that state is not given.
    private static var shiftIsDown: Bool {
        let shiftFlag: UInt = 1 << 17 // NSEvent.ModifierFlags.shift
        if let flags = (NSClassFromString("NSEvent") as AnyObject?)?.value(forKey: "modifierFlags") as? UInt, flags & shiftFlag != 0 {
            return true
        }
        guard let keys = GCKeyboard.coalesced?.keyboardInput else { return false }
        return keys.button(forKeyCode: .leftShift)?.isPressed == true || keys.button(forKeyCode: .rightShift)?.isPressed == true
    }

    /// The middle of the message bar: the message box with its emoji button, or the recording line.
    private func middle(recording: Bool) -> some View {
        Group {
            if let s = recordingSeconds, recording {
                HStack(spacing: 10) {
                    Text(String(format: "● %d:%02d", s / 60, s % 60)).foregroundStyle(.red).monospacedDigit()
                    Spacer(minLength: 4)
                    if recordingLocked {
                        Text("Recording").font(.subheadline).foregroundStyle(c.secondary)
                    } else {
                        Text("‹ Slide to cancel").font(.subheadline).foregroundStyle(c.secondary)
                            .offset(x: min(0, slide))
                        Image(systemName: "lock").font(.footnote).foregroundStyle(c.secondary)
                            .accessibilityLabel("Slide up to lock")
                    }
                }
                .padding(.horizontal, 16).frame(minHeight: 48)
            } else {
                HStack(alignment: .bottom, spacing: 0) {
                    Button {
                        if emojiOpen { focused = true } else { focused = false }
                        emojiOpen.toggle()
                    } label: {
                        Image(systemName: emojiOpen ? "keyboard" : "face.smiling").font(.title3).foregroundStyle(c.secondary)
                            .frame(width: 44, height: 48)
                    }
                    .accessibilityLabel(emojiOpen ? "Keyboard" : "Emoji").accessibilityIdentifier("emoji")
                    TextField(attached != nil ? "Add a message (optional)" : "Message", text: $input, axis: .vertical)
                        .lineLimit(1...7).focused($focused).foregroundStyle(c.text)
                        // A capital letter starts a message and every sentence; nothing else is asked of the system:
                        // no corrections, and with them no spell checking of what is typed.
                        .textInputAutocapitalization(.sentences).autocorrectionDisabled()
                        .padding(.vertical, 13).padding(.trailing, 14)
                        .accessibilityIdentifier("message")
                        // The Mac app, like desktop chat apps: Return sends, Shift+Return starts a new line. The text
                        // box takes the Return key itself (neither a key handler of this view nor a key command of
                        // the app gets it: both were tried), so the new line it adds is what is watched for.
                        .onChange(of: input) { old, new in
                            guard Platform.isMac, new.count == old.count + 1,
                                  new.filter(\.isNewline).count == old.filter(\.isNewline).count + 1 else { return }
                            if Self.shiftIsDown { return }
                            input = old
                            if !old.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || attached != nil { send() }
                        }
                        .onChange(of: focused) { if focused { emojiOpen = false } }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 24).fill(c.surface))
        .overlay(RoundedRectangle(cornerRadius: 24).strokeBorder(c.divider))
    }

    /// The round button on the right: send, send the locked recording, or the mic.
    @ViewBuilder private func roundButton(voice: Bool, canSend: Bool, recording: Bool) -> some View {
        let onAccent = c.dark ? Color(hex: 0x1B1030) : Color.white
        if canSend && !recording {
            Button(action: send) {
                Image(systemName: "arrow.up").font(.title3.bold()).foregroundStyle(onAccent)
                    .frame(width: 48, height: 48).background(Circle().fill(c.accent))
            }
            .accessibilityLabel("Send").accessibilityIdentifier("send")
        } else if recording && recordingLocked {
            Button { finishRecording() } label: {
                Image(systemName: "arrow.up").font(.title3.bold()).foregroundStyle(onAccent)
                    .frame(width: 48, height: 48).background(Circle().fill(c.accent))
            }
            .accessibilityLabel("Send voice message").accessibilityIdentifier("sendVoice")
        } else {
            // Voice: grayed out when this profile has no voice messages (the server's voice switch off, or the agent's
            // speech-to-text not set up); a tap says why.
            Image(systemName: "mic.fill").font(.title3)
                .foregroundStyle(recording ? .white : (voice ? onAccent : c.text.opacity(0.38)))
                .frame(width: 48, height: 48)
                .background(Circle().fill(recording ? Color.red : (voice ? c.accent : c.text.opacity(0.10))))
                .scaleEffect(recording ? 1.15 : 1)
                .gesture(DragGesture(minimumDistance: 0)
                    .onChanged { g in micMoved(g, voice: voice) }
                    .onEnded { _ in micReleased() })
                .accessibilityLabel(voice ? (Platform.isMac ? "Record a voice message" : "Hold to record a voice message") : "Voice messages are off")
                .accessibilityIdentifier("mic")
        }
    }

    @State private var gesture: MicGesture = .idle // what the current press on the mic does
    @State private var recordingLocked = false // slid up: recording goes on without holding
    @State private var slide: CGFloat = 0 // how far the finger slid left while holding the mic
    @State private var emojiOpen = false // emoji panel shown under the message box
    @State private var takingPhoto = false // the camera is open

    /// One press on the mic button.
    private enum MicGesture {
        case idle // not pressed
        case holding // pressed: releasing sends
        case finished // cancelled or locked during this press: releasing does nothing
    }

    /// The finger went down or moved on the mic: start recording; slide left to cancel, up to lock.
    private func micMoved(_ g: DragGesture.Value, voice: Bool) {
        switch gesture {
        case .idle:
            if Platform.isMac {
                // The Mac app: one click starts a recording that goes on by itself (🗑 deletes, ↑ sends), as a
                // pointer is not held down like a finger.
                if startRecording(voice: voice) { recordingLocked = true }
                gesture = .finished
            } else {
                gesture = startRecording(voice: voice) ? .holding : .finished
            }
        case .holding:
            slide = g.translation.width
            if g.translation.width < -110 {
                cancelRecording()
                gesture = .finished
            } else if g.translation.height < -80 {
                recordingLocked = true
                slide = 0
                gesture = .finished
            }
        case .finished:
            break
        }
    }

    /// The finger left the mic: send, unless the press cancelled or locked the recording.
    private func micReleased() {
        if gesture == .holding { finishRecording() }
        gesture = .idle
        slide = 0
    }

    /// Start recording; false when it could not start (voice off, no permission, no microphone).
    private func startRecording(voice: Bool) -> Bool {
        guard voice else {
            model.showToast("Voice messages are off for this profile. Turn them on in the agent (Hermes: hermes sealish voice on).", seconds: 4)
            return false
        }
        guard VoiceRecorder.permitted else {
            VoiceRecorder.requestPermission { granted in
                model.showToast(granted ? (Platform.isMac ? "Click the mic button to record." : "Hold the mic button to record.")
                                 : "Voice messages need the microphone permission.")
            }
            return false
        }
        guard recorder.start() else {
            model.showToast("The microphone could not be opened.")
            return false
        }
        recordingSeconds = 0
        recordingLocked = false
        emojiOpen = false
        Task {
            while recordingSeconds != nil {
                try? await Task.sleep(for: .seconds(1))
                if recordingSeconds != nil { recordingSeconds = Int(recorder.elapsed) }
            }
        }
        return true
    }

    /// Stop and send the recording.
    private func finishRecording() {
        guard recordingSeconds != nil else { return }
        recordingSeconds = nil
        recordingLocked = false
        Task {
            if let bytes = await recorder.finish() { model.sendVoice(serverId, profile, conversationId, bytes) }
            else { model.showToast(Platform.isMac ? "The recording was too short." : "Hold to record, release to send.") }
        }
    }

    /// Stop and throw the recording away.
    private func cancelRecording() {
        recordingSeconds = nil
        recordingLocked = false
        recorder.cancel()
    }

    /// Send the typed text, or the attached file with the text as its caption.
    private func send() {
        switch attached {
        case let .file(url): model.sendFile(serverId, profile, conversationId, url: url, caption: input)
        case let .photo(data, name, mime): model.sendImage(serverId, profile, conversationId, data: data, name: name, mime: mime, caption: input)
        case nil: model.send(serverId, profile, conversationId, input)
        }
        input = ""
        attached = nil
    }
}

/// One message. Yours: a bubble in the palette's "user" color on the right, with time and delivery status. The agent's:
/// Markdown in a bubble in the palette's "agent" color on the left.
private struct Bubble: View {
    @Environment(AppModel.self) private var model // app state (for the copy confirmation)
    @Environment(\.chat) private var c // colors
    let item: ChatItem // the message
    let hasStats: Bool // its turn has statistics
    let playing: Bool // this voice message plays now
    let onRetry: () -> Void // send again after a failure
    let onInfo: () -> Void // open the statistics
    let onOpen: () -> Void // open or play its file

    var body: some View {
        if item.fromUser {
            VStack(alignment: .trailing, spacing: 2) {
                content(foreground: c.onUser)
                    .background(UnevenRoundedRectangle(topLeadingRadius: 20, bottomLeadingRadius: 20, bottomTrailingRadius: 6,
                                                       topTrailingRadius: 20).fill(c.user))
                HStack(spacing: 4) {
                    copyButton
                    // 🎤 marks a message that was spoken (the text the agent heard in the user's voice message).
                    let stamp = [item.spoken ? "🎤" : "", clock(item.order), item.delivery.label].filter { !$0.isEmpty }
                        .joined(separator: "  ")
                    Text(stamp).font(.caption2).foregroundStyle(item.delivery == .failed ? .red : c.secondary)
                        .onTapGesture { if item.delivery == .failed { onRetry() } }
                }
            }
            .frame(maxWidth: .infinity, alignment: .trailing).padding(.leading, 48)
        } else {
            VStack(alignment: .leading, spacing: 2) {
                content(foreground: c.onAgent)
                    .background(UnevenRoundedRectangle(topLeadingRadius: 20, bottomLeadingRadius: 6, bottomTrailingRadius: 20,
                                                       topTrailingRadius: 20).fill(c.agent))
                HStack(spacing: 4) {
                    Text(clock(item.order)).font(.caption2).foregroundStyle(c.secondary)
                    copyButton
                    if hasStats {
                        Button(action: onInfo) { Image(systemName: "info.circle").font(.caption).foregroundStyle(c.secondary).padding(6) }
                            .accessibilityLabel("About this reply").accessibilityIdentifier("stats")
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(.trailing, 24)
        }
    }

    /// The bubble's inside: a file, Markdown (the agent's text) or plain text.
    @ViewBuilder private func content(foreground: Color) -> some View {
        if let file = item.file {
            FileContent(file: file, playing: playing, onOpen: onOpen, item: item).foregroundStyle(foreground)
        } else if !item.fromUser, item.type == "text" {
            AgentMarkdown(text: item.text).padding(.horizontal, 14).padding(.vertical, 10)
        } else {
            Text(item.text).foregroundStyle(foreground).padding(.horizontal, 14).padding(.vertical, 10)
        }
    }

    /// Small copy button under a message.
    private var copyButton: some View {
        Button {
            UIPasteboard.general.string = item.text
            model.showToast("Copied")
        } label: { Image(systemName: "doc.on.doc").font(.caption).foregroundStyle(c.secondary).padding(6) }
        .accessibilityLabel("Copy message")
    }
}

/// the agent's text as full Markdown, in the bubble's colors (code blocks and tables in the code color).
struct AgentMarkdown: View {
    @Environment(\.chat) private var c // colors
    let text: String // Markdown source

    var body: some View {
        Markdown(text)
            .markdownTextStyle { ForegroundColor(c.onAgent); FontSize(16) }
            .markdownTextStyle(\.code) { FontFamilyVariant(.monospaced); FontSize(.em(0.9)); BackgroundColor(c.agentCode) }
            .markdownTextStyle(\.link) { ForegroundColor(c.accent) }
            .markdownBlockStyle(\.codeBlock) { configuration in
                ScrollView(.horizontal) {
                    configuration.label.markdownTextStyle { FontFamilyVariant(.monospaced); FontSize(.em(0.85)) }.padding(10)
                }
                .background(RoundedRectangle(cornerRadius: 8).fill(c.agentCode))
                .markdownMargin(top: 4, bottom: 8)
            }
            .markdownBlockStyle(\.table) { configuration in
                ScrollView(.horizontal) { configuration.label.markdownTableBorderStyle(.init(color: c.agentCode)) }
                    .markdownMargin(top: 4, bottom: 8)
            }
            .textSelection(.enabled)
            .markdownImageProvider(NoRemoteImages())
            .markdownInlineImageProvider(NoRemoteImages())
            // Links open only when they are web or mail links (see Links).
            .environment(\.openURL, OpenURLAction { Links.allowed($0) ? .systemAction : .discarded })
    }
}

/// Shows where an image in a message points instead of loading it. A message can name any address, and loading it
/// would tell that server when the message was read and from which network address. Files from the agent come as
/// attachments, through the server.
struct NoRemoteImages: ImageProvider, InlineImageProvider {
    /// The image's address as text, in place of the image.
    func makeImage(url: URL?) -> some View {
        Text(url.map { "[image: \($0.absoluteString)]" } ?? "[image]").font(.footnote).foregroundStyle(.secondary)
    }

    /// A picture symbol in place of an image inside a line of text; nothing is loaded.
    func image(with url: URL, label: String) async throws -> Image { Image(systemName: "photo") }
}

/// A file in a bubble: preview or icon, name, size, caption; tap to open it (downloaded first when needed). A voice
/// message plays in the app instead. The user's own voice message shows "converting to text" until the agent's text
/// replaces it, or for a minute when none comes.
private struct FileContent: View {
    let file: FileRef // the file
    let playing: Bool // this voice message plays now
    let onOpen: () -> Void // open or play it
    var item: ChatItem? = nil // the message it belongs to
    @State private var converting = false // the user's voice message still waits for its text

    var body: some View {
        let sending = file.fileId.isEmpty
        let waiting = converting && !playing
        Button(action: onOpen) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    if let thumb = file.thumb.flatMap({ try? SsmpCrypto.b64d($0) }).flatMap(UIImage.init(data:)) {
                        Image(uiImage: thumb).resizable().scaledToFill().frame(width: 48, height: 48).clipShape(RoundedRectangle(cornerRadius: 8))
                    } else {
                        Image(systemName: icon).font(.title)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(file.voice ? "Voice message" : file.name).lineLimit(2)
                        Text(waiting ? "converting to text…"
                             : sizeText(file.size) + (sending ? " · sending…" : file.voice ? (playing ? " · playing, tap to stop" : " · tap to play")
                                                      : " · tap to open"))
                            .font(.caption2).opacity(0.75)
                    }
                    .frame(maxWidth: 220, alignment: .leading)
                    if !sending, !waiting { Image(systemName: file.voice ? (playing ? "stop.fill" : "play.fill") : "arrow.up.forward.square") }
                }
                if !file.caption.trimmingCharacters(in: .whitespaces).isEmpty { Text(file.caption) }
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
        }
        .buttonStyle(.plain).disabled(sending).accessibilityIdentifier("file-\(file.name)")
        // "Converting to text" for as long as the message says, then a plain recording again.
        .task(id: "\(item?.id ?? "")|\(item?.order ?? 0)|\(file.fileId)") {
            let left = item?.convertingLeft(now: Date().timeIntervalSince1970) ?? 0
            converting = left > 0
            if left > 0 {
                try? await Task.sleep(for: .seconds(left))
                if !Task.isCancelled { converting = false }
            }
        }
    }

    /// Symbol for the file's kind.
    private var icon: String {
        if file.voice { return "mic.fill" }
        if file.mime.hasPrefix("image/") { return "photo" }
        if file.mime.hasPrefix("audio/") { return "waveform" }
        if file.mime.hasPrefix("video/") { return "film" }
        return "doc"
    }
}

/// A card from the agent: an approval, a question, a setting or model picker, or a confirmation; one button per option
/// (models grouped by provider, a group opens on tap).
private struct CardBubble: View {
    @Environment(\.chat) private var c // colors
    let item: ChatItem // the card message
    let card: Card // its content
    let enabled: Bool // answering is possible now
    let onAnswer: (String) -> Void // send an option value
    @State private var openGroup: String?? = .none // expanded group (unset: the one holding the current option)

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(heading).font(.subheadline.weight(.semibold)).foregroundStyle(c.accent)
            AgentMarkdown(text: item.text)
            if card.state == "open" {
                if card.options.contains(where: { !$0.group.isEmpty }) { groupedOptions } else {
                    ForEach(card.options, id: \.self) { option($0) }
                }
                if card.other { Button("Other (type your answer)") { onAnswer("other") }.disabled(!enabled) }
            } else {
                Text(card.state == "answered" ? "✓ \(card.answer)" : "No longer open" + (card.answer.isEmpty ? "" : ": \(card.answer)"))
                    .font(.callout).foregroundStyle(c.onAgent.opacity(0.75))
            }
        }
        .padding(12)
        .background(UnevenRoundedRectangle(topLeadingRadius: 20, bottomLeadingRadius: 6, bottomTrailingRadius: 20, topTrailingRadius: 20)
            .fill(c.agent))
        .overlay(UnevenRoundedRectangle(topLeadingRadius: 20, bottomLeadingRadius: 6, bottomTrailingRadius: 20, topTrailingRadius: 20)
            .strokeBorder(c.accent.opacity(0.5), lineWidth: 1.5))
        .padding(.trailing, 24)
    }

    /// The card's kind as a heading.
    private var heading: String {
        switch card.kind {
        case "approval": return "Approval needed"
        case "choice": return "Setting"
        case "model": return "Model"
        case "confirm": return "Confirm"
        default: return "The agent asks"
        }
    }

    /// One button: filled for "primary" and for the current value, red text for "danger".
    @ViewBuilder private func option(_ o: CardOption) -> some View {
        let label = o.current ? "✓ \(o.label)" : o.label
        if o.style == "primary" || o.current {
            Button { onAnswer(o.value) } label: { Text(label).frame(maxWidth: .infinity) }.buttonStyle(PrimaryButtonStyle()).disabled(!enabled)
        } else {
            Button { onAnswer(o.value) } label: { Text(label).frame(maxWidth: .infinity) }
                .buttonStyle(OutlineButtonStyle(danger: o.style == "danger")).disabled(!enabled)
        }
    }

    /// Options under group headings (e.g. models by provider); the group holding the current option starts open.
    private var groupedOptions: some View {
        let groups = card.options.reduce(into: [(String, [CardOption])]()) { acc, o in
            if let i = acc.firstIndex(where: { $0.0 == o.group }) { acc[i].1.append(o) } else { acc.append((o.group, [o])) }
        }
        let expanded = openGroup ?? card.options.first(where: \.current)?.group
        return ForEach(groups, id: \.0) { group, items in
            Button { openGroup = .some(expanded == group ? nil : group) } label: {
                Text("\(expanded == group ? "▾" : "▸") \(group) (\(items.count))").frame(maxWidth: .infinity, alignment: .leading)
            }
            if expanded == group { ForEach(items, id: \.self) { option($0) } }
        }
    }
}

/// Statistics of the turn a message belongs to, in plain language.
private struct StatsSheet: View {
    @Environment(\.dismiss) private var dismiss // close the sheet
    let metrics: Metrics // the turn's numbers

    var body: some View {
        NavigationStack {
            List(MetricsText.rows(metrics), id: \.self) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(row.label).font(.headline)
                        Spacer()
                        Text(row.value).font(.callout)
                    }
                    Text(row.note).font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("About this reply").navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
        .presentationDetents([.medium, .large])
    }
}

/// A message's whole text where any part can be selected and copied.
private struct SelectTextSheet: View {
    @Environment(\.dismiss) private var dismiss // close the sheet
    let text: String // the message

    var body: some View {
        NavigationStack {
            TextEditor(text: .constant(text)).padding(.horizontal)
                .navigationTitle("Select text").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Done") { dismiss() } }
        }
    }
}

/// The system camera for one photo; calls back with the photo, or nil when cancelled.
private struct CameraPicker: UIViewControllerRepresentable {
    let done: (UIImage?) -> Void // the photo taken, or nil

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIImagePickerController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(done: done) }

    /// Receives the camera's result.
    final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let done: (UIImage?) -> Void // the photo taken, or nil

        /// Keep the callback.
        init(done: @escaping (UIImage?) -> Void) { self.done = done }

        /// A photo was taken.
        func imagePickerController(_ picker: UIImagePickerController,
                                   didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            done(info[.originalImage] as? UIImage)
        }

        /// The camera was closed without a photo.
        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { done(nil) }
    }
}

/// Emoji to tap into the message box: every emoji the system draws as one (in Unicode order).
private struct EmojiPanel: View {
    @Environment(\.chat) private var c // colors
    let pick: (String) -> Void // insert one emoji

    /// Single-character emoji of the main emoji blocks.
    private static let all: [String] = {
        let ranges: [ClosedRange<UInt32>] = [0x1F600...0x1F64F, 0x1F910...0x1F9FF, 0x1F300...0x1F5FF, 0x1F680...0x1F6FF,
                                             0x1FA70...0x1FAFF, 0x2600...0x27BF]
        return ranges.flatMap { $0 }.compactMap { Unicode.Scalar($0) }
            .filter { $0.properties.isEmojiPresentation }.map { String($0) }
    }()

    var body: some View {
        ScrollView {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 40))], spacing: 6) {
                ForEach(Self.all, id: \.self) { e in
                    Button { pick(e) } label: { Text(e).font(.system(size: 28)).frame(width: 40, height: 40) }
                        .buttonStyle(.plain)
                }
            }
            .padding(8)
        }
        .background(RoundedRectangle(cornerRadius: 16).fill(c.surface))
        .accessibilityIdentifier("emojiPanel")
    }
}

/// Thin status lines above the message box (not messages, never stored): whether the agent answers, is restarting or is
/// back online, and whether this chat's last message failed to send or was cut off by a restart.
private struct ChatStatusLines: View {
    @Environment(\.chat) private var c // colors
    let profile: ProfileUi? // the chat's profile
    let items: [ChatItem] // the chat
    let unanswered: Bool // the agent went down after this chat's last message

    var body: some View {
        // Re-evaluated every second so "Back online" goes after its moment.
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let lines = profile.map {
                statusLines(restarting: $0.restarting, online: $0.online, problem: $0.problem, backOnlineAt: $0.backOnlineAt,
                            now: context.date.timeIntervalSince1970, items: items, unanswered: unanswered)
            } ?? []
            VStack(spacing: 2) {
                ForEach(lines, id: \.text) { line in
                    Text(line.text).font(.caption).multilineTextAlignment(.center)
                        .foregroundStyle(line.tone == .error ? Color.red : line.tone == .ok ? Color(hex: 0x2E9E5B) : c.secondary)
                        .frame(maxWidth: .infinity).padding(.horizontal, 24)
                        .accessibilityIdentifier("statusLine")
                }
            }
        }
    }
}

/// Slash-command suggestions while the input is "/prefix" (no space yet).
private struct SlashSuggestions: View {
    @Environment(\.chat) private var c // colors
    let input: String // the message box
    let commands: [Command] // the profile's commands
    let pick: (String) -> Void // complete with a command name

    var body: some View {
        if input.hasPrefix("/"), !input.contains(" ") {
            let prefix = input.dropFirst().lowercased()
            let matches = commands.filter { $0.name.hasPrefix(prefix) }.prefix(8)
            if !matches.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(matches), id: \.name) { cmd in
                        Button { pick(cmd.name) } label: {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("/\(cmd.name)").font(.body.monospaced()).frame(minWidth: 96, alignment: .leading)
                                Text(cmd.description).font(.footnote).lineLimit(1)
                                Spacer(minLength: 0)
                            }
                            .foregroundStyle(c.text).padding(.horizontal, 12).padding(.vertical, 6).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .background(c.accentContainer.opacity(0.6))
            }
        }
    }
}

extension ChatItem: @retroactive Hashable {
    /// Items are identified by id in sheets.
    public func hash(into hasher: inout Hasher) { hasher.combine(id) }
}
