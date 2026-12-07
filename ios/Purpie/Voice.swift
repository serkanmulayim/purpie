import AVFoundation
import Foundation
import PurpieKit

/// Records one voice message at a time from the microphone, as Ogg Opus (small, and read by the agent's speech-to-text).
@MainActor
final class VoiceRecorder {
    private var engine: AVAudioEngine? // the recording in progress, if any
    private var encoder: OpusEncoder? // encodes as it records
    private var startedAt: Date? // when it started

    /// Ask for the microphone; calls [done] on the main thread with the answer.
    static func requestPermission(_ done: @escaping @MainActor (Bool) -> Void) {
        AVAudioApplication.requestRecordPermission { granted in Task { @MainActor in done(granted) } }
    }

    /// Whether the microphone may be used.
    static var permitted: Bool { AVAudioApplication.shared.recordPermission == .granted }

    /// Start recording; false if the microphone could not be opened.
    func start() -> Bool {
        cancel()
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playAndRecord, mode: .spokenAudio, options: [.defaultToSpeaker])
            try session.setActive(true)
            let engine = AVAudioEngine()
            let input = engine.inputNode
            let inFormat = input.outputFormat(forBus: 0)
            guard inFormat.sampleRate > 0, let encoder = OpusEncoder(),
                  let resample = AVAudioConverter(from: inFormat, to: OggOpus.pcmFormat) else { return false }
            input.installTap(onBus: 0, bufferSize: 4096, format: inFormat) { buffer, _ in
                // Convert the microphone's format to mono 48 kHz, then hand it to the encoder on the main thread.
                let ratio = OggOpus.sampleRate / inFormat.sampleRate
                let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio + 64)
                guard let out = AVAudioPCMBuffer(pcmFormat: OggOpus.pcmFormat, frameCapacity: capacity) else { return }
                var given = false
                var err: NSError?
                resample.convert(to: out, error: &err) { _, status in
                    if given { status.pointee = .noDataNow; return nil }
                    given = true
                    status.pointee = .haveData
                    return buffer
                }
                let chunk = out
                Task { @MainActor in encoder.add(chunk) }
            }
            engine.prepare()
            try engine.start()
            self.engine = engine
            self.encoder = encoder
            startedAt = Date()
            return true
        } catch {
            cancel()
            return false
        }
    }

    /// Seconds recorded so far (0 when not recording).
    var elapsed: TimeInterval { startedAt.map { Date().timeIntervalSince($0) } ?? 0 }

    /// Stop and return the recording as Ogg Opus, or nil when it was shorter than [minSeconds] or failed.
    func finish(minSeconds: TimeInterval = 0.7) async -> Data? {
        guard let engine, let encoder else { return nil }
        let long = elapsed >= minSeconds
        engine.inputNode.removeTap(onBus: 0)
        engine.stop()
        self.engine = nil
        self.encoder = nil
        startedAt = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        await Task.yield() // let the last microphone chunks reach the encoder
        return long ? encoder.finish() : nil
    }

    /// Stop and throw the recording away.
    func cancel() {
        engine?.inputNode.removeTap(onBus: 0)
        engine?.stop()
        engine = nil
        encoder = nil
        startedAt = nil
    }
}

/// Plays one voice message (or audio file) at a time. Ogg Opus, which iOS cannot play directly, is decoded first.
@MainActor
final class VoicePlayer: NSObject, AVAudioPlayerDelegate {
    private var player: AVAudioPlayer? // the sound playing now
    private var decoded: URL? // temporary PCM copy of an Ogg Opus file
    var onFinish: () -> Void = {} // called when playback ends by itself

    /// Play the file at [url] (a private temporary copy).
    func play(_ url: URL) throws {
        stop()
        try AVAudioSession.sharedInstance().setCategory(.playback, mode: .spokenAudio)
        try AVAudioSession.sharedInstance().setActive(true)
        var target = url
        if let data = try? Data(contentsOf: url), OggOpus.read(data) != nil {
            guard let pcm = OggOpus.decode(data) else { throw NetError("This voice message could not be decoded.") }
            let caf = url.deletingPathExtension().appendingPathExtension("caf")
            let file = try AVAudioFile(forWriting: caf, settings: pcm.format.settings)
            try file.write(from: pcm)
            decoded = caf
            target = caf
        }
        let p = try AVAudioPlayer(contentsOf: target)
        p.delegate = self
        p.play()
        player = p
    }

    /// Stop playback, if any.
    func stop() {
        player?.stop()
        player = nil
        if let decoded { try? FileManager.default.removeItem(at: decoded) }
        decoded = nil
    }

    /// Playback ended by itself.
    nonisolated func audioPlayerDidFinishPlaying(_ player: AVAudioPlayer, successfully flag: Bool) {
        Task { @MainActor in
            self.stop()
            self.onFinish()
        }
    }
}
