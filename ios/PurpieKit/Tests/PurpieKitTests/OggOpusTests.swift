import AVFoundation
import Foundation
import Testing
@testable import PurpieKit

/// Voice messages: Opus packets in Ogg pages, written and read back.
struct OggOpusTests {
    /// Ogg's CRC of "OggS" is fixed (checked against libogg's table).
    @Test func crc() {
        #expect(OggOpus.crc32(Data("OggS".utf8)) == 0x5FB0_A94F)
    }

    /// Packets of any size (also over 255 bytes) come back unchanged, with the pre-skip.
    @Test func pagesRoundTrip() throws {
        let packets: [Data] = (0..<130).map { (n: Int) -> Data in
            let size: Int = n * 7 % 600 + 1
            return Data((0..<size).map { (i: Int) -> UInt8 in UInt8((i + n) % 256) })
        }
        let file = OggOpus.write(packets: packets, serial: 7)
        let read = try #require(OggOpus.read(file))
        #expect(read.packets == packets)
        #expect(read.preSkip == Int(OggOpus.preSkip))
        #expect(OggOpus.read(Data("not ogg".utf8)) == nil)
    }

    /// A file whose packets are empty or are not Opus is not played, and decoding it does not end the app.
    @Test func brokenFilesDoNotCrash() {
        let empty = OggOpus.write(packets: [Data(), Data(), Data()], serial: 7)
        #expect(OggOpus.read(empty)?.packets.count == 3)
        #expect(OggOpus.decode(empty) == nil) // nothing to decode
        let mixed = OggOpus.write(packets: [Data(), Data([0xFF, 0xFF, 0xFF]), Data()], serial: 7)
        _ = OggOpus.decode(mixed) // whatever the codec makes of it, the app goes on
        #expect(OggOpus.decode(Data("OggS".utf8) + Data(count: 40)) == nil)
    }

    /// One second of a tone encodes to Opus and decodes back to about one second of sound.
    @Test func encodeAndDecode() throws {
        let pcm = try #require(AVAudioPCMBuffer(pcmFormat: OggOpus.pcmFormat, frameCapacity: 48_000))
        pcm.frameLength = 48_000
        for i in 0..<48_000 { pcm.floatChannelData![0][i] = 0.4 * sin(Float(i) * 2 * .pi * 440 / 48_000) }
        let encoder = try #require(OpusEncoder())
        encoder.add(pcm)
        let file = encoder.finish()
        try? file.write(to: FileManager.default.temporaryDirectory.appendingPathComponent("purpie-voice-test.ogg")) // for checks with other decoders
        #expect(file.count > 1_000 && file.count < 20_000)
        let back = try #require(OggOpus.decode(file))
        #expect(abs(Int(back.frameLength) - 48_000) < 2_000)
        let peak = (0..<Int(back.frameLength)).map { abs(back.floatChannelData![0][$0]) }.max() ?? 0
        #expect(peak > 0.2)
    }
}
