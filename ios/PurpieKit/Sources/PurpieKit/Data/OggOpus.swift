import AVFoundation
import Foundation

/// Ogg pages for Opus audio (RFC 3533 framing, RFC 7845 mapping): voice messages travel as Ogg Opus, like on Android.
public enum OggOpus {
    public static let sampleRate = 48_000.0 // Opus always runs at 48 kHz
    public static let frameSamples: AVAudioFrameCount = 960 // 20 ms per packet
    public static let preSkip: UInt16 = 312 // decoder priming samples dropped at the start

    // MARK: - Writing

    /// An Ogg Opus file (mono) from encoded Opus packets of [frameSamples] each.
    public static func write(packets: [Data], serial: UInt32 = UInt32.random(in: 1...UInt32.max)) -> Data {
        var head = Data("OpusHead".utf8)
        head.append(1) // version
        head.append(1) // channels
        head.append(le16(preSkip))
        head.append(le32(UInt32(sampleRate)))
        head.append(le16(0)) // output gain
        head.append(0) // channel mapping family
        var tags = Data("OpusTags".utf8)
        let vendor = Data("Purpie".utf8)
        tags.append(le32(UInt32(vendor.count)))
        tags.append(vendor)
        tags.append(le32(0)) // no user comments
        var out = Data()
        var sequence: UInt32 = 0
        out.append(page([head], granule: 0, serial: serial, sequence: &sequence, flags: 0x02))
        out.append(page([tags], granule: 0, serial: serial, sequence: &sequence, flags: 0))
        // Audio: up to 50 packets (1 s) per page, within the 255 lacing values a page may hold.
        var granule: Int64 = 0
        var batch: [Data] = []
        var lacing = 0
        for (i, p) in packets.enumerated() {
            let need = p.count / 255 + 1
            if !batch.isEmpty, batch.count == 50 || lacing + need > 255 {
                out.append(page(batch, granule: granule, serial: serial, sequence: &sequence, flags: 0))
                batch = []
                lacing = 0
            }
            batch.append(p)
            lacing += need
            granule += Int64(frameSamples)
            if i == packets.count - 1 {
                out.append(page(batch, granule: granule, serial: serial, sequence: &sequence, flags: 0x04))
            }
        }
        if packets.isEmpty { out.append(page([], granule: 0, serial: serial, sequence: &sequence, flags: 0x04)) }
        return out
    }

    /// One Ogg page holding whole [packets].
    private static func page(_ packets: [Data], granule: Int64, serial: UInt32, sequence: inout UInt32, flags: UInt8) -> Data {
        var segments: [UInt8] = []
        for p in packets {
            segments += [UInt8](repeating: 255, count: p.count / 255)
            segments.append(UInt8(p.count % 255))
        }
        var h = Data("OggS".utf8)
        h.append(0) // version
        h.append(flags) // 0x02 first page, 0x04 last page
        h.append(le64(UInt64(bitPattern: granule)))
        h.append(le32(serial))
        h.append(le32(sequence))
        h.append(le32(0)) // CRC, filled in below
        h.append(UInt8(segments.count))
        h.append(contentsOf: segments)
        for p in packets { h.append(p) }
        let crc = crc32(h)
        h.replaceSubrange(22..<26, with: le32(crc))
        sequence += 1
        return h
    }

    // MARK: - Reading

    /// The Opus packets and pre-skip of an Ogg Opus file; nil when it is not one.
    public static func read(_ data: Data) -> (packets: [Data], preSkip: Int)? {
        let b = [UInt8](data)
        var i = 0
        var packets: [Data] = []
        var partial = Data()
        while i + 27 <= b.count {
            guard b[i] == 0x4F, b[i + 1] == 0x67, b[i + 2] == 0x67, b[i + 3] == 0x53 else { return nil }
            let count = Int(b[i + 26])
            guard i + 27 + count <= b.count else { return nil }
            let table = b[(i + 27)..<(i + 27 + count)]
            var pos = i + 27 + count
            for lace in table {
                guard pos + Int(lace) <= b.count else { return nil }
                partial.append(contentsOf: b[pos..<pos + Int(lace)])
                pos += Int(lace)
                if lace < 255 { // a packet ends here
                    packets.append(partial)
                    partial = Data()
                }
            }
            i = pos
        }
        guard packets.count >= 2, packets[0].starts(with: Data("OpusHead".utf8)), packets[0].count >= 12 else { return nil }
        let skip = Int(packets[0][packets[0].startIndex + 10]) | Int(packets[0][packets[0].startIndex + 11]) << 8
        return (Array(packets.dropFirst(2)), skip)
    }

    // MARK: - Encoding and decoding (Apple's Opus codec)

    /// The Opus stream format (mono, 48 kHz, 20 ms packets).
    public static var opusFormat: AVAudioFormat {
        var desc = AudioStreamBasicDescription(mSampleRate: sampleRate, mFormatID: kAudioFormatOpus, mFormatFlags: 0,
                                               mBytesPerPacket: 0, mFramesPerPacket: frameSamples, mBytesPerFrame: 0,
                                               mChannelsPerFrame: 1, mBitsPerChannel: 0, mReserved: 0)
        return AVAudioFormat(streamDescription: &desc)!
    }

    /// The PCM format the codec works with (mono float, 48 kHz).
    public static var pcmFormat: AVAudioFormat {
        AVAudioFormat(commonFormat: .pcmFormatFloat32, sampleRate: sampleRate, channels: 1, interleaved: false)!
    }

    /// Decode an Ogg Opus file to mono 48 kHz PCM (pre-skip removed); nil when it cannot be read.
    public static func decode(_ data: Data) -> AVAudioPCMBuffer? {
        // Empty packets are left out: an empty packet has no bytes to hand to the codec (its address is nil).
        guard let (all, skip) = read(data), case let packets = all.filter({ !$0.isEmpty }), !packets.isEmpty,
              let converter = AVAudioConverter(from: opusFormat, to: pcmFormat) else { return nil }
        let total = AVAudioFrameCount(packets.count) * frameSamples
        guard let out = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: total) else { return nil }
        let maxSize = packets.map(\.count).max() ?? 1
        var index = 0
        while index < packets.count {
            guard let chunk = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: frameSamples * 50) else { return nil }
            var err: NSError?
            let status = converter.convert(to: chunk, error: &err) { _, inputStatus in
                guard index < packets.count else {
                    inputStatus.pointee = .endOfStream
                    return nil
                }
                let packet = packets[index]
                index += 1
                let buf = AVAudioCompressedBuffer(format: opusFormat, packetCapacity: 1, maximumPacketSize: maxSize)
                guard let descriptions = buf.packetDescriptions else {
                    inputStatus.pointee = .endOfStream
                    return nil
                }
                packet.withUnsafeBytes { bytes in
                    if let base = bytes.baseAddress { buf.data.copyMemory(from: base, byteCount: packet.count) }
                }
                descriptions[0] = AudioStreamPacketDescription(mStartOffset: 0, mVariableFramesInPacket: 0,
                                                               mDataByteSize: UInt32(packet.count))
                buf.packetCount = 1
                buf.byteLength = UInt32(packet.count)
                inputStatus.pointee = .haveData
                return buf
            }
            if status == .error { return nil }
            append(chunk, to: out)
            if status == .endOfStream { break }
        }
        // Drop the priming samples at the start.
        let keep = Int(out.frameLength) - skip
        guard keep > 0, let trimmed = AVAudioPCMBuffer(pcmFormat: pcmFormat, frameCapacity: AVAudioFrameCount(keep)) else { return out }
        memcpy(trimmed.floatChannelData![0], out.floatChannelData![0].advanced(by: skip), keep * MemoryLayout<Float>.size)
        trimmed.frameLength = AVAudioFrameCount(keep)
        return trimmed
    }

    /// Append [src]'s frames to [dst] (as far as it has room).
    private static func append(_ src: AVAudioPCMBuffer, to dst: AVAudioPCMBuffer) {
        let n = min(Int(src.frameLength), Int(dst.frameCapacity - dst.frameLength))
        guard n > 0 else { return }
        memcpy(dst.floatChannelData![0].advanced(by: Int(dst.frameLength)), src.floatChannelData![0], n * MemoryLayout<Float>.size)
        dst.frameLength += AVAudioFrameCount(n)
    }

    // MARK: - Bytes

    /// CRC-32 of Ogg (polynomial 0x04C11DB7, no reflection, initial value 0).
    static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0
        for byte in data {
            crc ^= UInt32(byte) << 24
            for _ in 0..<8 { crc = crc & 0x8000_0000 != 0 ? (crc << 1) ^ 0x04C1_1DB7 : crc << 1 }
        }
        return crc
    }

    /// Little-endian 16-bit.
    private static func le16(_ v: UInt16) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }

    /// Little-endian 32-bit.
    private static func le32(_ v: UInt32) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }

    /// Little-endian 64-bit.
    private static func le64(_ v: UInt64) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
}

/// Encodes mono 48 kHz PCM into Opus packets as it arrives (voice recording).
public final class OpusEncoder {
    private let converter: AVAudioConverter // PCM → Opus
    private var pending: [AVAudioPCMBuffer] = [] // PCM not yet encoded
    public private(set) var packets: [Data] = [] // encoded packets so far

    /// A new encoder at [bitRate] bits per second; nil when the system has no Opus encoder.
    public init?(bitRate: Int = 32_000) {
        guard let c = AVAudioConverter(from: OggOpus.pcmFormat, to: OggOpus.opusFormat) else { return nil }
        c.bitRate = bitRate
        converter = c
    }

    /// Add PCM in [OggOpus.pcmFormat] and encode what fills whole packets.
    public func add(_ buffer: AVAudioPCMBuffer) {
        pending.append(buffer)
        drain(ending: false)
    }

    /// Encode the rest and return the whole recording as Ogg Opus.
    public func finish() -> Data {
        drain(ending: true)
        return OggOpus.write(packets: packets)
    }

    /// Run the converter over the pending PCM.
    private func drain(ending: Bool) {
        while true {
            let out = AVAudioCompressedBuffer(format: OggOpus.opusFormat, packetCapacity: 8,
                                              maximumPacketSize: converter.maximumOutputPacketSize)
            var err: NSError?
            let status = converter.convert(to: out, error: &err) { _, inputStatus in
                if let next = self.pending.first {
                    self.pending.removeFirst()
                    inputStatus.pointee = .haveData
                    return next
                }
                inputStatus.pointee = ending ? .endOfStream : .noDataNow
                return nil
            }
            for i in 0..<Int(out.packetCount) {
                let d = out.packetDescriptions![i]
                packets.append(Data(bytes: out.data.advanced(by: Int(d.mStartOffset)), count: Int(d.mDataByteSize)))
            }
            if status != .haveData || out.packetCount == 0 { return }
        }
    }
}
