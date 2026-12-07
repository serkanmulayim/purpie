import Foundation

/// A JSON value that keeps the order of object keys (sealed request bodies must match the server's byte for byte).
public enum JSON: Equatable, Sendable {
    case null // null
    case bool(Bool) // true or false
    case int(Int64) // a number without fraction or exponent
    case double(Double) // any other number
    case string(String) // text
    case array([JSON]) // list
    case object([(String, JSON)]) // keys in insertion order

    /// Values are equal when their contents are; object key order does not matter.
    public static func == (a: JSON, b: JSON) -> Bool {
        switch (a, b) {
        case (.null, .null): return true
        case let (.bool(x), .bool(y)): return x == y
        case let (.string(x), .string(y)): return x == y
        case let (.array(x), .array(y)): return x == y
        case let (.object(x), .object(y)):
            guard x.count == y.count else { return false }
            let other = Dictionary(y, uniquingKeysWith: { _, last in last })
            return x.allSatisfy { other[$0.0] == $0.1 }
        default:
            if let x = a.double, let y = b.double { return x == y }
            return false
        }
    }

    // MARK: - Reading

    /// The field [key] of an object, or nil.
    public subscript(key: String) -> JSON? {
        guard case let .object(pairs) = self else { return nil }
        return pairs.last(where: { $0.0 == key })?.1
    }

    /// Text of a string value (numbers and booleans as text too, like kotlinx's `content`).
    public var string: String? {
        switch self {
        case let .string(s): return s
        case let .int(n): return String(n)
        case let .double(d): return String(d)
        case let .bool(b): return b ? "true" : "false"
        default: return nil
        }
    }

    /// A number as Double, or nil.
    public var double: Double? {
        switch self {
        case let .int(n): return Double(n)
        case let .double(d): return d
        case let .string(s): return Double(s)
        default: return nil
        }
    }

    /// A number as Int64 (whole numbers only), or nil.
    public var int: Int64? {
        switch self {
        case let .int(n): return n
        case let .double(d): return d == d.rounded() && abs(d) < 9.2e18 ? Int64(d) : nil
        case let .string(s): return Int64(s)
        default: return nil
        }
    }

    /// A boolean, or nil.
    public var bool: Bool? {
        switch self {
        case let .bool(b): return b
        case let .string(s): return s == "true" ? true : (s == "false" ? false : nil)
        default: return nil
        }
    }

    /// Elements of an array, or nil.
    public var array: [JSON]? {
        if case let .array(items) = self { return items }
        return nil
    }

    /// Key-value pairs of an object, or nil.
    public var pairs: [(String, JSON)]? {
        if case let .object(p) = self { return p }
        return nil
    }

    /// A copy of this object with [key] set to [value] (replaced in place, or added at the end).
    public func with(_ key: String, _ value: JSON) -> JSON {
        guard case var .object(pairs) = self else { return self }
        if let i = pairs.firstIndex(where: { $0.0 == key }) { pairs[i].1 = value } else { pairs.append((key, value)) }
        return .object(pairs)
    }

    // MARK: - Parsing

    /// Parse JSON text; throws when it is not JSON.
    public static func parse(_ data: Data) throws -> JSON {
        var p = Parser(bytes: [UInt8](data))
        p.skipSpace()
        let value = try p.value()
        p.skipSpace()
        guard p.i == p.bytes.count else { throw JSONError.trailing }
        return value
    }

    /// Parse JSON text from a string.
    public static func parse(_ text: String) throws -> JSON { try parse(Data(text.utf8)) }

    // MARK: - Writing

    /// Compact JSON text, keys in order, escaped like kotlinx.serialization (non-ASCII kept as is).
    public var text: String {
        var out = ""
        write(&out)
        return out
    }

    /// Compact JSON as UTF-8 bytes.
    public var data: Data { Data(text.utf8) }

    /// Append this value's JSON text to [out].
    private func write(_ out: inout String) {
        switch self {
        case .null: out += "null"
        case let .bool(b): out += b ? "true" : "false"
        case let .int(n): out += String(n)
        case let .double(d):
            if d.isFinite, d == d.rounded(), abs(d) < 1e16 { out += String(format: "%.1f", d) } else { out += "\(d)" }
        case let .string(s): JSON.quote(s, into: &out)
        case let .array(items):
            out += "["
            for (n, item) in items.enumerated() {
                if n > 0 { out += "," }
                item.write(&out)
            }
            out += "]"
        case let .object(pairs):
            out += "{"
            for (n, (key, value)) in pairs.enumerated() {
                if n > 0 { out += "," }
                JSON.quote(key, into: &out)
                out += ":"
                value.write(&out)
            }
            out += "}"
        }
    }

    /// A string as a quoted JSON string.
    private static func quote(_ s: String, into out: inout String) {
        out += "\""
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            default:
                if scalar.value < 0x20 { out += String(format: "\\u%04x", scalar.value) } else { out.unicodeScalars.append(scalar) }
            }
        }
        out += "\""
    }
}

/// Why JSON text could not be read.
public enum JSONError: Error {
    case syntax(Int) // unexpected byte at this offset
    case trailing // text after the value
}

/// Builds an object literal in order: `obj(("a", 1), ("b", "x"))`.
public func obj(_ pairs: (String, JSON)...) -> JSON { .object(pairs) }

extension JSON: ExpressibleByStringLiteral, ExpressibleByIntegerLiteral, ExpressibleByBooleanLiteral,
    ExpressibleByFloatLiteral, ExpressibleByArrayLiteral, ExpressibleByNilLiteral {
    /// A string literal.
    public init(stringLiteral value: String) { self = .string(value) }
    /// An integer literal.
    public init(integerLiteral value: Int64) { self = .int(value) }
    /// A boolean literal.
    public init(booleanLiteral value: Bool) { self = .bool(value) }
    /// A floating-point literal.
    public init(floatLiteral value: Double) { self = .double(value) }
    /// An array literal.
    public init(arrayLiteral elements: JSON...) { self = .array(elements) }
    /// The null literal.
    public init(nilLiteral: ()) { self = .null }
}

/// A small recursive-descent JSON parser (keeps key order and tells integers from fractions).
private struct Parser {
    let bytes: [UInt8] // the text
    var i = 0 // read position
    var depth = 0 // objects and arrays open at the read position
    static let maxDepth = 200 // deeper text is refused: each level is one call, and too many end the app

    /// Skip spaces, tabs and line breaks.
    mutating func skipSpace() {
        while i < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 }
    }

    /// One value at the read position.
    mutating func value() throws -> JSON {
        guard i < bytes.count else { throw JSONError.syntax(i) }
        switch bytes[i] {
        case UInt8(ascii: "{"), UInt8(ascii: "["):
            guard depth < Self.maxDepth else { throw JSONError.syntax(i) }
            depth += 1
            defer { depth -= 1 }
            return bytes[i] == UInt8(ascii: "{") ? try object() : try array()
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "t"): try word("true"); return .bool(true)
        case UInt8(ascii: "f"): try word("false"); return .bool(false)
        case UInt8(ascii: "n"): try word("null"); return .null
        default: return try number()
        }
    }

    /// Expect the literal [w].
    mutating func word(_ w: String) throws {
        for c in w.utf8 {
            guard i < bytes.count, bytes[i] == c else { throw JSONError.syntax(i) }
            i += 1
        }
    }

    /// An object.
    mutating func object() throws -> JSON {
        i += 1
        var pairs: [(String, JSON)] = []
        skipSpace()
        if i < bytes.count, bytes[i] == UInt8(ascii: "}") { i += 1; return .object(pairs) }
        while true {
            skipSpace()
            guard i < bytes.count, bytes[i] == UInt8(ascii: "\"") else { throw JSONError.syntax(i) }
            let key = try string()
            skipSpace()
            guard i < bytes.count, bytes[i] == UInt8(ascii: ":") else { throw JSONError.syntax(i) }
            i += 1
            skipSpace()
            pairs.append((key, try value()))
            skipSpace()
            guard i < bytes.count else { throw JSONError.syntax(i) }
            if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
            if bytes[i] == UInt8(ascii: "}") { i += 1; return .object(pairs) }
            throw JSONError.syntax(i)
        }
    }

    /// An array.
    mutating func array() throws -> JSON {
        i += 1
        var items: [JSON] = []
        skipSpace()
        if i < bytes.count, bytes[i] == UInt8(ascii: "]") { i += 1; return .array(items) }
        while true {
            skipSpace()
            items.append(try value())
            skipSpace()
            guard i < bytes.count else { throw JSONError.syntax(i) }
            if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
            if bytes[i] == UInt8(ascii: "]") { i += 1; return .array(items) }
            throw JSONError.syntax(i)
        }
    }

    /// A quoted string (escapes decoded, surrogate pairs joined).
    mutating func string() throws -> String {
        i += 1
        var raw: [UInt8] = []
        while i < bytes.count {
            let c = bytes[i]
            i += 1
            if c == UInt8(ascii: "\"") { return String(decoding: raw, as: UTF8.self) }
            if c != UInt8(ascii: "\\") { raw.append(c); continue }
            guard i < bytes.count else { break }
            let e = bytes[i]
            i += 1
            switch e {
            case UInt8(ascii: "n"): raw.append(0x0A)
            case UInt8(ascii: "t"): raw.append(0x09)
            case UInt8(ascii: "r"): raw.append(0x0D)
            case UInt8(ascii: "b"): raw.append(0x08)
            case UInt8(ascii: "f"): raw.append(0x0C)
            case UInt8(ascii: "u"):
                var code = try hex4()
                // A high surrogate followed by \uDC00-\uDFFF forms one character.
                if (0xD800...0xDBFF).contains(code), i + 1 < bytes.count, bytes[i] == UInt8(ascii: "\\"),
                   bytes[i + 1] == UInt8(ascii: "u") {
                    let mark = i
                    i += 2
                    let low = try hex4()
                    if (0xDC00...0xDFFF).contains(low) {
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    } else {
                        // Not a low surrogate: the high one stands alone (U+FFFD below) and the second escape is
                        // read again by itself. Subtracting here would be below zero, which ends the app.
                        i = mark
                    }
                }
                raw.append(contentsOf: Array(String(UnicodeScalar(code).map(Character.init) ?? "\u{FFFD}").utf8))
            default: raw.append(e) // \" \\ \/
            }
        }
        throw JSONError.syntax(i)
    }

    /// Four hex digits of a \u escape.
    mutating func hex4() throws -> UInt32 {
        guard i + 4 <= bytes.count, let n = UInt32(String(decoding: bytes[i..<i + 4], as: UTF8.self), radix: 16)
        else { throw JSONError.syntax(i) }
        i += 4
        return n
    }

    /// A number: Int64 when it has no fraction or exponent and fits, else Double.
    mutating func number() throws -> JSON {
        let start = i
        while i < bytes.count, "+-0123456789.eE".utf8.contains(bytes[i]) { i += 1 }
        let text = String(decoding: bytes[start..<i], as: UTF8.self)
        guard !text.isEmpty else { throw JSONError.syntax(start) }
        if !text.contains(where: { ".eE".contains($0) }), let n = Int64(text) { return .int(n) }
        guard let d = Double(text) else { throw JSONError.syntax(start) }
        return .double(d)
    }
}
