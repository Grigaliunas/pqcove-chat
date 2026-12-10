import CryptoKit
import Foundation

public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes unpadded base64url and rejects every non-canonical spelling, so
    /// one byte string has exactly one accepted encoding.
    public static func decode(_ text: String) throws -> Data {
        let allowed = text.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
                true
            default:
                false
            }
        }
        guard allowed else { throw PQCoveError.validation("malformed base64url value") }
        var standard = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: standard), encode(data) == text else {
            throw PQCoveError.validation("non-canonical base64url value")
        }
        return data
    }
}

extension Data {
    var sha256: Data { Data(SHA256.hash(data: self)) }

    public var hexString: String { map { String(format: "%02x", $0) }.joined() }

    /// Comparison that takes the same time wherever the first difference is.
    func constantTimeEquals(_ other: Data) -> Bool {
        guard count == other.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(self, other) { difference |= left ^ right }
        return difference == 0
    }
}

enum PeerOrder {
    /// Python compares strings by code point; UTF-8 byte order is the same order.
    static func precedes(_ left: String, _ right: String) -> Bool {
        left.utf8.lexicographicallyPrecedes(right.utf8)
    }
}

public enum Timestamp {
    /// UTC time with second precision, e.g. `2026-12-08T12:00:00Z`.
    public static func now() -> String {
        Date().formatted(.iso8601)
    }
}

public enum TextSanitizer {
    public static let maxDisplayNameLength = 64

    private static let bidiControls: Set<Unicode.Scalar> = [
        "\u{061C}", "\u{200E}", "\u{200F}", "\u{202A}", "\u{202B}", "\u{202C}",
        "\u{202D}", "\u{202E}", "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}",
    ]
    private static let spaceLikeControls: Set<Unicode.Scalar> = [
        "\t", "\n", "\r", "\u{0B}", "\u{0C}", "\u{85}", "\u{2028}", "\u{2029}",
    ]

    /// Cleans text chosen by a remote peer before it is shown.
    ///
    /// Invisible bidirectional overrides are dropped (they can reorder text to
    /// spoof a name or a "verified" label) and other control characters become
    /// U+FFFD so tampering stays visible. With `keepLineBreaks` a message body
    /// keeps its newlines; a display name never does.
    public static func sanitize(_ value: String, maxLength: Int? = nil, keepLineBreaks: Bool = false) -> String {
        var cleaned = String.UnicodeScalarView()
        for scalar in value.unicodeScalars {
            if keepLineBreaks, scalar == "\n" || scalar == "\t" {
                cleaned.append(scalar)
            } else if spaceLikeControls.contains(scalar) {
                cleaned.append(" ")
            } else if bidiControls.contains(scalar) {
                continue
            } else if scalar.properties.generalCategory == .control {
                cleaned.append("\u{FFFD}")
            } else {
                cleaned.append(scalar)
            }
        }
        if let maxLength, cleaned.count > maxLength {
            var truncated = String.UnicodeScalarView(cleaned.prefix(maxLength - 1))
            truncated.append("\u{2026}")
            cleaned = truncated
        }
        return String(cleaned)
    }

    public static func displayName(_ value: String) -> String {
        sanitize(value, maxLength: maxDisplayNameLength)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
