import PQCoveKit
import SwiftUI
import UIKit

extension Color {
    static let brandNavy = Color("BrandNavy")
    /// Outgoing bubble: dark enough for white text in both appearances.
    static let bubbleOutgoing = Color(red: 0.031, green: 0.435, blue: 0.404)
}

struct AvatarView: View {
    let peer: PeerRecord
    var online = false
    var size: CGFloat = 44

    var body: some View {
        Text(peer.initial)
            .font(.system(size: size * 0.42, weight: .semibold, design: .rounded))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(Color.brandNavy, in: .circle)
            .overlay(alignment: .bottomTrailing) {
                if online {
                    Circle()
                        .fill(.green)
                        .frame(width: size * 0.28, height: size * 0.28)
                        .overlay(Circle().stroke(Color(.systemBackground), lineWidth: 2))
                }
            }
            .accessibilityHidden(true)
    }
}

/// Trust state as an icon plus words; never colour alone.
struct StatusLabel: View {
    let status: VerificationStatus

    var body: some View {
        Label(status.label, systemImage: status.symbol)
            .foregroundStyle(color)
    }

    private var color: Color {
        switch status {
        case .verified: .accentColor
        case .unverified: .orange
        case .blocked: .red
        }
    }
}

/// A long technical value (peer ID, fingerprint) that wraps instead of being
/// clipped, can be selected, and offers a copy button.
struct CopyableValue: View {
    let title: String
    let value: String
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.footnote)
                .foregroundStyle(.secondary)
            HStack(alignment: .top) {
                Text(value)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button {
                    UIPasteboard.general.string = value
                    copied = true
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .frame(width: 32, height: 32)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(copied ? "Copied \(title)" : "Copy \(title)")
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}

enum Format {
    /// `SHA256:AAAA-BBBB-…` broken into lines of four groups for comparing aloud.
    static func fingerprintLines(_ fingerprint: String) -> String {
        let body = fingerprint.hasPrefix("SHA256:") ? String(fingerprint.dropFirst(7)) : fingerprint
        let groups = body.split(separator: "-").map(String.init)
        let lines = stride(from: 0, to: groups.count, by: 4).map {
            groups[$0..<min($0 + 4, groups.count)].joined(separator: " ")
        }
        return lines.joined(separator: "\n")
    }

    static func time(_ date: Date) -> String {
        if Calendar.current.isDateInToday(date) {
            return date.formatted(date: .omitted, time: .shortened)
        }
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    static func relative(_ date: Date) -> String {
        if Calendar.current.isDateInToday(date) {
            return date.formatted(date: .omitted, time: .shortened)
        }
        if Calendar.current.isDateInYesterday(date) { return "Yesterday" }
        return date.formatted(date: .numeric, time: .omitted)
    }
}
