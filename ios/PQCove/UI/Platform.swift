import SwiftUI

#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// The few places where the iOS and the Mac app need different system calls.
/// Views use these instead of branching on the platform themselves.
enum Platform {
    static func copy(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #else
        UIPasteboard.general.string = text
        #endif
    }

    /// A message arrived. `unread` is false when its conversation is on screen.
    @MainActor
    static func messageArrived(unread: Bool) {
        #if os(macOS)
        // Bounces the Dock icon once, and only while another app is in front.
        NSApp.requestUserAttention(.informationalRequest)
        #else
        if unread { UINotificationFeedbackGenerator().notificationOccurred(.success) }
        #endif
    }
}

extension Color {
    #if os(macOS)
    /// Behind the content; used to cut the online dot out of an avatar.
    static let surface = Color(nsColor: .windowBackgroundColor)
    /// Incoming bubbles and the message field.
    static let secondarySurface = Color(nsColor: .unemphasizedSelectedContentBackgroundColor)
    #else
    static let surface = Color(.systemBackground)
    static let secondarySurface = Color(.secondarySystemBackground)
    #endif
}

extension View {
    /// A small title in the navigation bar. The Mac has no large titles.
    func inlineTitle() -> some View {
        #if os(macOS)
        self
        #else
        navigationBarTitleDisplayMode(.inline)
        #endif
    }

    /// Input of a host name or address: taken as typed, URL keyboard on iOS.
    func addressInput() -> some View {
        #if os(macOS)
        autocorrectionDisabled()
        #else
        textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.URL)
        #endif
    }

    /// Input of a port number.
    func numberInput() -> some View {
        #if os(macOS)
        self
        #else
        keyboardType(.numberPad)
        #endif
    }

    /// Capitalises each word on the iOS keyboard, for a person's name.
    func nameInput() -> some View {
        #if os(macOS)
        autocorrectionDisabled()
        #else
        textInputAutocapitalization(.words)
            .autocorrectionDisabled()
        #endif
    }

    /// Size for content shown in a sheet. iOS sizes sheets itself; a Mac sheet
    /// is only as large as its content asks for.
    func sheetSize() -> some View {
        #if os(macOS)
        frame(minWidth: 480, idealWidth: 520, maxWidth: 640, minHeight: 480, idealHeight: 620)
        #else
        self
        #endif
    }
}
