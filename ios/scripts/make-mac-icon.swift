// Draws the macOS app icon from the square iOS artwork: the artwork fills a
// continuous-corner tile of 824 pt on a 1024 pt canvas, the shape and margins
// of Apple's macOS icon template, with a soft shadow below it.
//
//   icons=PQCove/Resources/Assets.xcassets/AppIcon.appiconset
//   swiftc -O -o /tmp/make-mac-icon scripts/make-mac-icon.swift
//   /tmp/make-mac-icon $icons/AppIcon-1024.png $icons
//
// Run it again whenever AppIcon-1024.png changes.
import AppKit
import SwiftUI

let arguments = CommandLine.arguments
guard arguments.count == 3, let source = NSImage(contentsOfFile: arguments[1]) else {
    FileHandle.standardError.write(Data("usage: make-mac-icon <source.png> <output directory>\n".utf8))
    exit(2)
}
let outputDirectory = URL(fileURLWithPath: arguments[2], isDirectory: true)

struct IconTile: View {
    let artwork: NSImage
    var body: some View {
        Image(nsImage: artwork)
            .resizable()
            .interpolation(.high)
            .frame(width: 824, height: 824)
            .clipShape(RoundedRectangle(cornerRadius: 185.4, style: .continuous))
            .shadow(color: .black.opacity(0.3), radius: 10, y: 10)
            .frame(width: 1024, height: 1024)
    }
}

@MainActor
func render(pixels: Int) -> Data? {
    let renderer = ImageRenderer(content: IconTile(artwork: source))
    renderer.scale = CGFloat(pixels) / 1024
    renderer.isOpaque = false
    guard let image = renderer.cgImage else { return nil }
    let bitmap = NSBitmapImageRep(cgImage: image)
    bitmap.size = NSSize(width: pixels, height: pixels)
    return bitmap.representation(using: .png, properties: [:])
}

MainActor.assumeIsolated {
    for pixels in [16, 32, 64, 128, 256, 512, 1024] {
        guard let data = render(pixels: pixels) else {
            FileHandle.standardError.write(Data("could not render \(pixels) px\n".utf8))
            exit(1)
        }
        let file = outputDirectory.appendingPathComponent("AppIcon-mac-\(pixels).png")
        try! data.write(to: file)
        print(file.lastPathComponent, data.count)
    }
}
