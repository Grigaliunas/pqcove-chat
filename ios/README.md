# PQCove for iOS and macOS

Native iOS and Mac clients for PQCove Chat, built from one set of sources. They
speak wire protocol `pqcove/1.1` and interoperate with the Python client in
`src/pqcchat`: X25519 + ML-KEM-768 key exchange, Ed25519 + ML-DSA-65
signatures, AES-256-GCM messages, and the same 9-digit pairing PIN on both sides.

Requires Xcode 27 and iOS 26 or macOS 26 or later (CryptoKit's `MLKEM768` and
`MLDSA65`).

## Layout

| Path | Contents |
| --- | --- |
| `PQCoveKit/` | Swift package: canonical JSON, handshake, session keys, framing, `PeerNode` (listener, dialer, Bonjour, heartbeat). No UI. |
| `PQCoveKit/Sources/pqcove-interop/` | Command-line peer for interoperability checks against the Python client. |
| `PQCove/` | SwiftUI app, shared by both platforms: onboarding, chats, peer verification, connect, security settings. `UI/Platform.swift` holds the calls that differ between UIKit and AppKit. |
| `PQCoveMac/` | What only the Mac app has: its main window (sidebar and detail) and menu commands. `Info.plist` and `PQCove.entitlements` there are written by XcodeGen. |
| `project.yml` | XcodeGen definition. `PQCove.xcodeproj` is generated from it. Targets `PQCove` (iOS) and `PQCoveMac` (macOS). |
| `scripts/release.sh` | Archive and upload to App Store Connect. |
| `scripts/mac-store-profile.py` | Fetches the Mac App Store provisioning profile, creating it if needed. |
| `scripts/make-mac-icon.swift` | Draws the Mac icon sizes from `AppIcon-1024.png`. |

## Build and test

```bash
xcodegen generate
```

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --package-path PQCoveKit
```

The package tests include vectors produced by the Python implementation
(session keys, pairing PIN, sealed chat and control frames) and two-node tests
over loopback TCP.

To try the app without a second device, open Connect and choose
"Start local echo peer". It starts a second identity inside the app and runs
the real handshake and encryption over the loopback interface.

## The Mac app

The Mac app is the same app in a Mac window: conversations, Connect and
Security in a sidebar, the selected one beside it. Closing the window quits it.
It is sandboxed, with only the two network entitlements (dial a peer, accept a
peer) and its own keychain group.

It shares the bundle ID `org.pqcove.chat` with the iOS app, so both are one
record in App Store Connect and one purchase for the user. Build numbers count
separately for each platform; the Mac target sets its own in `project.yml`.

Running a Mac build needs a provisioning profile, because the keychain group
is a restricted entitlement. Xcode makes a development profile by itself once
this Mac is registered as a development device in the developer account (it
offers to do that when you first run the `PQCoveMac` scheme with an account
signed in). `scripts/release.sh macos` does not need that: it signs with the
App Store profile.

## What the app stores

- Identity private keys: Keychain, `WhenUnlockedThisDeviceOnly`, never synced or backed up.
  On a Mac this is the data protection keychain; a Time Machine backup holds
  the keychain file, but the items cannot be used on another Mac.
- Known peers and settings: Application Support, file protection `complete`, excluded from backup.
  On a Mac that folder is inside the app's sandbox container.
- Message history: off by default. When turned on it is sealed with AES-256-GCM
  under a key kept in the Keychain.

There is no server, account, analytics or tracking. `PrivacyInfo.xcprivacy`
declares no collected data.

## Release

```bash
scripts/release.sh --upload
```

```bash
scripts/release.sh macos --upload
```

Before the first upload:

1. Register the bundle ID `org.pqcove.chat` and create the app record in App
   Store Connect (the record cannot be created through the API). The record
   needs the platform being uploaded: add macOS under "Add Platform", or
   create its first version through the API.
2. Authenticate, either by adding the Apple ID in Xcode > Settings > Accounts
   or by setting `ASC_KEY_ID` and `ASC_ISSUER_ID` for an App Store Connect API key.
   For the Mac app the keychain also needs the "Apple Distribution" and
   "3rd Party Mac Developer Installer" certificates, and the profile
   "PQCove Mac App Store" has to be installed; with an API key set the script
   installs it.
3. Export compliance is answered in `project.yml`: both targets set
   `ITSAppUsesNonExemptEncryption` to `false`, because the apps use only Apple
   CryptoKit. Revisit that if another crypto library is added.

Without `--upload` the script only writes the archive to
`~/Library/Developer/Xcode/Archives`, where Xcode's Organizer picks it up.
