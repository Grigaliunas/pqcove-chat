# PQCove for iOS

Native iOS client for PQCove Chat. It speaks wire protocol `pqcove/1.1` and
interoperates with the Python client in `src/pqcchat`: X25519 + ML-KEM-768 key
exchange, Ed25519 + ML-DSA-65 signatures, AES-256-GCM messages, and the same
9-digit pairing PIN on both sides.

Requires Xcode 27 and iOS 26 or later (CryptoKit's `MLKEM768` and `MLDSA65`).

## Layout

| Path | Contents |
| --- | --- |
| `PQCoveKit/` | Swift package: canonical JSON, handshake, session keys, framing, `PeerNode` (listener, dialer, Bonjour, heartbeat). No UI. |
| `PQCoveKit/Sources/pqcove-interop/` | Command-line peer for interoperability checks against the Python client. |
| `PQCove/` | SwiftUI app: onboarding, chats, peer verification, connect, security settings. |
| `project.yml` | XcodeGen definition. `PQCove.xcodeproj` is generated from it. |
| `scripts/release.sh` | Archive and upload to App Store Connect. |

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

## What the app stores

- Identity private keys: Keychain, `WhenUnlockedThisDeviceOnly`, never synced or backed up.
- Known peers and settings: Application Support, file protection `complete`, excluded from backup.
- Message history: off by default. When turned on it is sealed with AES-256-GCM
  under a key kept in the Keychain.

There is no server, account, analytics or tracking. `PrivacyInfo.xcprivacy`
declares no collected data.

## Release

```bash
scripts/release.sh --upload
```

Before the first upload:

1. Register the bundle ID `org.pqcove.chat` and create the app record in App
   Store Connect (the record cannot be created through the API).
2. Authenticate, either by adding the Apple ID in Xcode > Settings > Accounts
   or by setting `ASC_KEY_ID` and `ASC_ISSUER_ID` for an App Store Connect API key.
3. Answer the export compliance question for the build. The app uses
   encryption for its core purpose, so `ITSAppUsesNonExemptEncryption` is
   deliberately not preset in `Info.plist`.

Without `--upload` the script only writes the archive to
`~/Library/Developer/Xcode/Archives`, where Xcode's Organizer picks it up.
