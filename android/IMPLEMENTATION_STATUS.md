# Implementation status

## Implemented foundation

- API 29 minimum; API 37 compile/target; Java 17; Gradle Kotlin DSL.
- English Jetpack Compose flows for home, Wi-Fi, Bluetooth, verification, chat, diagnostics, security, and about.
- Android manifest permissions, backup exclusion, screenshot hardening, and connected-device foreground service declaration.
- Selected-Wi-Fi address inspection, manual endpoint parser, explicit bind selection, TCP dialler/listener primitives, and system Wi-Fi IP settings action.
- Secure Bluetooth Classic RFCOMM dialler/listener using the fixed PQCove UUID.
- Transport-independent stream interface and domain state models.
- Python-compatible (`pqcove/1.1`) canonical JSON, base64url, 4-byte framing, frame limits, identity derivation, session derivation, SAS commitment, key-confirmation tag, pairing PIN, nonce construction, HKDF-SHA256, and AES-256-GCM primitives.
- Android Keystore AES-GCM private-key envelope storage primitive.
- Unit tests for canonical JSON, fragmented frames, identity derivation, endpoint forms, and session derivation against vectors shared with the Python client.

## Release blockers

The following specification items remain mandatory before production use:

1. Wire the full three-message handshake (`HELLO_INIT`, `HELLO_RESP`, `HELLO_CONFIRM`, including strict field validation, commitment check, and key confirmation) and the encrypted message loop into the connection manager.
2. Validate Bouncy Castle 1.84 ML-KEM-768 and ML-DSA-65 byte compatibility against the `pqcove/1.1` Python client, or replace it with pinned, hardened `liboqs` JNI as specified.
3. Implement durable identity creation, Room peer/session/message repositories, encrypted database handling, migrations, trust conflict detection, ACK tracking, replay termination, reconnect, heartbeat, and duplicate-session arbitration.
4. Add NSD discovery/advertisement and active Classic Bluetooth discovery with lifecycle-aware broadcast receivers.
5. Bind listener ownership and all active read loops to the foreground service rather than presentation state.
6. Add Python golden vectors and automated bidirectional interoperability tests, real-device RFCOMM tests, instrumentation/accessibility tests, fuzzing, SBOM, dependency verification, security scans, and release signing.

Release builds must fail closed until these gates are satisfied. No insecure PQC shim is included.
