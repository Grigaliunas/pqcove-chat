# PQCove Chat for Android
## Technical Specification

**Document version:** 1.0 Draft  
**Date:** 12 July 2026  
**Baseline implementation:** PQCove Chat Python client speaking `pqcove/1.1` (the first release after 0.2.1)  
**Wire protocol:** `pqcove/1.1` — not interoperable with `pqcove/1.0` (PQCove Chat 0.2.1 and earlier)  
**Target platform:** Android OS  
**License:** Quantum General Public License (QGPL) v3.0 — Quantum-Safe Edition  
**Document status:** Implementation-ready specification

---

## 1. Purpose

This document defines the technical requirements for an Android implementation of PQCove Chat. The Android application shall preserve protocol compatibility with the supplied Python implementation, while adding native Android user experience, lifecycle management, Wi-Fi connectivity, Bluetooth connectivity, local IP address visibility, and manual endpoint configuration.

The product is a peer-to-peer encrypted messenger. Each Android device shall be capable of acting as both:

1. a **listener/server**, accepting an incoming peer connection; and
2. a **client**, initiating a connection to another peer.

The words **MUST**, **MUST NOT**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative.

---

## 2. Product objectives

The Android application shall:

- implement the existing PQCove `pqcove/1.1` protocol without changing its signed or encrypted data structures;
- support Android-to-Android communication over Wi-Fi;
- support Android-to-Python PQCove communication over Wi-Fi/TCP with Python builds that speak `pqcove/1.1`;
- support Android-to-Android communication over Bluetooth Classic RFCOMM;
- allow the user to see the device's currently assigned local IP addresses;
- allow the user to enter or edit a remote peer's IP address and port;
- allow the user to select a local source/bind address from addresses already assigned to the Android device;
- provide a system-settings action for configuring a static Wi-Fi IP address where the Android device and vendor support that screen;
- preserve hybrid classical and post-quantum cryptographic protection;
- provide explicit peer verification through the pairing PIN and identity fingerprint;
- store private identity material and local metadata securely;
- operate without a central messaging server, cloud account, or mandatory Internet access.

---

## 3. Scope and compatibility matrix

| Connection scenario | Required status | Notes |
|---|---:|---|
| Android ↔ Android over the same Wi-Fi/LAN | Required | TCP byte-stream transport; manual IP and optional discovery |
| Android ↔ Python PQCove (`pqcove/1.1` builds) over Wi-Fi/LAN | Required | Exact `pqcove/1.1` wire compatibility |
| Android ↔ Android over Bluetooth Classic | Required | Secure RFCOMM socket; same PQCove framing and crypto protocol |
| Android ↔ Python over Bluetooth | Out of scope for v1 | Requires a compatible Bluetooth transport adapter in the Python application |
| Communication over mobile Internet | Not required | No relay, rendezvous server, NAT traversal, or port forwarding automation |
| Wi-Fi Direct | Future option | Not required for the first release |
| Bluetooth Low Energy GATT transport | Out of scope for v1 | RFCOMM is the normative Bluetooth transport |
| Group chat, file transfer, voice, video | Out of scope for v1 | Text messages only |
| Multi-device identity synchronisation | Out of scope for v1 | One local identity per installation |

---

## 4. Platform baseline

### 4.1 Android configuration

The recommended build baseline is:

- **Language:** Kotlin;
- **UI:** Jetpack Compose and Material 3;
- **Minimum SDK:** Android 10 / API 29;
- **Compile SDK:** API 37;
- **Target SDK:** API 37;
- **JVM target:** Java 17;
- **Native build:** Android NDK with CMake;
- **Primary ABIs:** `arm64-v8a` and `x86_64`;
- **Optional ABI:** `armeabi-v7a`, only if required by the deployment environment;
- **Build system:** Gradle Kotlin DSL;
- **Dependency injection:** Hilt or an equivalent compile-time DI framework;
- **Concurrency:** Kotlin Coroutines and Flow;
- **Structured local storage:** Room;
- **Preferences:** DataStore.

API 29 is a recommended minimum rather than a protocol requirement. Lowering it shall require a separate compatibility and security assessment.

### 4.2 Application identity

The final Android application ID shall be assigned before release. A working placeholder may be:

```text
org.pqcove.chat
```

Release, debug, and test builds shall use distinct application IDs and independent data stores.

### 4.3 Release flavours

At least two build flavours shall be provided:

- **release:** real ML-KEM-768 and ML-DSA-65 only; no development cryptographic shim;
- **debug:** diagnostic tooling may be enabled, but any insecure cryptographic shim must require an explicit build-time flag, use a separate application ID, display a permanent warning, and be impossible to enable in a release package.

---

## 5. System architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                    Jetpack Compose UI                        │
│ Home · Connect · Peers · Verification · Chat · Settings      │
└──────────────────────────────┬───────────────────────────────┘
                               │
┌──────────────────────────────▼───────────────────────────────┐
│                  Application / Use Cases                     │
│ Identity · Listen · Discover · Connect · Verify · Send       │
└───────────────┬──────────────────────────────┬───────────────┘
                │                              │
┌───────────────▼──────────────┐   ┌──────────▼───────────────┐
│     Peer / Session Manager   │   │ Android Platform Adapter │
│ state, deduplication, ACK,   │   │ permissions, lifecycle,  │
│ replay state, reconnect      │   │ notification, network    │
└───────────────┬──────────────┘   └──────────┬───────────────┘
                │                              │
┌───────────────▼──────────────────────────────▼───────────────┐
│                     Protocol Engine                          │
│ framing · canonical JSON · handshake · message protection    │
└───────────────┬──────────────────────────────┬───────────────┘
                │                              │
┌───────────────▼──────────────┐   ┌──────────▼───────────────┐
│       Crypto Provider        │   │    Transport Provider    │
│ ML-KEM · ML-DSA · X25519 ·   │   │ Wi-Fi TCP · BT RFCOMM    │
│ Ed25519 · HKDF · AES-GCM     │   │ ordered byte streams     │
└───────────────┬──────────────┘   └──────────┬───────────────┘
                │                              │
┌───────────────▼──────────────────────────────▼───────────────┐
│                 Secure Persistence Layer                     │
│ Android Keystore · encrypted Room database · audit metadata  │
└──────────────────────────────────────────────────────────────┘
```

### 5.1 Mandatory modules

The project shall be separated into the following modules or equivalent packages:

1. `app` — Android application and navigation;
2. `ui` — Compose screens, components, accessibility, and presentation state;
3. `domain` — identities, peers, endpoints, sessions, messages, and use cases;
4. `protocol` — protocol constants, canonical JSON, frames, handshake, KDF, message encryption, and validation;
5. `crypto-api` — transport-independent cryptographic interfaces;
6. `crypto-native` — JNI bridge to post-quantum and, where selected, classical native cryptography;
7. `transport-api` — common ordered byte-stream abstraction;
8. `transport-wifi` — TCP listener, TCP dialler, NSD discovery, and IP handling;
9. `transport-bluetooth` — RFCOMM listener, dialler, and device discovery;
10. `storage` — Room, encrypted key envelopes, migrations, and repositories;
11. `service` — foreground connection service and notifications;
12. `interop-tests` — protocol vectors and Android/Python integration tests.

The protocol and crypto modules shall not depend on Compose, Activity, Service, or Android navigation classes.

---

## 6. Core domain model

### 6.1 Transport types

```kotlin
enum class TransportType {
    WIFI_TCP,
    BLUETOOTH_RFCOMM
}
```

### 6.2 Endpoint model

```kotlin
sealed interface PeerEndpoint {
    data class Wifi(
        val host: String,
        val port: Int,
        val localBindAddress: String? = null,
        val networkHandle: Long? = null
    ) : PeerEndpoint

    data class Bluetooth(
        val deviceAddress: String,
        val deviceName: String?,
        val serviceUuid: String
    ) : PeerEndpoint
}
```

### 6.3 Common transport abstraction

Both Wi-Fi and Bluetooth transports shall expose a reliable, ordered, bidirectional byte stream to the protocol engine.

```kotlin
interface TransportConnection : Closeable {
    val transportType: TransportType
    val remoteEndpoint: PeerEndpoint
    val input: InputStream
    val output: OutputStream
    val isOpen: StateFlow<Boolean>
}

interface TransportListener : Closeable {
    val transportType: TransportType
    val localDescription: StateFlow<String>
    suspend fun accept(): TransportConnection
}
```

Transport-specific metadata shall not be added to `HELLO_INIT`, `HELLO_RESP`, encrypted messages, signed content, KDF inputs, or session identifiers in protocol version 1.1.

---

## 7. Functional requirements

### 7.1 Identity

**FR-ID-001** — On first launch, the application shall request a display name and generate one local PQCove identity.

**FR-ID-002** — The identity shall contain:

- one Ed25519 key pair;
- one ML-DSA-65 key pair;
- a derived `peer_id`;
- a derived SHA-256 fingerprint;
- creation timestamp and local key-envelope version.

**FR-ID-003** — The application shall show the local:

- display name;
- peer ID;
- full fingerprint;
- abbreviated fingerprint for visual scanning;
- public algorithm suite.

**FR-ID-004** — Private keys shall never be displayed, copied to the clipboard, written to logs, included in analytics, or placed in Android backups.

**FR-ID-005** — Identity deletion shall require explicit confirmation and shall warn that previously verified peers will observe an identity change.

### 7.2 Transport selection

**FR-TR-001** — The Connect screen shall provide two primary choices:

- **Wi-Fi / Local Network**;
- **Bluetooth**.

**FR-TR-002** — The selected transport shall be visible in the active session header and persistent notification.

**FR-TR-003** — The cryptographic handshake and message protocol shall run for every transport. Bluetooth link encryption shall not replace PQCove application-layer encryption.

### 7.3 Peer verification

**FR-VR-001** — A new peer shall initially have the state `unverified`.

**FR-VR-002** — After a successful cryptographic handshake, both peers shall display:

- remote display name;
- remote peer ID;
- remote identity fingerprint;
- session algorithm suite;
- 9-digit pairing PIN in `XXX-XXX-XXX` format.

**FR-VR-003** — The user shall confirm the PIN and fingerprint through an out-of-band comparison before marking the peer `verified`.

**FR-VR-004** — The secure default shall disable the message composer for an unverified peer. A policy setting may allow unverified messaging, but it shall be disabled by default and visibly warn the user.

**FR-VR-005** — If a known peer ID presents changed public identity keys or a changed fingerprint, the connection shall be terminated and the peer shall be placed in `blocked` or `identity_changed` state pending manual review.

### 7.4 Messaging

**FR-MSG-001** — Version 1 shall support UTF-8 text messages only.

**FR-MSG-002** — The recommended outbound body limit is 64 KiB of UTF-8 data. The wire decoder shall enforce the protocol frame maximum of 2 MiB.

**FR-MSG-003** — A message shall have local UI states:

- queued;
- encrypting;
- sent to socket;
- acknowledged;
- failed.

Protocol 1.1 ACK frames are encrypted and authenticated with the session key (section 13.5), so `acknowledged` means that the peer holding the session keys decrypted the message with that counter. It shall not be presented as non-repudiation or proof that a human read the message.

**FR-MSG-004** — Plaintext message history shall be disabled by default. When disabled, the database may retain ciphertext and minimal delivery metadata but shall not retain the body after the UI no longer requires it. Retained transport ciphertext cannot be decrypted later, because session keys are never stored.

**FR-MSG-005** — Enabling plaintext history shall require an explicit user choice and shall explain the local-device exposure risk. A retained body shall be stored only in encrypted form (section 16), never as plain text.

### 7.5 Peer management

**FR-PEER-001** — The application shall store peer records with these trust states:

- `unverified`;
- `verified`;
- `blocked`.

**FR-PEER-002** — Each peer record shall support multiple last-known endpoints, including Wi-Fi and Bluetooth endpoints.

**FR-PEER-003** — The peer detail screen shall provide:

- Connect;
- Disconnect;
- Verify / re-verify;
- Block / unblock;
- edit Wi-Fi host and port;
- forget endpoint;
- delete peer record.

---

## 8. Wi-Fi and local-network transport

### 8.1 TCP listener

**FR-WIFI-001** — The Android application shall implement a TCP listener.

**FR-WIFI-002** — The default listener port shall be `7443`.

**FR-WIFI-003** — The user shall be able to change the listener port to any valid value from `1` to `65535`, subject to platform and network policy.

**FR-WIFI-004** — The default bind mode shall be **All eligible local addresses**. The application shall bind to the selected Android `Network` and listen on the configured port.

**FR-WIFI-005** — The application shall support an optional explicit local bind address selected only from addresses currently assigned to the selected network interface.

**FR-WIFI-006** — The UI shall show the actual listener state:

```text
Listening
Transport: Wi-Fi TCP
IPv4: 192.168.1.20
IPv6: 2001:db8:1234::20
Port: 7443
Share endpoint: 192.168.1.20:7443
```

If the application listens on multiple addresses, every usable address shall be shown separately.

### 8.2 Manual remote endpoint

**FR-WIFI-010** — The user shall be able to enter a remote endpoint manually.

Accepted forms shall include:

```text
192.168.1.30
192.168.1.30:7443
pqcove-device.local
pqcove-device.local:7443
[2001:db8::30]:7443
[fe80::30%wlan0]:7443
```

When the port is omitted, `7443` shall be used.

**FR-WIFI-011** — The application shall validate:

- IPv4 syntax;
- IPv6 syntax and bracket notation when a port is present;
- hostname length and allowed syntax;
- port range;
- absence of control characters and whitespace injection.

**FR-WIFI-012** — A saved endpoint shall be editable before connection and from the peer detail screen.

**FR-WIFI-013** — DNS resolution and socket creation shall occur on the selected Android `Network`, not through an unrelated active network.

### 8.3 IP-address visibility and configuration

The application shall distinguish four different operations that are commonly described as “setting an IP.”

#### A. Display the current device IP

**FR-IP-001** — The application shall display all usable IPv4 and IPv6 addresses assigned to the selected Wi-Fi network.

**FR-IP-002** — The implementation shall obtain addresses from `ConnectivityManager`, `Network`, and `LinkProperties`. It shall not use the deprecated `WifiInfo.getIpAddress()` method.

**FR-IP-003** — The UI shall identify:

- selected network transport;
- interface name when available;
- IPv4 address and prefix length;
- global or unique-local IPv6 address and prefix length;
- link-local IPv6 address, including its scope when required;
- default route availability;
- listener port.

Loopback, unspecified, multicast, and unusable tentative addresses shall not be offered as shareable peer endpoints.

#### B. Set the remote peer IP

**FR-IP-010** — The Connect screen shall provide a clear **Peer IP or hostname** field and **Port** field.

**FR-IP-011** — The last valid manual endpoint may be saved as a named endpoint, for example `Office phone`, `Lab tablet`, or `Alice`.

#### C. Select the local source/bind IP

**FR-IP-020** — An advanced setting shall allow selection of one address already assigned to the device as the local bind address.

**FR-IP-021** — The application shall refuse a bind address that is not present in current `LinkProperties` for the selected network.

**FR-IP-022** — When the selected address disappears after a Wi-Fi change, the listener shall stop, explain the reason, and offer automatic rebind.

#### D. Configure a static IP for the Android Wi-Fi network

**FR-IP-030** — A standard third-party build shall not claim to directly assign or silently change the Android Wi-Fi interface IP address.

**FR-IP-031** — The app shall provide an **Open Wi-Fi IP settings** action using `Settings.ACTION_WIFI_IP_SETTINGS` when available. If no matching settings activity exists, it shall fall back to `Settings.ACTION_WIFI_SETTINGS`.

**FR-IP-032** — The UI shall explain that the static address is configured by the user in Android system settings and may be restricted by the device manufacturer, enterprise policy, or network administrator.

#### E. Advertised endpoint override

**FR-IP-040** — An optional **Advertised address override** may be provided for display, copy/share, or local discovery metadata.

**FR-IP-041** — An advertised override shall not be treated as a local bind address unless it is actually assigned to the selected interface.

**FR-IP-042** — The UI shall warn when the advertised address is not locally assigned:

```text
This address will be shared with peers, but it is not assigned to this device.
The listener may be unreachable unless routing or port forwarding is configured externally.
```

### 8.4 Local service discovery

**FR-WIFI-020** — The application should support Android Network Service Discovery (NSD/mDNS) for convenience on the same LAN.

Recommended service values:

```text
Service type: _pqcove._tcp.
Instance name: PQCove-<short-peer-id>
Port: actual listener port
TXT pv: 1.0
TXT t: wifi
```

**FR-WIFI-021** — Discovery results shall be treated only as candidate network locations. They shall never establish trust. Identity authentication shall occur exclusively through the signed PQCove handshake and user verification.

**FR-WIFI-022** — Manual IP entry shall remain available even when discovery is disabled, unavailable, or denied.

### 8.5 Wi-Fi connection lifecycle

**FR-WIFI-030** — TCP connect timeout shall default to 10 seconds.

**FR-WIFI-031** — Handshake timeout shall default to 15 seconds.

**FR-WIFI-032** — Automatic reconnect, when enabled, shall use exponential backoff starting at 2 seconds and capped at 60 seconds, with bounded random jitter.

**FR-WIFI-033** — A network change callback shall update displayed addresses and connection state in real time.

**FR-WIFI-034** — The app shall not move an established socket silently to another network. A changed route shall trigger reconnection and a fresh cryptographic session.

---

## 9. Bluetooth transport

### 9.1 Transport choice

Bluetooth version 1 shall use **Bluetooth Classic RFCOMM**, because it exposes a reliable stream interface compatible with PQCove's existing length-prefixed protocol.

The fixed service parameters shall be:

```text
Service name: PQCove
Service UUID: b9cae3a1-fe3d-5840-8e4d-d5535ccec214
Transport: secure RFCOMM
```

The UUID is a stable project UUID and shall not be regenerated per installation.

### 9.2 Listener and outbound connection

**FR-BT-001** — Listener mode shall create a secure RFCOMM server socket using the fixed service name and UUID.

**FR-BT-002** — Client mode shall connect to the same service UUID on a selected remote Bluetooth device.

**FR-BT-003** — The application shall support:

- already paired devices;
- discovery of nearby Bluetooth Classic devices;
- OS-mediated pairing when required;
- selection by device name and address;
- an incoming connection state with a user-visible notification.

**FR-BT-004** — Active Bluetooth discovery shall be cancelled before initiating RFCOMM connection, to avoid connection degradation.

**FR-BT-005** — Bluetooth device name and MAC-style address are transport metadata only and shall not be used as the PQCove identity.

**FR-BT-006** — The same 4-byte frame prefix, canonical JSON, handshake, KDF, and AES-GCM message format used on Wi-Fi shall be used without modification on RFCOMM.

### 9.3 Bluetooth UI behaviour

The Bluetooth connection screen shall show:

```text
Transport: Bluetooth Classic
Device: Pixel Tablet
Device address: XX:XX:XX:XX:XX:XX
Service: PQCove
PQCove peer ID: available after handshake
Verification: Unverified / Verified / Blocked
```

Bluetooth has no application-level IP address. When Bluetooth is selected, the IP field shall be hidden or labelled **Not applicable for Bluetooth**.

### 9.4 Bluetooth limits

The first release shall be tested and supported with one active RFCOMM peer at a time. The internal transport interface may support future multiple-peer operation.

Bluetooth-to-Python interoperability is not part of the first Android release unless the Python application receives a matching RFCOMM adapter. Protocol compatibility alone does not create a Bluetooth transport on the Python host.

---

## 10. PQCove wire protocol compatibility

### 10.1 Protocol constants

| Item | Required value |
|---|---|
| Protocol version | `1.1` |
| Protocol label | `pqcove/1.1` |
| Default TCP port | `7443` |
| Maximum frame payload | `2 * 1024 * 1024` bytes |
| KEM | `ML-KEM-768` |
| PQ signature | `ML-DSA-65` |
| Classical signature | `Ed25519` |
| Classical key exchange | `X25519` |
| AEAD | `AES-256-GCM` |
| KDF | `HKDF-SHA256` |
| Suite label | `X25519+ML-KEM-768/Ed25519+ML-DSA-65/AES-256-GCM` |

ML-KEM-768 and ML-DSA-65 correspond to the NIST-standardised ML-KEM and ML-DSA families. The Android implementation shall use byte-compatible final algorithm variants, not obsolete pre-standard aliases, unless an interoperability migration layer is explicitly introduced.

### 10.2 Message types

```text
pqcove.hello_init.v1
pqcove.hello_resp.v1
pqcove.hello_confirm.v1
pqcove.msg.v1
pqcove.ack.v1
pqcove.ping.v1
pqcove.pong.v1
pqcove.error.v1
pqcove.plaintext_message.v1
```

### 10.3 Wire framing

Every frame shall be encoded as:

```text
+----------------------+------------------------------+
| 4-byte length N      | N bytes UTF-8 JSON payload   |
| unsigned, big-endian |                              |
+----------------------+------------------------------+
```

Requirements:

- length is the JSON payload size only;
- zero-length payloads shall be rejected;
- any length greater than 2 MiB shall be rejected before allocation;
- a partial read shall continue until exactly four header bytes and then exactly `N` payload bytes are obtained;
- EOF during a frame shall close the connection;
- the decoder shall reject invalid UTF-8, invalid JSON, non-object top-level JSON, and unsupported `type` values.

### 10.4 Canonical JSON

All data that is signed, hashed, used as AAD, or encrypted as a structured plaintext shall use the Python-compatible canonical JSON representation:

- UTF-8 encoding;
- JSON object keys sorted lexicographically;
- compact separators `,` and `:`;
- no insignificant whitespace;
- Unicode characters encoded directly rather than forced into ASCII escape sequences;
- integers represented as JSON integers;
- no floating-point values in protocol structures;
- no duplicate keys;
- no `NaN`, positive infinity, or negative infinity.

Equivalent Python reference behaviour:

```python
json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

The Kotlin serializer shall be covered by golden-vector tests against Python output.

### 10.5 Binary encoding

All binary fields shall use URL-safe Base64 without `=` padding.

The decoder shall restore padding internally and reject malformed input.

### 10.6 Time format

Protocol timestamps shall use UTC ISO-8601 with second precision and a trailing `Z`, for example:

```text
2026-07-12T12:34:56Z
```

Timestamps are metadata and shall not replace nonce, counter, replay, signature, or identity validation.

---

## 11. Identity derivation

### 11.1 Peer ID

The peer ID shall be derived exactly as follows:

```text
material = UTF8("pqcove-peer-id") || ed25519_public || ml_dsa_65_public
digest   = SHA-256(material)
peer_id  = "pqc1-" || base64url_no_padding(digest[0:14])
```

The application shall reject a handshake when the presented `peer_id` does not match the public keys in that same handshake.

### 11.2 Fingerprint

```text
digest = uppercase_hex(SHA-256(ed25519_public || ml_dsa_65_public))
```

The digest shall be split into groups of four hexadecimal characters separated with hyphens and prefixed with `SHA256:`.

Example structure:

```text
SHA256:ABCD-EF01-2345-...
```

---

## 12. Hybrid handshake

### 12.1 Initiator message

The initiator shall generate ephemeral X25519 and ML-KEM-768 key pairs and a 32-byte random `sas_reveal` value. It shall keep `sas_reveal` secret until it has received `HELLO_RESP` and send a dual-signed `HELLO_INIT` frame containing:

```json
{
  "type": "pqcove.hello_init.v1",
  "protocol_version": "1.1",
  "peer_id": "pqc1-...",
  "display_name": "Alice",
  "supported": {
    "kem": ["ML-KEM-768"],
    "classical_kex": ["X25519"],
    "pqc_signature": ["ML-DSA-65"],
    "classical_signature": ["Ed25519"],
    "aead": ["AES-256-GCM"],
    "kdf": ["HKDF-SHA256"]
  },
  "identity_public_keys": {
    "ed25519": "<base64url>",
    "ml_dsa_65": "<base64url>"
  },
  "ephemeral": {
    "x25519_public": "<base64url>",
    "ml_kem_768_public": "<base64url>"
  },
  "timestamp": "2026-07-12T12:34:56Z",
  "nonce": "<32 random bytes, base64url>",
  "sas_commitment": "<SHA-256(UTF8(\"pqcove/1.1/sas-commitment\") || sas_reveal), base64url>",
  "signature": {
    "ed25519": "<base64url>",
    "ml_dsa_65": "<base64url>"
  }
}
```

### 12.2 Responder message

The responder shall:

1. validate the frame and supported suite;
2. derive and validate the initiator identity;
3. verify both signatures;
4. generate a new ephemeral X25519 key pair;
5. encapsulate an ML-KEM shared secret to the initiator's ephemeral ML-KEM public key;
6. return a dual-signed `HELLO_RESP` frame that carries `hello_init_hash`, the SHA-256 of the `HELLO_INIT` signature payload (section 12.3), so that the responder's signature is valid only for the `HELLO_INIT` it answers.

```json
{
  "type": "pqcove.hello_resp.v1",
  "protocol_version": "1.1",
  "peer_id": "pqc1-...",
  "display_name": "Bob",
  "selected": {
    "kem": "ML-KEM-768",
    "classical_kex": "X25519",
    "pqc_signature": "ML-DSA-65",
    "classical_signature": "Ed25519",
    "aead": "AES-256-GCM",
    "kdf": "HKDF-SHA256"
  },
  "identity_public_keys": {
    "ed25519": "<base64url>",
    "ml_dsa_65": "<base64url>"
  },
  "ephemeral": {
    "x25519_public": "<base64url>",
    "ml_kem_768_ciphertext": "<base64url>"
  },
  "timestamp": "2026-07-12T12:34:57Z",
  "nonce": "<32 random bytes, base64url>",
  "hello_init_hash": "<SHA-256(signature_payload(HELLO_INIT)), base64url>",
  "signature": {
    "ed25519": "<base64url>",
    "ml_dsa_65": "<base64url>"
  }
}
```

### 12.3 Handshake signature input

Both signatures shall cover canonical JSON of the complete handshake object with only the top-level `signature` field removed.

```text
signature_payload = canonical_json(message_without_top_level_signature)
```

Both Ed25519 and ML-DSA-65 verification must succeed. Failure of either signature shall fail the handshake.

### 12.4 Strict validation

A handshake message shall be rejected unless it contains exactly the fields shown above, at every level: the top-level object, `identity_public_keys`, `ephemeral`, and `signature`. Unknown fields are an error, not ignored. `protocol_version` shall equal `1.1`.

Every base64url value shall be unpadded and canonical: decoding and re-encoding it must reproduce the received string. `nonce`, `sas_commitment`, `hello_init_hash`, `sas_reveal`, and `key_confirmation` shall each decode to exactly 32 bytes.

A peer that presents the local node's own `peer_id` shall be rejected.

The initiator shall reject a `HELLO_RESP` whose `hello_init_hash` differs from the hash of the `HELLO_INIT` it sent.

### 12.5 Transcript hash

```text
transcript_hash = SHA-256(
    canonical_json({
        "hello_init": hello_init_without_top_level_signature,
        "hello_resp": hello_resp_without_top_level_signature
    })
)
```

Only signed content enters the transcript. The `signature` objects are excluded, because their bytes are chosen by the peer that produced them and nothing a peer can vary for free may influence the session ID or the pairing PIN.

### 12.6 Master secret and directional material

```text
hybrid_ikm = x25519_shared_secret || mlkem_shared_secret

master_secret = HKDF-SHA256(
    IKM  = hybrid_ikm,
    salt = transcript_hash,
    info = UTF8("pqcove/1.1/session-master"),
    L    = 32
)
```

Let:

```text
low_peer_id  = lexicographic_min(local_peer_id, remote_peer_id)
high_peer_id = lexicographic_max(local_peer_id, remote_peer_id)
```

Derive:

```text
key_low_to_high = HKDF-SHA256(
    IKM=master_secret,
    salt=empty,
    info=UTF8("pqcove/1.1/aead/<low>-><high>"),
    L=32
)

key_high_to_low = HKDF-SHA256(
    IKM=master_secret,
    salt=empty,
    info=UTF8("pqcove/1.1/aead/<high>-><low>"),
    L=32
)

nonce_low_to_high = HKDF-SHA256(
    IKM=master_secret,
    salt=empty,
    info=UTF8("pqcove/1.1/nonce/<low>-><high>"),
    L=4
)

nonce_high_to_low = HKDF-SHA256(
    IKM=master_secret,
    salt=empty,
    info=UTF8("pqcove/1.1/nonce/<high>-><low>"),
    L=4
)

initiator_confirm_key = HKDF-SHA256(
    IKM=master_secret,
    salt=empty,
    info=UTF8("pqcove/1.1/confirm/initiator"),
    L=32
)
```

The Android HKDF implementation shall match the Python implementation's treatment of `salt=None` as required by the selected cryptographic provider and test vectors.

### 12.7 Session ID

```text
digest = SHA-256(
    UTF8("pqcove/1.1/session-id") ||
    transcript_hash ||
    UTF8(low_peer_id) ||
    UTF8(high_peer_id)
)

session_id = "sess_" || base64url_no_padding(digest[0:16])
```

### 12.8 Key confirmation

After deriving the session material the initiator shall send a third, unsigned handshake frame that opens its commitment and proves possession of the session secrets:

```json
{
  "type": "pqcove.hello_confirm.v1",
  "sas_reveal": "<32 bytes, base64url>",
  "key_confirmation": "<32 bytes, base64url>"
}
```

```text
key_confirmation = HMAC-SHA256(
    key  = initiator_confirm_key,
    data = UTF8("pqcove/1.1/hello-confirm") || transcript_hash || sas_reveal
)
```

The responder shall not treat the peer as connected, store its address, replace an existing session, or show a pairing PIN until it has:

1. checked that `SHA-256(UTF8("pqcove/1.1/sas-commitment") || sas_reveal)` equals the `sas_commitment` from `HELLO_INIT`;
2. verified `key_confirmation` in constant time.

`HELLO_INIT` is signed but travels in the clear and can be replayed by anyone who recorded it. Only this MAC, which requires the ephemeral private keys named in `HELLO_INIT`, authenticates the initiator for the current connection.

Both sides shall abort a handshake that has not completed within 15 seconds.

### 12.9 Pairing PIN

```text
digest = SHA-256(
    UTF8("pqcove/1.1/pairing-pin") ||
    transcript_hash ||
    sas_reveal ||
    UTF8(low_peer_id) ||
    UTF8(high_peer_id)
)

pin_number = big_endian_integer(digest[0:8]) mod 1,000,000,000
```

The number shall be zero-padded to nine digits and formatted as `XXX-XXX-XXX`.

The PIN depends on `sas_reveal`, which the initiator fixes (by commitment) before it sees `HELLO_RESP` and discloses only after `HELLO_RESP` is fixed. Neither side can therefore choose its handshake message with the resulting PIN in view, which limits an active attacker to one blind 1-in-10^9 guess per handshake. Implementations shall not derive or display a PIN from the transcript alone.

Shared test vectors for sections 12.6 to 12.9 are pinned in `ProtocolTest.sessionDerivationMatchesPythonVectors` and in the Python client's `tests/test_session_derivation.py`.

---

## 13. Encrypted message format

### 13.1 Counters and nonces

Each direction shall maintain an independent 64-bit message counter.

- first outbound counter: `1`;
- highest initial received counter: `0`;
- counter shall increment exactly once for every encrypted outbound frame, whether a chat frame or a control frame (section 13.5);
- concurrent sends shall be serialised so that a counter and nonce can never be reused;
- a received counter less than or equal to the highest accepted counter shall terminate or quarantine the session as a replay/protocol error.

Nonce:

```text
nonce = 4-byte directional nonce prefix || 8-byte big-endian counter
```

### 13.2 AAD

```json
{
  "protocol": "pqcove/1.1",
  "session_id": "sess_...",
  "sender_peer_id": "pqc1-...",
  "recipient_peer_id": "pqc1-...",
  "counter": 1
}
```

The AAD bytes shall be the canonical JSON representation of this object.

### 13.3 Encrypted plaintext object

```json
{
  "type": "pqcove.plaintext_message.v1",
  "message_id": "msg_...",
  "sender_peer_id": "pqc1-...",
  "recipient_peer_id": "pqc1-...",
  "created_at": "2026-07-12T12:35:00Z",
  "body": "Hello",
  "content_type": "text/plain"
}
```

The canonical JSON bytes shall be encrypted with AES-256-GCM using the directional key, derived nonce, and AAD.

### 13.4 Outer encrypted frame

```json
{
  "type": "pqcove.msg.v1",
  "session_id": "sess_...",
  "sender_peer_id": "pqc1-...",
  "recipient_peer_id": "pqc1-...",
  "counter": 1,
  "nonce": "<base64url>",
  "aad": "<base64url of canonical AAD>",
  "ciphertext": "<base64url of ciphertext plus GCM tag>"
}
```

The receiver shall reconstruct the expected nonce and expected AAD and compare both to the received fields before accepting decrypted content.

### 13.5 Control frames

ACK, PING and PONG are sealed with the same directional AES-256-GCM key and nonce prefix as chat frames. The outer frame has exactly these four members:

```json
{
  "type": "pqcove.ping.v1",
  "session_id": "sess_...",
  "counter": 2,
  "ciphertext": "<base64url of ciphertext plus GCM tag>"
}
```

`type` is one of `pqcove.ack.v1`, `pqcove.ping.v1`, `pqcove.pong.v1`.

`counter` is taken from the sender's single send counter, which chat frames and control frames share. Every frame in one direction therefore has a unique nonce (section 13.1), and the receiver keeps one highest-accepted counter per direction for both kinds of frame.

The AAD is the canonical JSON of:

```json
{
  "protocol": "pqcove/1.1",
  "type": "pqcove.ping.v1",
  "session_id": "sess_...",
  "sender_peer_id": "pqc1-...",
  "recipient_peer_id": "pqc1-...",
  "counter": 2
}
```

The `type` member, absent from the chat AAD of section 13.2, ensures that a control ciphertext cannot be accepted as a chat message or as a different control type. The nonce and AAD are not transmitted; the receiver reconstructs both.

The encrypted payload is the canonical JSON of one of:

```json
{ "type": "pqcove.ack.v1", "acked_counter": 1, "timestamp": "2026-07-12T12:35:01Z" }
```

```json
{ "type": "pqcove.ping.v1", "timestamp": "2026-07-12T12:35:30Z" }
```

```json
{ "type": "pqcove.pong.v1", "timestamp": "2026-07-12T12:35:30Z" }
```

`acked_counter` is the counter of the chat frame being acknowledged.

A receiver shall:

- reject a control frame whose outer members are not exactly the four above, including the unauthenticated protocol 1.0 shape;
- reject a counter that is not an integer greater than the highest counter accepted in that direction;
- reject a frame whose `session_id` differs from the connection's session;
- reject a payload whose `type` differs from the outer `type`;
- treat any such rejection, and any AEAD failure, as a protocol error that closes the connection;
- count only frames that passed authentication as evidence that the peer is alive.

`pqcove.error.v1` frames are not authenticated. They shall be logged at most and shall never alter verification state, identity keys, stored messages, replay counters, or connection liveness.

Shared test vector (pinned in `ProtocolTest.controlFrameMatchesPythonVector` and in the Python client's `tests/test_control_frames.py`): with the session material of the section 12 test vector, sender `pqc1-BBBBBBBBBBBBBBBBBBB`, recipient `pqc1-AAAAAAAAAAAAAAAAAAA`, counter `1`, type `pqcove.ping.v1` and payload timestamp `2026-07-12T12:00:00Z`, the ciphertext with tag is:

```text
b2c83336847be3a89a3ef5131a2c558561ecf1b0f2e052749bc7e236312b8925
6ffb2155fb505f9ba1c4c220cc70059563126d00346abf7cbfae505974b4832f
c29f725b2b11e4f7e4cb17cf
```

---

## 14. Connection and session state machine

```text
IDLE
 ├─ start listener ───────────────► LISTENING
 ├─ connect to endpoint ──────────► CONNECTING

LISTENING
 └─ accept byte stream ───────────► HANDSHAKING_RESPONDER

CONNECTING
 └─ socket connected ─────────────► HANDSHAKING_INITIATOR

HANDSHAKING_*
 ├─ failure ──────────────────────► FAILED
 └─ success, unknown peer ────────► ESTABLISHED_UNVERIFIED
 └─ success, verified peer ───────► ESTABLISHED_VERIFIED

ESTABLISHED_UNVERIFIED
 ├─ user verifies ────────────────► ESTABLISHED_VERIFIED
 ├─ identity conflict ────────────► BLOCKED
 └─ close/error ──────────────────► CLOSED

ESTABLISHED_VERIFIED
 ├─ identity conflict ────────────► BLOCKED
 └─ close/error ──────────────────► CLOSED
```

### 14.1 Duplicate connections

If simultaneous inbound and outbound connections exist for the same peer, the deterministic PQCove rule shall be preserved:

```text
if local_peer_id < remote_peer_id:
    keep outbound connection
else:
    keep inbound connection
```

The other connection shall be closed cleanly.

### 14.2 Heartbeat

A default heartbeat interval of 30 seconds may be used while a session is active. The connection should be closed after three consecutive heartbeat failures or an equivalent 90-second idle failure threshold.

### 14.3 Session resumption

Protocol 1.0 has no cryptographic session resumption. Every reconnected byte stream shall perform a new hybrid handshake and derive fresh session material.

---

## 15. Cryptographic implementation

### 15.1 Provider abstraction

The cryptographic layer shall expose a testable interface equivalent to:

```kotlin
interface PqcoveCryptoProvider {
    fun randomBytes(length: Int): ByteArray

    fun generateEd25519KeyPair(): RawKeyPair
    fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray
    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray)

    fun generateX25519KeyPair(): RawKeyPair
    fun x25519SharedSecret(privateKey: ByteArray, publicKey: ByteArray): ByteArray

    fun generateMlKem768KeyPair(): RawKeyPair
    fun mlKem768Encapsulate(publicKey: ByteArray): KemResult
    fun mlKem768Decapsulate(privateKey: ByteArray, ciphertext: ByteArray): ByteArray

    fun generateMlDsa65KeyPair(): RawKeyPair
    fun mlDsa65Sign(privateKey: ByteArray, message: ByteArray): ByteArray
    fun mlDsa65Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray)

    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray?,
        info: ByteArray,
        length: Int
    ): ByteArray

    fun aes256GcmEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray
    ): ByteArray

    fun aes256GcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        aad: ByteArray
    ): ByteArray
}
```

### 15.2 Post-quantum backend

The primary Android backend shall use a reviewed build of Open Quantum Safe `liboqs` through a narrow JNI interface or another implementation that produces byte-for-byte interoperable ML-KEM-768 and ML-DSA-65 results.

Requirements:

- compile only required algorithms where practical, to reduce attack surface and package size;
- build separately for each supported ABI;
- pin the source commit or release tag and record its hash;
- include native dependency versions in the SBOM;
- expose no generic arbitrary algorithm selection through JNI;
- validate every input length before passing a buffer to native code;
- translate native failures into typed Kotlin exceptions;
- run Known Answer Tests during CI and optional diagnostic self-test;
- prohibit the Python-style insecure PQC development shim in release builds.

### 15.3 Classical backend

Ed25519 and X25519 may be implemented by a vetted bundled provider or native library. The implementation choice shall support API 29 and shall be fixed by the build, rather than depending on inconsistent vendor providers.

AES-256-GCM, SHA-256, secure randomness, and HKDF-SHA256 may use Android/JCA primitives where their exact output is covered by interoperability vectors.

### 15.4 Randomness

All long-term keys, ephemeral keys, nonces, salts, IDs, and native algorithm randomness shall originate from Android cryptographically secure randomness or the selected native library's secure RNG connected to the operating system.

No timestamp, device identifier, Bluetooth address, IP address, counter, Java `Random`, or test RNG may be used as cryptographic entropy in release builds.

### 15.5 Secret handling

- private and ephemeral secret buffers shall have the shortest practical lifetime;
- mutable native and JVM buffers should be zeroised on disposal where feasible;
- secrets shall never be converted to `String`;
- exceptions and crash reports shall not contain raw keys, shared secrets, plaintext, nonce material, or full frames;
- session keys shall remain memory-only and shall not be persisted;
- process death shall invalidate all active sessions.

---

## 16. Secure storage

### 16.1 Android Keystore

A non-exportable AES-256-GCM wrapping key shall be generated in Android Keystore, for example under alias:

```text
pqcove.identity.wrap.v1
```

The wrapping key shall encrypt the software-generated Ed25519 and ML-DSA-65 private key blobs before storage. User authentication may be configurable, but a locked-device policy must not make active background connections silently bypass a configured authentication requirement.

### 16.2 Database

The database shall contain structures equivalent to:

#### Local identity

- peer ID;
- display name;
- fingerprint;
- Ed25519 public key;
- encrypted Ed25519 private key envelope;
- ML-DSA-65 public key;
- encrypted ML-DSA-65 private key envelope;
- creation timestamp;
- key-envelope version.

#### Peers

- peer ID;
- display name;
- fingerprint;
- public keys;
- verification status;
- first seen and last seen times;
- zero or more endpoint records.

#### Endpoint records

- peer ID;
- transport type;
- host/IP and port for Wi-Fi, or Bluetooth device address and service UUID;
- user-defined label;
- last successful connection time;
- enabled/disabled state.

#### Sessions

- session ID;
- peer ID;
- algorithm suite;
- pairing PIN;
- established and closed timestamps;
- verified-at-start flag;
- transport type;
- no session encryption keys.

#### Messages

- message ID;
- peer ID;
- direction;
- session ID;
- counter;
- ciphertext;
- optional encrypted plaintext body only when history is enabled;
- created, received, and acknowledged timestamps;
- delivery state.

### 16.3 Database encryption and backups

- the Room database should be encrypted with a database key protected by Android Keystore;
- Android cloud backup and device-to-device backup shall be disabled for identity and message databases;
- `android:allowBackup` shall be `false` unless a later audited export design replaces this requirement;
- identity export/import is out of scope for the first release;
- no secret shall be stored in SharedPreferences or unencrypted DataStore.

---

## 17. Android permissions and manifest

A representative manifest permission set is:

```xml
<!-- Wi-Fi / local network -->
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />
<uses-permission android:name="android.permission.ACCESS_LOCAL_NETWORK" />

<!-- Bluetooth compatibility through Android 11 -->
<uses-permission
    android:name="android.permission.BLUETOOTH"
    android:maxSdkVersion="30" />
<uses-permission
    android:name="android.permission.BLUETOOTH_ADMIN"
    android:maxSdkVersion="30" />
<uses-permission
    android:name="android.permission.ACCESS_FINE_LOCATION"
    android:maxSdkVersion="30" />

<!-- Android 12+ Bluetooth permissions -->
<uses-permission
    android:name="android.permission.BLUETOOTH_SCAN"
    android:usesPermissionFlags="neverForLocation" />
<uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
<uses-permission android:name="android.permission.BLUETOOTH_ADVERTISE" />

<!-- Foreground connection service -->
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE" />
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

<uses-feature
    android:name="android.hardware.bluetooth"
    android:required="false" />
```

The service declaration shall be equivalent to:

```xml
<service
    android:name=".service.PqcoveConnectionService"
    android:exported="false"
    android:foregroundServiceType="connectedDevice" />
```

Permission requests shall be contextual:

- request local-network permission when the user chooses Wi-Fi listen, discovery, or connect;
- request Bluetooth scan permission when the user starts device discovery;
- request Bluetooth connect permission when listing paired devices or opening a socket;
- request Bluetooth advertise permission only when discoverability/advertising is needed;
- explain degraded behaviour after denial;
- keep manual configuration available when discovery permission is denied.

---

## 18. Android lifecycle and background execution

### 18.1 Foreground service

An active listener or active peer session that must continue while the UI is not visible shall run in a foreground service of type `connectedDevice`.

The service shall start only following a user-visible action, such as:

- **Start Wi-Fi listener**;
- **Start Bluetooth listener**;
- **Connect**;
- **Keep connection active**.

The persistent notification shall show:

- PQCove active state;
- transport;
- number of active peers;
- listener endpoint or Bluetooth service state;
- Disconnect/Stop action;
- no plaintext message preview by default.

### 18.2 Process and power management

- a wake lock shall not be held continuously;
- read loops shall block on sockets rather than poll;
- discovery shall stop when the user leaves the discovery flow or after a defined timeout;
- the service shall stop when no listener, active connection, or pending user-requested reconnect remains;
- the application shall not auto-start a listener after reboot in version 1;
- failure to remain alive because of vendor battery policy shall be surfaced to the user, not hidden.

---

## 19. User interface requirements

### 19.1 Main screens

The application shall include:

1. **Onboarding / Identity creation**;
2. **Home / Status**;
3. **Wi-Fi connection**;
4. **Bluetooth connection**;
5. **Discovered peers**;
6. **Peer verification**;
7. **Chat**;
8. **Peer details**;
9. **Network diagnostics**;
10. **Security and storage settings**;
11. **About, protocol, licence, and dependency notices**.

### 19.2 Home screen

The Home screen shall provide an at-a-glance status:

```text
PQCove identity: pqc1-...
Verification policy: Verified peers only

Wi-Fi
  Status: Not listening / Listening
  Local address: 192.168.1.20:7443
  [Start listener] [Connect by IP]

Bluetooth
  Status: Off / Ready / Listening / Connected
  [Start Bluetooth] [Choose device]

Active peers: 0
```

### 19.3 Wi-Fi screen

Required controls:

- selected Android network;
- auto-detected IPv4 and IPv6 addresses;
- refresh action;
- copy address;
- share address;
- listener port;
- automatic or selected local bind address;
- manual peer IP/hostname;
- remote port;
- discovered services;
- Open Wi-Fi IP settings;
- diagnostics.

### 19.4 Bluetooth screen

Required controls:

- Bluetooth availability and state;
- permission state;
- paired devices;
- discover nearby devices;
- make device discoverable, where used;
- start RFCOMM listener;
- connect to selected device;
- active device and service details.

### 19.5 Verification screen

The pairing PIN shall be visually prominent but shall not be described as a password. The screen shall require a deliberate action such as:

```text
I compared this PIN and fingerprint with the other person.
[Mark peer as verified]
```

A mismatch shall provide **Block peer** and **Disconnect** actions.

### 19.6 Accessibility

- every control shall have a TalkBack label;
- state shall not be conveyed by colour alone;
- touch targets shall meet Android accessibility guidance;
- large font and display scaling shall not truncate the peer ID, PIN, endpoint, or critical warnings;
- monospaced values shall support selection and horizontal wrapping rather than clipping;
- all actions shall be usable without drag gestures;
- screen-reader order shall follow the logical task flow.

---

## 20. Network diagnostics

A non-secret diagnostics screen shall show:

- Android version and app version;
- protocol version;
- cryptographic backend name and pinned version;
- release/debug crypto mode;
- local network permission state;
- Bluetooth permission state;
- selected network transport and handle;
- interface name;
- IP addresses and prefix lengths;
- listener bind address and port;
- NSD registration/discovery status;
- Bluetooth adapter and RFCOMM service status;
- last connection error category;
- clock offset warning when clearly abnormal;
- whether plaintext history is enabled.

The screen shall not show:

- private keys;
- session keys;
- full decrypted messages;
- shared secrets;
- native memory addresses;
- raw authentication tokens;
- unrestricted frame dumps.

A **Copy diagnostic report** action shall redact peer IDs and addresses by default, with an explicit option to include network endpoints.

---

## 21. Error handling

Errors shall be mapped to actionable categories:

| Category | Example UI message |
|---|---|
| Permission denied | “Local-network access is required to connect by IP. You can grant it in app settings.” |
| No Wi-Fi network | “No eligible Wi-Fi network is connected.” |
| Bind failure | “Port 7443 is already in use or unavailable.” |
| Host invalid | “Enter a valid IPv4, IPv6, or hostname.” |
| Route unreachable | “The peer address is not reachable through the selected network.” |
| Connect timeout | “Connection timed out. Check the peer IP, port, listener, and firewall.” |
| Bluetooth unavailable | “This device does not support Bluetooth Classic.” |
| Bluetooth permission denied | “Nearby-device permission is required to find or connect to Bluetooth devices.” |
| Protocol mismatch | “The peer uses an unsupported PQCove protocol or algorithm suite.” |
| Signature failure | “Peer authentication failed. The connection was closed.” |
| Identity change | “The known peer identity changed. Messaging is blocked pending verification.” |
| Replay detected | “A replayed or out-of-order protected frame was rejected.” |
| Decryption failure | “Message authentication failed. The session was closed.” |
| Oversized frame | “The peer sent a frame larger than the 2 MiB protocol limit.” |
| Native crypto unavailable | “Post-quantum cryptography is unavailable in this build. Release communication is disabled.” |

Security-sensitive failures shall fail closed.

---

## 22. Security requirements and threat model

### 22.1 Threats addressed

The design shall address:

- passive Wi-Fi or Bluetooth traffic observation;
- active network manipulation and man-in-the-middle attempts;
- replayed encrypted message frames;
- impersonation through changed public keys;
- malicious or malformed frame input;
- oversized-frame memory exhaustion;
- accidental use of an insecure cryptographic development mode;
- extraction of stored software private keys from application files without the Keystore wrapping key;
- accidental disclosure through logs, notifications, screenshots, backups, or clipboard use.

### 22.2 Residual and out-of-scope risks

The application does not claim to protect against:

- a compromised, rooted, or malicious Android operating system;
- screen capture or accessibility malware with sufficient privilege;
- physical coercion or an unlocked device under adversary control;
- traffic analysis, peer-presence inference, or message timing analysis;
- denial of service, jamming, or Bluetooth/Wi-Fi radio disruption;
- NAT traversal failure across different private networks;
- errors in unaudited cryptographic or native dependencies;
- future cryptanalytic breaks;
- metadata retained by the local operating system or Bluetooth stack.

### 22.3 Required hardening

- release builds shall be non-debuggable;
- exported components shall be minimised and explicitly declared;
- WebView shall not be required for core functionality;
- cleartext HTTP shall not be used;
- native libraries shall enable available compiler hardening;
- release builds shall use R8 and resource shrinking where compatible with JNI;
- dependency lockfiles and verification metadata shall be committed;
- SBOM generation shall be part of release CI;
- static analysis, secret scanning, dependency scanning, and native vulnerability scanning shall be required;
- chat and identity screens should use `FLAG_SECURE` by default, with a documented policy decision if screenshots are allowed;
- clipboard copies of fingerprints and endpoints shall be user-initiated; private or plaintext message copying shall display a warning when the device supports clipboard preview.

### 22.4 Audit status

The supplied PQCove implementation is a research prototype and has not been independently audited. The Android application shall retain this warning until the complete protocol, native crypto integration, storage design, and application are independently reviewed.

---

## 23. Performance and reliability targets

On a representative modern mid-range Android device:

| Metric | Target |
|---|---:|
| App usable after cold start | ≤ 2 seconds, excluding first identity generation |
| First identity generation | ≤ 8 seconds |
| Wi-Fi TCP connection setup | ≤ 2 seconds on a healthy LAN |
| Full hybrid handshake | ≤ 4 seconds on Wi-Fi; ≤ 7 seconds on Bluetooth |
| Local Wi-Fi text delivery | median ≤ 500 ms after established session |
| Bluetooth text delivery | median ≤ 1.5 seconds after established session |
| Continuous idle CPU use | near zero; no polling loop |
| Active Wi-Fi peers in v1 | minimum 4 supported |
| Active Bluetooth peers in v1 | 1 supported |
| Maximum accepted frame | 2 MiB |
| Recommended text body | 64 KiB |

Performance targets shall never justify nonce reuse, disabled signature verification, insecure random generation, or fallback to a non-PQC release mode.

---

## 24. Testing requirements

### 24.1 Unit tests

Unit tests shall cover:

- canonical JSON equality with Python;
- Base64 URL encoding and decoding;
- frame encode/decode and fragmented reads;
- unsupported type rejection;
- 2 MiB boundary and oversized-frame rejection;
- peer ID and fingerprint derivation;
- dual-signature creation and verification;
- transcript hash;
- HKDF inputs and outputs;
- directional key selection for both peer-order cases;
- session ID and pairing PIN derivation;
- nonce construction;
- AES-GCM message encryption/decryption;
- AAD mismatch;
- sender/recipient binding mismatch;
- replay and decreasing counter rejection;
- duplicate-connection deterministic choice;
- endpoint parser for IPv4, hostname, scoped IPv6, and invalid input;
- local bind-address validation;
- permission-state mapping.

### 24.2 Golden vectors

The project shall include language-neutral JSON test vectors generated from the `pqcove/1.1` Python PQCove implementation for:

- canonical JSON;
- framed payloads;
- peer IDs and fingerprints;
- signed `HELLO_INIT` and `HELLO_RESP` structures where deterministic fixtures are possible;
- transcript hashes;
- fixed shared-secret session derivation;
- pairing PIN;
- fixed-key encrypted message frames.

Randomised algorithms shall be tested by successful cross-verification and decapsulation rather than assuming deterministic signatures or ciphertexts.

### 24.3 Interoperability tests

Required automated or repeatable tests:

1. Android initiator → Python responder over IPv4 TCP;
2. Python initiator → Android responder over IPv4 TCP;
3. Android ↔ Python over IPv6 where the test network supports it;
4. Android ↔ Android over Wi-Fi using manual IP;
5. Android ↔ Android over Wi-Fi using NSD-discovered endpoint;
6. Android ↔ Android over Bluetooth RFCOMM;
7. pairing PIN equality at both peers;
8. fingerprint equality and verification persistence;
9. 1,000 bidirectional messages without nonce/counter collision;
10. deliberate signature corruption;
11. deliberate ciphertext/tag corruption;
12. replayed frame;
13. identity-key substitution;
14. simultaneous cross-connect and deterministic deduplication;
15. network change during an active session;
16. listener port collision;
17. Bluetooth disconnect during a partial frame;
18. permission denial and later grant;
19. process termination during a session;
20. no insecure crypto mode in a release APK/AAB.

### 24.4 Android tests

- Compose UI tests for onboarding, IP entry, transport selection, verification, and chat;
- instrumentation tests on API 29, 31, 33, 34, 36, and 37;
- real-device tests for at least two vendors;
- TalkBack and large-font accessibility tests;
- background/foreground transition tests;
- Doze and vendor battery-management observation;
- native ABI startup tests for every shipped ABI;
- database migration and key-loss behaviour tests.

### 24.5 Fuzzing

Fuzz targets shall include:

- frame length decoder;
- canonical JSON parser boundary layer;
- handshake schema validator;
- Base64 decoder;
- endpoint parser;
- JNI input validation;
- encrypted frame validation before decryption.

---

## 25. Acceptance criteria

The Android release shall be accepted only when all of the following are true:

1. The app builds reproducibly for the supported ABIs and API baseline.
2. Release packages contain real ML-KEM-768 and ML-DSA-65 and no insecure development fallback.
3. An Android device can display its current Wi-Fi IPv4 and IPv6 addresses and listener port.
4. A user can manually enter, edit, save, and connect to a peer IP/hostname and port.
5. A user can select a valid local bind IP from addresses assigned to the chosen network.
6. The app provides a guarded action to open Android static Wi-Fi IP settings.
7. Android and a `pqcove/1.1` Python PQCove build can connect in both directions over Wi-Fi and exchange encrypted text messages.
8. Two Android devices can connect in both directions over Wi-Fi.
9. Two Android devices can connect over secure RFCOMM and exchange messages using the identical PQCove protocol.
10. Both ends derive the same session ID and pairing PIN.
11. Invalid signatures, changed identity keys, replayed counters, invalid AAD, invalid nonces, and invalid GCM tags are rejected.
12. Plaintext history is disabled by default.
13. Private keys are encrypted under an Android Keystore-protected wrapping key and excluded from backup.
14. Active listener/session operation uses a compliant connected-device foreground service and notification.
15. All required permissions have contextual explanations and denial paths.
16. The release passes unit, integration, interoperability, accessibility, static-analysis, dependency, and native security checks.
17. The source distribution includes QGPL v3.0 notices, third-party notices, build instructions, protocol vectors, and an SBOM.
18. The UI continues to show the research-prototype / unaudited warning until an independent security audit is complete.

---

## 26. Recommended repository structure

```text
pqcove-android/
├── app/
├── core/
│   ├── domain/
│   ├── protocol/
│   ├── crypto-api/
│   ├── crypto-native/
│   ├── transport-api/
│   ├── transport-wifi/
│   ├── transport-bluetooth/
│   ├── storage/
│   └── testing/
├── feature/
│   ├── onboarding/
│   ├── home/
│   ├── wifi/
│   ├── bluetooth/
│   ├── peers/
│   ├── verification/
│   ├── chat/
│   ├── diagnostics/
│   └── settings/
├── native/
│   ├── liboqs/
│   ├── jni/
│   └── cmake/
├── interoperability/
│   ├── vectors/
│   ├── python-harness/
│   └── device-tests/
├── docs/
│   ├── protocol-1.0.md
│   ├── threat-model.md
│   ├── build-android.md
│   ├── security-testing.md
│   └── release-checklist.md
├── LICENSE
├── NOTICE
├── SECURITY.md
└── README.md
```

---

## 27. Delivery package

The implementation project shall deliver:

- complete Kotlin/Android source code;
- Gradle and NDK/CMake build configuration;
- pinned post-quantum native dependency source reference;
- JNI wrapper with documented ownership and error semantics;
- debug APK;
- signed release candidate APK/AAB through the agreed signing process;
- Python interoperability harness;
- golden protocol vectors;
- automated unit and instrumentation tests;
- user guide covering Wi-Fi IP and Bluetooth setup;
- developer build guide;
- threat model;
- privacy notice;
- security limitations document;
- QGPL v3.0 licence and notices;
- software bill of materials;
- release checklist and test evidence.

---

## 28. Future protocol and product extensions

The following shall be considered separate, versioned work:

- authenticated ERROR control frames;
- protocol negotiation beyond the fixed v1.0 suite;
- Wi-Fi Direct;
- privacy-preserving QR/NFC endpoint exchange;
- Python RFCOMM transport;
- relay and NAT traversal;
- encrypted attachment transfer with chunking and integrity trees;
- session resumption with forward-security analysis;
- multi-device identity management;
- hardware-backed or platform-native PQC when interoperable and widely available;
- externally audited production security profile.

No future extension may silently alter signed v1.0 handshake content, KDF labels, identity derivation, nonce construction, or message framing while claiming protocol version `1.0`.

---

## 29. Platform and standards references

The implementation team shall use the current official versions of the following primary references during development:

- Android 17 / API 37 platform documentation;
- Android local-network permission documentation;
- Android `ConnectivityManager`, `Network`, and `LinkProperties` documentation;
- Android Network Service Discovery documentation;
- Android Bluetooth permissions and RFCOMM socket documentation;
- Android foreground-service `connectedDevice` documentation;
- Android Keystore documentation;
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard;
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard;
- Open Quantum Safe `liboqs` Android build tooling and pinned source documentation;
- the PQCove Chat Python source code and tests at protocol `pqcove/1.1` as the authoritative interoperability baseline.

---

## 30. Final implementation decision summary

The normative first-release design is:

- **Android native app:** Kotlin + Compose;
- **Wi-Fi transport:** direct TCP, default port 7443;
- **Bluetooth transport:** secure Bluetooth Classic RFCOMM;
- **IP functions:** show current assigned IPs, enter remote IP, choose an existing local bind IP, and open Android static-IP settings;
- **protocol:** exact PQCove `pqcove/1.1` framing and JSON;
- **hybrid key establishment:** X25519 + ML-KEM-768;
- **hybrid authentication:** Ed25519 + ML-DSA-65;
- **message protection:** AES-256-GCM with HKDF-SHA256-derived directional keys;
- **trust:** fingerprint plus 9-digit out-of-band pairing PIN;
- **storage:** Android Keystore-protected private-key envelopes and encrypted structured storage;
- **background execution:** user-started connected-device foreground service;
- **release security:** no insecure PQC fallback, no silent OS IP modification, and no claim of independent audit until one is completed.
