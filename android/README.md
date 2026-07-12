# PQCove Chat for Android

Native Android client for the `pqcove/1.0` peer-to-peer encrypted messaging protocol. All user-facing copy is English.

## Build

Requirements: JDK 17 and Android SDK Platform 37.0.

```bash
export ANDROID_HOME="$HOME/Library/Android/sdk"
./gradlew test assembleDebug
```

The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

## Current security status

This repository is a research implementation and has not been independently audited. The protocol module implements canonical JSON, length-prefixed frames, identity derivation, HKDF session material, pairing PINs, directional nonces, AES-256-GCM, and endpoint parsing. Transport adapters provide selected-network TCP and secure Bluetooth Classic RFCOMM streams.

The UI and transport foundation is buildable, but a production release must not be shipped until the remaining release gates in `IMPLEMENTATION_STATUS.md`—especially the complete dual-signed handshake, native/interoperability validation of ML-KEM-768 and ML-DSA-65, encrypted persistence, and full device test matrix—are complete.

## Local Alice and Bob demo

The Chats tab includes lazy-initialized Alice and Bob demo identities. Open Bob's conversation, send a message, or use the swap action in the app bar to continue locally as the other identity. This is a UI demonstration and is deliberately labelled as a demo session; it does not pretend to be a network or cryptographic interoperability test.
