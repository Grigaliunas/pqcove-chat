from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PeerRecord:
    peer_id: str
    display_name: str | None
    fingerprint: str
    ed25519_public: bytes
    ml_dsa_public: bytes
    verification_status: str
    last_known_host: str | None
    last_known_port: int | None
    first_seen_at: str
    last_seen_at: str | None


@dataclass(frozen=True)
class LocalIdentityRecord:
    peer_id: str
    display_name: str
    fingerprint: str
    ed25519_public: bytes
    ml_dsa_public: bytes
    created_at: str


@dataclass(frozen=True)
class MessageRecord:
    message_id: str
    peer_id: str
    direction: str
    session_id: str
    counter: int
    ciphertext: bytes
    # Body sealed with the local history key; None when history is off.
    body_encrypted: bytes | None
    created_at: str
    received_at: str | None
