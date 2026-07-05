from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from pqcchat.constants import ALGORITHM_SUITE, PROTOCOL_LABEL
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.utils.encoding import b64encode
from pqcchat.utils.time import utcnow


@dataclass
class SecureSession:
    session_id: str
    peer_id: str
    peer_display_name: str
    algorithm_suite: str
    pairing_pin: str
    send_key: bytes
    recv_key: bytes
    send_nonce_prefix: bytes
    recv_nonce_prefix: bytes
    send_counter: int = 1
    recv_highest_counter: int = 0
    verified_at_start: bool = False
    established_at: datetime = field(default_factory=utcnow)


@dataclass(frozen=True)
class DerivedSessionMaterial:
    session_id: str
    pairing_pin: str
    low_peer_id: str
    high_peer_id: str
    key_low_to_high: bytes
    key_high_to_low: bytes
    nonce_low_to_high: bytes
    nonce_high_to_low: bytes


def derive_session_material(
    provider: CryptoProvider,
    *,
    local_peer_id: str,
    remote_peer_id: str,
    x25519_shared_secret: bytes,
    mlkem_shared_secret: bytes,
    transcript_hash: bytes,
) -> DerivedSessionMaterial:
    low_peer_id = min(local_peer_id, remote_peer_id)
    high_peer_id = max(local_peer_id, remote_peer_id)
    master_secret = provider.hkdf(
        x25519_shared_secret + mlkem_shared_secret,
        transcript_hash,
        b"pqcove/1.0/session-master",
        32,
    )
    key_low_to_high = provider.hkdf(
        master_secret,
        None,
        f"{PROTOCOL_LABEL}/aead/{low_peer_id}->{high_peer_id}".encode(),
        32,
    )
    key_high_to_low = provider.hkdf(
        master_secret,
        None,
        f"{PROTOCOL_LABEL}/aead/{high_peer_id}->{low_peer_id}".encode(),
        32,
    )
    nonce_low_to_high = provider.hkdf(
        master_secret,
        None,
        f"{PROTOCOL_LABEL}/nonce/{low_peer_id}->{high_peer_id}".encode(),
        4,
    )
    nonce_high_to_low = provider.hkdf(
        master_secret,
        None,
        f"{PROTOCOL_LABEL}/nonce/{high_peer_id}->{low_peer_id}".encode(),
        4,
    )
    digest = hashlib.sha256(
        b"pqcove/1.0/session-id"
        + transcript_hash
        + low_peer_id.encode("utf-8")
        + high_peer_id.encode("utf-8")
    ).digest()
    return DerivedSessionMaterial(
        session_id="sess_" + b64encode(digest[:16]),
        pairing_pin=derive_pairing_pin(
            transcript_hash=transcript_hash,
            low_peer_id=low_peer_id,
            high_peer_id=high_peer_id,
        ),
        low_peer_id=low_peer_id,
        high_peer_id=high_peer_id,
        key_low_to_high=key_low_to_high,
        key_high_to_low=key_high_to_low,
        nonce_low_to_high=nonce_low_to_high,
        nonce_high_to_low=nonce_high_to_low,
    )


def build_secure_session(
    *,
    local_peer_id: str,
    remote_peer_id: str,
    remote_display_name: str,
    verified_at_start: bool,
    material: DerivedSessionMaterial,
) -> SecureSession:
    if local_peer_id == material.low_peer_id:
        send_key = material.key_low_to_high
        recv_key = material.key_high_to_low
        send_nonce_prefix = material.nonce_low_to_high
        recv_nonce_prefix = material.nonce_high_to_low
    else:
        send_key = material.key_high_to_low
        recv_key = material.key_low_to_high
        send_nonce_prefix = material.nonce_high_to_low
        recv_nonce_prefix = material.nonce_low_to_high
    return SecureSession(
        session_id=material.session_id,
        peer_id=remote_peer_id,
        peer_display_name=remote_display_name,
        algorithm_suite=ALGORITHM_SUITE,
        pairing_pin=material.pairing_pin,
        send_key=send_key,
        recv_key=recv_key,
        send_nonce_prefix=send_nonce_prefix,
        recv_nonce_prefix=recv_nonce_prefix,
        verified_at_start=verified_at_start,
    )


def derive_pairing_pin(
    *,
    transcript_hash: bytes,
    low_peer_id: str,
    high_peer_id: str,
) -> str:
    digest = hashlib.sha256(
        b"pqcove/1.0/pairing-pin"
        + transcript_hash
        + low_peer_id.encode("utf-8")
        + high_peer_id.encode("utf-8")
    ).digest()
    pin_number = int.from_bytes(digest[:8], "big") % 1_000_000_000
    digits = f"{pin_number:09d}"
    return f"{digits[:3]}-{digits[3:6]}-{digits[6:]}"
