from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import datetime

from pqcchat.constants import ALGORITHM_SUITE, PROTOCOL_LABEL, SAS_REVEAL_SIZE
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
    initiator_confirm_key: bytes


def derive_session_material(
    provider: CryptoProvider,
    *,
    local_peer_id: str,
    remote_peer_id: str,
    x25519_shared_secret: bytes,
    mlkem_shared_secret: bytes,
    transcript_hash: bytes,
    sas_reveal: bytes,
) -> DerivedSessionMaterial:
    low_peer_id = min(local_peer_id, remote_peer_id)
    high_peer_id = max(local_peer_id, remote_peer_id)
    master_secret = provider.hkdf(
        x25519_shared_secret + mlkem_shared_secret,
        transcript_hash,
        f"{PROTOCOL_LABEL}/session-master".encode(),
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
    initiator_confirm_key = provider.hkdf(
        master_secret,
        None,
        f"{PROTOCOL_LABEL}/confirm/initiator".encode(),
        32,
    )
    digest = hashlib.sha256(
        f"{PROTOCOL_LABEL}/session-id".encode()
        + transcript_hash
        + low_peer_id.encode("utf-8")
        + high_peer_id.encode("utf-8")
    ).digest()
    return DerivedSessionMaterial(
        session_id="sess_" + b64encode(digest[:16]),
        pairing_pin=derive_pairing_pin(
            transcript_hash=transcript_hash,
            sas_reveal=sas_reveal,
            low_peer_id=low_peer_id,
            high_peer_id=high_peer_id,
        ),
        low_peer_id=low_peer_id,
        high_peer_id=high_peer_id,
        key_low_to_high=key_low_to_high,
        key_high_to_low=key_high_to_low,
        nonce_low_to_high=nonce_low_to_high,
        nonce_high_to_low=nonce_high_to_low,
        initiator_confirm_key=initiator_confirm_key,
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


def sas_commitment(sas_reveal: bytes) -> bytes:
    """Commitment the initiator sends in HELLO_INIT and opens in HELLO_CONFIRM."""
    if len(sas_reveal) != SAS_REVEAL_SIZE:
        raise ValueError(f"SAS reveal value must be {SAS_REVEAL_SIZE} bytes")
    return hashlib.sha256(f"{PROTOCOL_LABEL}/sas-commitment".encode() + sas_reveal).digest()


def key_confirmation_tag(
    confirm_key: bytes,
    *,
    transcript_hash: bytes,
    sas_reveal: bytes,
) -> bytes:
    """MAC proving the initiator holds the session secrets for this transcript."""
    return hmac.new(
        confirm_key,
        f"{PROTOCOL_LABEL}/hello-confirm".encode() + transcript_hash + sas_reveal,
        hashlib.sha256,
    ).digest()


def derive_pairing_pin(
    *,
    transcript_hash: bytes,
    sas_reveal: bytes,
    low_peer_id: str,
    high_peer_id: str,
) -> str:
    """Short authentication string compared out of band by the two users.

    The PIN mixes in ``sas_reveal``, which the initiator commits to in
    HELLO_INIT and discloses only after the responder's HELLO_RESP is fixed.
    Neither side can therefore pick its handshake message with the resulting
    PIN in view, so an active attacker gets one blind 1-in-10^9 guess per
    handshake instead of an offline search.
    """
    if len(transcript_hash) != 32:
        raise ValueError("transcript hash must be 32 bytes")
    if len(sas_reveal) != SAS_REVEAL_SIZE:
        raise ValueError(f"SAS reveal value must be {SAS_REVEAL_SIZE} bytes")
    digest = hashlib.sha256(
        f"{PROTOCOL_LABEL}/pairing-pin".encode()
        + transcript_hash
        + sas_reveal
        + low_peer_id.encode("utf-8")
        + high_peer_id.encode("utf-8")
    ).digest()
    pin_number = int.from_bytes(digest[:8], "big") % 1_000_000_000
    digits = f"{pin_number:09d}"
    return f"{digits[:3]}-{digits[3:6]}-{digits[6:]}"
