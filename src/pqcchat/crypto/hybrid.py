from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pqcchat.constants import (
    MSG_ACK,
    MSG_CHAT,
    MSG_PING,
    MSG_PLAINTEXT,
    MSG_PONG,
    PROTOCOL_LABEL,
)
from pqcchat.crypto.errors import DecryptionError
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.crypto.session import SecureSession
from pqcchat.protocol.errors import ReplayDetectedError, ValidationError
from pqcchat.utils.encoding import b64decode, b64encode, canonical_json_bytes, parse_json_bytes
from pqcchat.utils.ids import random_id
from pqcchat.utils.time import utcnow_iso

CONTROL_TYPES = frozenset({MSG_ACK, MSG_PING, MSG_PONG})
_CONTROL_FRAME_FIELDS = {"type", "session_id", "counter", "ciphertext"}


@dataclass(frozen=True)
class DecryptedMessage:
    message_id: str
    sender_peer_id: str
    recipient_peer_id: str
    body: str
    created_at: str
    counter: int
    ciphertext: bytes


def _nonce(prefix: bytes, counter: int) -> bytes:
    if len(prefix) != 4:
        raise ValueError("nonce prefix must be 4 bytes")
    if counter <= 0:
        raise ReplayDetectedError("counter must be greater than zero")
    return prefix + counter.to_bytes(8, "big")


def build_aad(
    *,
    session_id: str,
    sender_peer_id: str,
    recipient_peer_id: str,
    counter: int,
) -> bytes:
    return canonical_json_bytes(
        {
            "protocol": PROTOCOL_LABEL,
            "session_id": session_id,
            "sender_peer_id": sender_peer_id,
            "recipient_peer_id": recipient_peer_id,
            "counter": counter,
        }
    )


def encrypt_text_message(
    provider: CryptoProvider,
    session: SecureSession,
    *,
    sender_peer_id: str,
    recipient_peer_id: str,
    body: str,
) -> dict[str, Any]:
    counter = session.send_counter
    aad = build_aad(
        session_id=session.session_id,
        sender_peer_id=sender_peer_id,
        recipient_peer_id=recipient_peer_id,
        counter=counter,
    )
    plaintext = canonical_json_bytes(
        {
            "type": MSG_PLAINTEXT,
            "message_id": random_id("msg"),
            "sender_peer_id": sender_peer_id,
            "recipient_peer_id": recipient_peer_id,
            "created_at": utcnow_iso(),
            "body": body,
            "content_type": "text/plain",
        }
    )
    nonce = _nonce(session.send_nonce_prefix, counter)
    ciphertext = provider.aes_gcm_encrypt(session.send_key, nonce, plaintext, aad)
    session.send_counter += 1
    return {
        "type": MSG_CHAT,
        "session_id": session.session_id,
        "sender_peer_id": sender_peer_id,
        "recipient_peer_id": recipient_peer_id,
        "counter": counter,
        "nonce": b64encode(nonce),
        "aad": b64encode(aad),
        "ciphertext": b64encode(ciphertext),
    }


def decrypt_text_message(
    provider: CryptoProvider,
    session: SecureSession,
    frame: dict[str, Any],
    *,
    local_peer_id: str,
) -> DecryptedMessage:
    if frame.get("type") != MSG_CHAT:
        raise ValidationError("expected encrypted message frame")
    if frame.get("session_id") != session.session_id:
        raise ValidationError("message session does not match connection session")
    counter = int(frame.get("counter", 0))
    if counter <= 0 or counter <= session.recv_highest_counter:
        raise ReplayDetectedError("replayed or decreasing message counter")
    sender_peer_id = str(frame.get("sender_peer_id", ""))
    recipient_peer_id = str(frame.get("recipient_peer_id", ""))
    if sender_peer_id != session.peer_id or recipient_peer_id != local_peer_id:
        raise ValidationError("message peer binding mismatch")

    nonce = b64decode(str(frame["nonce"]))
    if nonce != _nonce(session.recv_nonce_prefix, counter):
        raise ValidationError("malformed message nonce")
    aad = b64decode(str(frame["aad"]))
    expected_aad = build_aad(
        session_id=session.session_id,
        sender_peer_id=sender_peer_id,
        recipient_peer_id=recipient_peer_id,
        counter=counter,
    )
    if aad != expected_aad:
        raise ValidationError("message AAD mismatch")
    ciphertext = b64decode(str(frame["ciphertext"]))
    try:
        decrypted = provider.aes_gcm_decrypt(session.recv_key, nonce, ciphertext, aad)
        plaintext = parse_json_bytes(decrypted)
    except DecryptionError:
        raise
    if plaintext.get("type") != MSG_PLAINTEXT:
        raise ValidationError("invalid plaintext message type")
    if plaintext.get("sender_peer_id") != sender_peer_id:
        raise ValidationError("plaintext sender mismatch")
    if plaintext.get("recipient_peer_id") != recipient_peer_id:
        raise ValidationError("plaintext recipient mismatch")
    session.recv_highest_counter = counter
    return DecryptedMessage(
        message_id=str(plaintext["message_id"]),
        sender_peer_id=sender_peer_id,
        recipient_peer_id=recipient_peer_id,
        body=str(plaintext["body"]),
        created_at=str(plaintext["created_at"]),
        counter=counter,
        ciphertext=ciphertext,
    )


def build_control_aad(
    *,
    frame_type: str,
    session_id: str,
    sender_peer_id: str,
    recipient_peer_id: str,
    counter: int,
) -> bytes:
    # The extra "type" member keeps this apart from the chat AAD, so a control
    # frame can never be replayed as a chat message or as another control type.
    return canonical_json_bytes(
        {
            "protocol": PROTOCOL_LABEL,
            "type": frame_type,
            "session_id": session_id,
            "sender_peer_id": sender_peer_id,
            "recipient_peer_id": recipient_peer_id,
            "counter": counter,
        }
    )


def encrypt_control_frame(
    provider: CryptoProvider,
    session: SecureSession,
    *,
    frame_type: str,
    sender_peer_id: str,
    recipient_peer_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Seal an ACK, PING or PONG with the session key.

    Control frames draw from the same counter as chat messages, so every
    frame in one direction has a unique nonce and a single replay window.
    """
    if frame_type not in CONTROL_TYPES:
        raise ValueError(f"not a control frame type: {frame_type!r}")
    counter = session.send_counter
    aad = build_control_aad(
        frame_type=frame_type,
        session_id=session.session_id,
        sender_peer_id=sender_peer_id,
        recipient_peer_id=recipient_peer_id,
        counter=counter,
    )
    plaintext = canonical_json_bytes({**payload, "type": frame_type})
    nonce = _nonce(session.send_nonce_prefix, counter)
    ciphertext = provider.aes_gcm_encrypt(session.send_key, nonce, plaintext, aad)
    session.send_counter += 1
    return {
        "type": frame_type,
        "session_id": session.session_id,
        "counter": counter,
        "ciphertext": b64encode(ciphertext),
    }


def decrypt_control_frame(
    provider: CryptoProvider,
    session: SecureSession,
    frame: dict[str, Any],
    *,
    local_peer_id: str,
) -> dict[str, Any]:
    """Authenticate a control frame and return its payload."""
    frame_type = frame.get("type")
    if frame_type not in CONTROL_TYPES:
        raise ValidationError("expected control frame")
    if set(frame) != _CONTROL_FRAME_FIELDS:
        raise ValidationError("control frame is not authenticated")
    if frame["session_id"] != session.session_id:
        raise ValidationError("control frame session does not match connection session")
    counter = frame["counter"]
    if type(counter) is not int or counter <= session.recv_highest_counter:
        raise ReplayDetectedError("replayed or decreasing control frame counter")
    aad = build_control_aad(
        frame_type=frame_type,
        session_id=session.session_id,
        sender_peer_id=session.peer_id,
        recipient_peer_id=local_peer_id,
        counter=counter,
    )
    try:
        ciphertext = b64decode(str(frame["ciphertext"]))
    except ValueError as exc:
        raise ValidationError("malformed control frame ciphertext") from exc
    nonce = _nonce(session.recv_nonce_prefix, counter)
    payload = parse_json_bytes(provider.aes_gcm_decrypt(session.recv_key, nonce, ciphertext, aad))
    if not isinstance(payload, dict) or payload.get("type") != frame_type:
        raise ValidationError("control frame payload type mismatch")
    session.recv_highest_counter = counter
    return payload
