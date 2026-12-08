from __future__ import annotations

import asyncio
import hmac
from dataclasses import dataclass
from typing import Any

from pqcchat.constants import (
    HANDSHAKE_MAX_FRAME_SIZE,
    HANDSHAKE_NONCE_SIZE,
    HANDSHAKE_TIMEOUT_SECONDS,
    MSG_HELLO_CONFIRM,
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
    PROTOCOL_VERSION,
    SAS_REVEAL_SIZE,
    SELECTED,
    SUPPORTED,
)
from pqcchat.crypto.identity import LocalIdentity, PublicIdentity
from pqcchat.crypto.provider import CryptoProvider, KemKeyPair, X25519KeyPair
from pqcchat.crypto.session import (
    DerivedSessionMaterial,
    SecureSession,
    build_secure_session,
    derive_session_material,
    key_confirmation_tag,
    sas_commitment,
)
from pqcchat.protocol.frames import read_frame, write_frame
from pqcchat.protocol.messages import public_identity_from_handshake
from pqcchat.protocol.validation import (
    require_fields,
    validate_hello_confirm_structure,
    validate_hello_init_structure,
    validate_hello_resp_structure,
    validate_selected_algorithms,
    validate_supported_algorithms,
)
from pqcchat.utils.encoding import b64decode, b64encode, canonical_json_bytes, sha256
from pqcchat.utils.time import utcnow_iso

from .errors import HandshakeFailedError

_HASH_SIZE = 32


@dataclass(frozen=True)
class HandshakeResult:
    session: SecureSession
    remote_identity: PublicIdentity
    hello_init: dict[str, Any]
    hello_resp: dict[str, Any]


def message_without_signature(message: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in message.items() if key != "signature"}


def signature_payload(message: dict[str, Any]) -> bytes:
    return canonical_json_bytes(message_without_signature(message))


def sign_handshake_message(
    provider: CryptoProvider,
    identity: LocalIdentity,
    message: dict[str, Any],
) -> dict[str, Any]:
    signed = dict(message)
    payload = signature_payload(signed)
    signed["signature"] = {
        "ed25519": b64encode(provider.ed25519_sign(identity.ed25519_private, payload)),
        "ml_dsa_65": b64encode(provider.ml_dsa_sign(identity.ml_dsa_private, payload)),
    }
    return signed


def verify_handshake_message(provider: CryptoProvider, message: dict[str, Any]) -> PublicIdentity:
    require_fields(message, ["peer_id", "display_name", "identity_public_keys", "signature"])
    identity = public_identity_from_handshake(message)
    signature = message["signature"]
    payload = signature_payload(message)
    try:
        provider.ed25519_verify(
            identity.ed25519_public,
            payload,
            b64decode(str(signature["ed25519"])),
        )
        provider.ml_dsa_verify(
            identity.ml_dsa_public,
            payload,
            b64decode(str(signature["ml_dsa_65"])),
        )
    except Exception as exc:
        raise HandshakeFailedError("handshake signature verification failed") from exc
    return identity


def build_hello_init(
    provider: CryptoProvider,
    identity: LocalIdentity,
    x25519_pair: X25519KeyPair,
    ml_kem_pair: KemKeyPair,
    commitment: bytes,
) -> dict[str, Any]:
    message = {
        "type": MSG_HELLO_INIT,
        "protocol_version": PROTOCOL_VERSION,
        "peer_id": identity.peer_id,
        "display_name": identity.display_name,
        "supported": SUPPORTED,
        "identity_public_keys": {
            "ed25519": b64encode(identity.ed25519_public),
            "ml_dsa_65": b64encode(identity.ml_dsa_public),
        },
        "ephemeral": {
            "x25519_public": b64encode(x25519_pair.public_key),
            "ml_kem_768_public": b64encode(ml_kem_pair.public_key),
        },
        "timestamp": utcnow_iso(),
        "nonce": b64encode(provider.random_bytes(HANDSHAKE_NONCE_SIZE)),
        "sas_commitment": b64encode(commitment),
    }
    return sign_handshake_message(provider, identity, message)


def build_hello_resp(
    provider: CryptoProvider,
    identity: LocalIdentity,
    x25519_pair: X25519KeyPair,
    ml_kem_ciphertext: bytes,
    hello_init: dict[str, Any],
) -> dict[str, Any]:
    message = {
        "type": MSG_HELLO_RESP,
        "protocol_version": PROTOCOL_VERSION,
        "peer_id": identity.peer_id,
        "display_name": identity.display_name,
        "selected": SELECTED,
        "identity_public_keys": {
            "ed25519": b64encode(identity.ed25519_public),
            "ml_dsa_65": b64encode(identity.ml_dsa_public),
        },
        "ephemeral": {
            "x25519_public": b64encode(x25519_pair.public_key),
            "ml_kem_768_ciphertext": b64encode(ml_kem_ciphertext),
        },
        "timestamp": utcnow_iso(),
        "nonce": b64encode(provider.random_bytes(HANDSHAKE_NONCE_SIZE)),
        # Signed by the responder, so its signature only verifies for the
        # HELLO_INIT it actually answered and cannot be replayed onto another.
        "hello_init_hash": b64encode(hello_hash(hello_init)),
    }
    return sign_handshake_message(provider, identity, message)


def build_hello_confirm(
    material: DerivedSessionMaterial,
    *,
    transcript: bytes,
    sas_reveal: bytes,
) -> dict[str, Any]:
    tag = key_confirmation_tag(
        material.initiator_confirm_key,
        transcript_hash=transcript,
        sas_reveal=sas_reveal,
    )
    return {
        "type": MSG_HELLO_CONFIRM,
        "sas_reveal": b64encode(sas_reveal),
        "key_confirmation": b64encode(tag),
    }


async def perform_initiator_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    *,
    verified_at_start: bool = False,
    handshake_timeout: float | None = HANDSHAKE_TIMEOUT_SECONDS,
) -> HandshakeResult:
    return await _with_timeout(
        _initiator_handshake(reader, writer, provider, local_identity, verified_at_start),
        handshake_timeout,
    )


async def perform_responder_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    *,
    verified_at_start: bool = False,
    handshake_timeout: float | None = HANDSHAKE_TIMEOUT_SECONDS,
) -> HandshakeResult:
    return await _with_timeout(
        _responder_handshake(reader, writer, provider, local_identity, verified_at_start),
        handshake_timeout,
    )


async def _with_timeout(handshake: Any, limit: float | None) -> HandshakeResult:
    try:
        async with asyncio.timeout(limit):
            result: HandshakeResult = await handshake
            return result
    except TimeoutError as exc:
        raise HandshakeFailedError("handshake timed out") from exc


async def _initiator_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    verified_at_start: bool,
) -> HandshakeResult:
    x_pair = provider.generate_x25519_keypair()
    kem_pair = provider.generate_ml_kem_keypair()
    # Kept secret until HELLO_RESP has arrived; see derive_pairing_pin.
    sas_reveal = provider.random_bytes(SAS_REVEAL_SIZE)
    hello_init = build_hello_init(
        provider, local_identity, x_pair, kem_pair, sas_commitment(sas_reveal)
    )
    await write_frame(writer, hello_init)

    hello_resp = await read_frame(reader, max_size=HANDSHAKE_MAX_FRAME_SIZE)
    if hello_resp.get("type") != MSG_HELLO_RESP:
        raise HandshakeFailedError("expected HELLO_RESP")
    validate_hello_resp_structure(hello_resp)
    validate_selected_algorithms(hello_resp["selected"])
    _decode_field(hello_resp, "nonce", HANDSHAKE_NONCE_SIZE)
    remote_identity = verify_handshake_message(provider, hello_resp)
    _reject_own_identity(local_identity, remote_identity)
    answered = _decode_field(hello_resp, "hello_init_hash", _HASH_SIZE)
    if not hmac.compare_digest(answered, hello_hash(hello_init)):
        raise HandshakeFailedError("HELLO_RESP does not answer this HELLO_INIT")

    try:
        resp_ephemeral = hello_resp["ephemeral"]
        x25519_shared = provider.x25519_shared_secret(
            x_pair.private_key, b64decode(resp_ephemeral["x25519_public"])
        )
        mlkem_shared = provider.ml_kem_decapsulate(
            kem_pair.private_key, b64decode(resp_ephemeral["ml_kem_768_ciphertext"])
        )
    except Exception as exc:
        raise HandshakeFailedError("initiator failed to derive shared secrets") from exc

    transcript = transcript_hash(hello_init, hello_resp)
    material = derive_session_material(
        provider,
        local_peer_id=local_identity.peer_id,
        remote_peer_id=remote_identity.peer_id,
        x25519_shared_secret=x25519_shared,
        mlkem_shared_secret=mlkem_shared,
        transcript_hash=transcript,
        sas_reveal=sas_reveal,
    )
    await write_frame(
        writer, build_hello_confirm(material, transcript=transcript, sas_reveal=sas_reveal)
    )
    session = _build_session(local_identity, remote_identity, material, verified_at_start)
    return HandshakeResult(session, remote_identity, hello_init, hello_resp)


async def _responder_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    verified_at_start: bool,
) -> HandshakeResult:
    hello_init = await read_frame(reader, max_size=HANDSHAKE_MAX_FRAME_SIZE)
    if hello_init.get("type") != MSG_HELLO_INIT:
        raise HandshakeFailedError("expected HELLO_INIT")
    validate_hello_init_structure(hello_init)
    validate_supported_algorithms(hello_init["supported"])
    _decode_field(hello_init, "nonce", HANDSHAKE_NONCE_SIZE)
    commitment = _decode_field(hello_init, "sas_commitment", _HASH_SIZE)
    remote_identity = verify_handshake_message(provider, hello_init)
    _reject_own_identity(local_identity, remote_identity)

    x_pair = provider.generate_x25519_keypair()
    try:
        init_ephemeral = hello_init["ephemeral"]
        x25519_shared = provider.x25519_shared_secret(
            x_pair.private_key, b64decode(init_ephemeral["x25519_public"])
        )
        mlkem_ciphertext, mlkem_shared = provider.ml_kem_encapsulate(
            b64decode(init_ephemeral["ml_kem_768_public"])
        )
    except Exception as exc:
        raise HandshakeFailedError("responder failed to derive shared secrets") from exc

    hello_resp = build_hello_resp(provider, local_identity, x_pair, mlkem_ciphertext, hello_init)
    await write_frame(writer, hello_resp)

    # HELLO_INIT is signed but sent in the clear, so anyone can replay it. The
    # peer is only accepted once it proves, with a MAC under the fresh session
    # secrets, that it holds the ephemeral private keys that HELLO_INIT names.
    hello_confirm = await read_frame(reader, max_size=HANDSHAKE_MAX_FRAME_SIZE)
    if hello_confirm.get("type") != MSG_HELLO_CONFIRM:
        raise HandshakeFailedError("expected HELLO_CONFIRM")
    validate_hello_confirm_structure(hello_confirm)
    sas_reveal = _decode_field(hello_confirm, "sas_reveal", SAS_REVEAL_SIZE)
    if not hmac.compare_digest(sas_commitment(sas_reveal), commitment):
        raise HandshakeFailedError("HELLO_CONFIRM does not open the SAS commitment")

    transcript = transcript_hash(hello_init, hello_resp)
    material = derive_session_material(
        provider,
        local_peer_id=local_identity.peer_id,
        remote_peer_id=remote_identity.peer_id,
        x25519_shared_secret=x25519_shared,
        mlkem_shared_secret=mlkem_shared,
        transcript_hash=transcript,
        sas_reveal=sas_reveal,
    )
    expected_tag = key_confirmation_tag(
        material.initiator_confirm_key,
        transcript_hash=transcript,
        sas_reveal=sas_reveal,
    )
    presented_tag = _decode_field(hello_confirm, "key_confirmation", _HASH_SIZE)
    if not hmac.compare_digest(presented_tag, expected_tag):
        raise HandshakeFailedError("key confirmation failed")
    session = _build_session(local_identity, remote_identity, material, verified_at_start)
    return HandshakeResult(session, remote_identity, hello_init, hello_resp)


def hello_hash(message: dict[str, Any]) -> bytes:
    """Hash of the signed content of one handshake message."""
    return sha256(signature_payload(message))


def transcript_hash(hello_init: dict[str, Any], hello_resp: dict[str, Any]) -> bytes:
    """Hash binding the session to both handshake messages.

    Only the signed content goes in. The ``signature`` objects are left out
    because the peer that produced them is free to vary their bytes, and nothing
    a peer can vary for free may influence the session ID or the pairing PIN.
    """
    return sha256(
        canonical_json_bytes(
            {
                "hello_init": message_without_signature(hello_init),
                "hello_resp": message_without_signature(hello_resp),
            }
        )
    )


def _decode_field(message: dict[str, Any], field: str, size: int) -> bytes:
    try:
        value = b64decode(message[field])
    except Exception as exc:
        raise HandshakeFailedError(f"handshake field {field} is not valid base64url") from exc
    if len(value) != size:
        raise HandshakeFailedError(f"handshake field {field} must be {size} bytes")
    return value


def _reject_own_identity(local_identity: LocalIdentity, remote_identity: PublicIdentity) -> None:
    # A session with ourselves would use one key and nonce prefix for both
    # directions, and is only reachable by reflecting our own messages back.
    if remote_identity.peer_id == local_identity.peer_id:
        raise HandshakeFailedError("peer presented this node's own identity")


def _build_session(
    local_identity: LocalIdentity,
    remote_identity: PublicIdentity,
    material: DerivedSessionMaterial,
    verified_at_start: bool,
) -> SecureSession:
    return build_secure_session(
        local_peer_id=local_identity.peer_id,
        remote_peer_id=remote_identity.peer_id,
        remote_display_name=remote_identity.display_name,
        verified_at_start=verified_at_start,
        material=material,
    )
