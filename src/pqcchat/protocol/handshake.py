from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pqcchat.constants import (
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
    PROTOCOL_VERSION,
    SELECTED,
    SUPPORTED,
)
from pqcchat.crypto.identity import LocalIdentity, PublicIdentity
from pqcchat.crypto.provider import CryptoProvider, KemKeyPair, X25519KeyPair
from pqcchat.crypto.session import SecureSession, build_secure_session, derive_session_material
from pqcchat.protocol.frames import read_frame, write_frame
from pqcchat.protocol.messages import public_identity_from_handshake
from pqcchat.protocol.validation import (
    require_fields,
    validate_selected_algorithms,
    validate_supported_algorithms,
)
from pqcchat.utils.encoding import b64decode, b64encode, canonical_json_bytes, sha256
from pqcchat.utils.time import utcnow_iso

from .errors import HandshakeFailedError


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
        "nonce": b64encode(provider.random_bytes(32)),
    }
    return sign_handshake_message(provider, identity, message)


def build_hello_resp(
    provider: CryptoProvider,
    identity: LocalIdentity,
    x25519_pair: X25519KeyPair,
    ml_kem_ciphertext: bytes,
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
        "nonce": b64encode(provider.random_bytes(32)),
    }
    return sign_handshake_message(provider, identity, message)


async def perform_initiator_handshake(
    reader,
    writer,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    *,
    verified_at_start: bool = False,
) -> HandshakeResult:
    x_pair = provider.generate_x25519_keypair()
    kem_pair = provider.generate_ml_kem_keypair()
    hello_init = build_hello_init(provider, local_identity, x_pair, kem_pair)
    await write_frame(writer, hello_init)
    hello_resp = await read_frame(reader)
    if hello_resp.get("type") != MSG_HELLO_RESP:
        raise HandshakeFailedError("expected HELLO_RESP")
    validate_selected_algorithms(hello_resp.get("selected", {}))
    remote_identity = verify_handshake_message(provider, hello_resp)

    try:
        resp_ephemeral = hello_resp["ephemeral"]
        x25519_shared = provider.x25519_shared_secret(
            x_pair.private_key, b64decode(str(resp_ephemeral["x25519_public"]))
        )
        mlkem_shared = provider.ml_kem_decapsulate(
            kem_pair.private_key, b64decode(str(resp_ephemeral["ml_kem_768_ciphertext"]))
        )
    except Exception as exc:
        raise HandshakeFailedError("initiator failed to derive shared secrets") from exc
    session = _build_session(
        provider,
        local_identity,
        remote_identity,
        hello_init,
        hello_resp,
        x25519_shared,
        mlkem_shared,
        verified_at_start,
    )
    return HandshakeResult(session, remote_identity, hello_init, hello_resp)


async def perform_responder_handshake(
    reader,
    writer,
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    *,
    verified_at_start: bool = False,
) -> HandshakeResult:
    hello_init = await read_frame(reader)
    if hello_init.get("type") != MSG_HELLO_INIT:
        raise HandshakeFailedError("expected HELLO_INIT")
    validate_supported_algorithms(hello_init.get("supported", {}))
    remote_identity = verify_handshake_message(provider, hello_init)

    x_pair = provider.generate_x25519_keypair()
    try:
        init_ephemeral = hello_init["ephemeral"]
        x25519_shared = provider.x25519_shared_secret(
            x_pair.private_key, b64decode(str(init_ephemeral["x25519_public"]))
        )
        mlkem_ciphertext, mlkem_shared = provider.ml_kem_encapsulate(
            b64decode(str(init_ephemeral["ml_kem_768_public"]))
        )
    except Exception as exc:
        raise HandshakeFailedError("responder failed to derive shared secrets") from exc

    hello_resp = build_hello_resp(provider, local_identity, x_pair, mlkem_ciphertext)
    await write_frame(writer, hello_resp)
    session = _build_session(
        provider,
        local_identity,
        remote_identity,
        hello_init,
        hello_resp,
        x25519_shared,
        mlkem_shared,
        verified_at_start,
    )
    return HandshakeResult(session, remote_identity, hello_init, hello_resp)


def transcript_hash(hello_init: dict[str, Any], hello_resp: dict[str, Any]) -> bytes:
    return sha256(canonical_json_bytes({"hello_init": hello_init, "hello_resp": hello_resp}))


def _build_session(
    provider: CryptoProvider,
    local_identity: LocalIdentity,
    remote_identity: PublicIdentity,
    hello_init: dict[str, Any],
    hello_resp: dict[str, Any],
    x25519_shared: bytes,
    mlkem_shared: bytes,
    verified_at_start: bool,
) -> SecureSession:
    material = derive_session_material(
        provider,
        local_peer_id=local_identity.peer_id,
        remote_peer_id=remote_identity.peer_id,
        x25519_shared_secret=x25519_shared,
        mlkem_shared_secret=mlkem_shared,
        transcript_hash=transcript_hash(hello_init, hello_resp),
    )
    return build_secure_session(
        local_peer_id=local_identity.peer_id,
        remote_peer_id=remote_identity.peer_id,
        remote_display_name=remote_identity.display_name,
        verified_at_start=verified_at_start,
        material=material,
    )
