"""ACK, PING and PONG are sealed with the session key."""

from __future__ import annotations

import asyncio
import hashlib

import pytest

from pqcchat.constants import MSG_ACK, MSG_CHAT, MSG_PING, MSG_PONG
from pqcchat.crypto.errors import DecryptionError
from pqcchat.crypto.hybrid import (
    decrypt_control_frame,
    decrypt_text_message,
    encrypt_control_frame,
    encrypt_text_message,
)
from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import build_secure_session, derive_session_material
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.errors import ProtocolError, ReplayDetectedError, ValidationError
from pqcchat.protocol.frames import encode_frame, read_frame, write_frame
from pqcchat.protocol.handshake import perform_initiator_handshake
from pqcchat.storage.database import Database
from pqcchat.utils.encoding import b64decode

ALICE = "pqc1-alice"
BOB = "pqc1-bob"


def _paired_sessions():
    provider = DeterministicFakeCryptoProvider()
    material = derive_session_material(
        provider,
        local_peer_id=ALICE,
        remote_peer_id=BOB,
        x25519_shared_secret=b"x" * 32,
        mlkem_shared_secret=b"k" * 32,
        transcript_hash=b"t" * 32,
        sas_reveal=b"r" * 32,
    )
    sessions = [
        build_secure_session(
            local_peer_id=local,
            remote_peer_id=remote,
            remote_display_name="peer",
            verified_at_start=False,
            material=material,
        )
        for local, remote in ((ALICE, BOB), (BOB, ALICE))
    ]
    return provider, sessions[0], sessions[1]


def _ping(provider, session, frame_type: str = MSG_PING):
    return encrypt_control_frame(
        provider,
        session,
        frame_type=frame_type,
        sender_peer_id=ALICE,
        recipient_peer_id=BOB,
        payload={"timestamp": "2026-12-08T10:00:00Z"},
    )


def test_control_frame_round_trip_hides_its_payload() -> None:
    provider, alice, bob = _paired_sessions()
    frame = encrypt_control_frame(
        provider,
        alice,
        frame_type=MSG_ACK,
        sender_peer_id=ALICE,
        recipient_peer_id=BOB,
        payload={"acked_counter": 41, "timestamp": "2026-12-08T10:00:00Z"},
    )
    assert set(frame) == {"type", "session_id", "counter", "ciphertext"}
    assert b"acked_counter" not in encode_frame(frame)
    payload = decrypt_control_frame(provider, bob, frame, local_peer_id=BOB)
    assert payload == {"type": MSG_ACK, "acked_counter": 41, "timestamp": "2026-12-08T10:00:00Z"}


def test_control_frame_matches_shared_vector() -> None:
    """Same inputs and ciphertext as controlFrameMatchesPythonVector in
    android/core/protocol ProtocolTest.kt. Change both together or not at all."""
    bob, alice = "pqc1-BBBBBBBBBBBBBBBBBBB", "pqc1-AAAAAAAAAAAAAAAAAAA"
    provider = DeterministicFakeCryptoProvider()
    material = derive_session_material(
        provider,
        local_peer_id=bob,
        remote_peer_id=alice,
        x25519_shared_secret=bytes(range(32)),
        mlkem_shared_secret=bytes(range(32, 64)),
        transcript_hash=hashlib.sha256(b"pqcove test transcript").digest(),
        sas_reveal=bytes([7]) * 32,
    )
    session = build_secure_session(
        local_peer_id=bob,
        remote_peer_id=alice,
        remote_display_name="Alice",
        verified_at_start=False,
        material=material,
    )
    frame = encrypt_control_frame(
        provider,
        session,
        frame_type=MSG_PING,
        sender_peer_id=bob,
        recipient_peer_id=alice,
        payload={"timestamp": "2026-07-12T12:00:00Z"},
    )
    assert frame["counter"] == 1
    assert b64decode(frame["ciphertext"]).hex() == (
        "b2c83336847be3a89a3ef5131a2c558561ecf1b0f2e052749bc7e236312b8925"
        "6ffb2155fb505f9ba1c4c220cc70059563126d00346abf7cbfae505974b4832f"
        "c29f725b2b11e4f7e4cb17cf"
    )


def test_unauthenticated_control_frames_are_rejected() -> None:
    provider, _, bob = _paired_sessions()
    for frame in (
        {"type": MSG_PONG, "timestamp": "2026-12-08T10:00:00Z"},
        {"type": MSG_ACK, "session_id": bob.session_id, "counter": 1, "timestamp": "now"},
    ):
        with pytest.raises(ValidationError):
            decrypt_control_frame(provider, bob, frame, local_peer_id=BOB)
    assert bob.recv_highest_counter == 0


def test_control_frame_cannot_be_replayed_relabelled_or_forged() -> None:
    provider, alice, bob = _paired_sessions()
    frame = _ping(provider, alice)

    with pytest.raises(DecryptionError):
        decrypt_control_frame(provider, bob, {**frame, "type": MSG_PONG}, local_peer_id=BOB)
    with pytest.raises(DecryptionError):
        decrypt_control_frame(provider, bob, {**frame, "counter": 2}, local_peer_id=BOB)
    with pytest.raises(ValidationError):
        decrypt_control_frame(provider, bob, {**frame, "session_id": "sess_x"}, local_peer_id=BOB)
    with pytest.raises(ReplayDetectedError):
        decrypt_control_frame(provider, bob, {**frame, "counter": True}, local_peer_id=BOB)
    # A sender's own frame reflected back at it does not verify either.
    with pytest.raises(DecryptionError):
        decrypt_control_frame(provider, alice, frame, local_peer_id=ALICE)

    assert decrypt_control_frame(provider, bob, frame, local_peer_id=BOB)["type"] == MSG_PING
    with pytest.raises(ReplayDetectedError):
        decrypt_control_frame(provider, bob, frame, local_peer_id=BOB)


def test_control_and_chat_frames_share_one_counter_but_not_one_meaning() -> None:
    provider, alice, bob = _paired_sessions()
    ping = _ping(provider, alice)
    chat = encrypt_text_message(
        provider, alice, sender_peer_id=ALICE, recipient_peer_id=BOB, body="hi"
    )
    assert (ping["counter"], chat["counter"]) == (1, 2)

    # A control ciphertext dressed up as a chat message fails authentication.
    disguised = {**chat, "counter": 1, "ciphertext": ping["ciphertext"]}
    with pytest.raises(ProtocolError):
        decrypt_text_message(provider, bob, disguised, local_peer_id=BOB)
    with pytest.raises(DecryptionError):
        decrypt_control_frame(
            provider,
            bob,
            {
                "type": MSG_PING,
                "session_id": chat["session_id"],
                "counter": 2,
                "ciphertext": chat["ciphertext"],
            },
            local_peer_id=BOB,
        )

    decrypt_control_frame(provider, bob, ping, local_peer_id=BOB)
    assert decrypt_text_message(provider, bob, chat, local_peer_id=BOB).body == "hi"
    assert chat["type"] == MSG_CHAT


async def _until(condition, *, seconds: float = 2) -> bool:
    for _ in range(int(seconds / 0.02)):
        if condition():
            return True
        await asyncio.sleep(0.02)
    return bool(condition())


async def _raw_peer(tmp_path, **manager_options):
    """A listening node plus a hand-driven peer that has finished the handshake."""
    provider = DeterministicFakeCryptoProvider()
    bob = PeerManager(
        local_identity=create_identity(provider, "Bob"),
        database=Database(tmp_path / "Bob"),
        provider=provider,
        **manager_options,
    )
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    reader, writer = await asyncio.open_connection(*listener.bound_address())
    mallory = create_identity(provider, "Mallory")
    result = await perform_initiator_handshake(reader, writer, provider, mallory)
    assert await _until(lambda: mallory.peer_id in bob.connections)
    return provider, bob, listener, mallory, result.session, reader, writer


async def test_node_answers_a_sealed_ping_with_a_sealed_pong(tmp_path) -> None:
    provider, bob, listener, mallory, session, reader, writer = await _raw_peer(tmp_path)
    try:
        await write_frame(
            writer,
            encrypt_control_frame(
                provider,
                session,
                frame_type=MSG_PING,
                sender_peer_id=mallory.peer_id,
                recipient_peer_id=bob.local_identity.peer_id,
                payload={"timestamp": "2026-12-08T10:00:00Z"},
            ),
        )
        reply = await asyncio.wait_for(read_frame(reader), timeout=2)
        payload = decrypt_control_frame(provider, session, reply, local_peer_id=mallory.peer_id)
        assert payload["type"] == MSG_PONG
    finally:
        writer.close()
        await listener.close()
        await bob.shutdown()


async def test_forged_pong_ends_the_session_instead_of_faking_liveness(tmp_path) -> None:
    # A heartbeat far longer than the test: only the forged frame can end it.
    _, bob, listener, mallory, _, reader, writer = await _raw_peer(tmp_path, heartbeat_interval=60)
    try:
        await write_frame(writer, {"type": MSG_PONG, "timestamp": "2026-12-08T10:00:00Z"})
        assert await _until(lambda: mallory.peer_id not in bob.connections)
        assert await asyncio.wait_for(reader.read(), timeout=2) == b""
    finally:
        writer.close()
        await listener.close()
        await bob.shutdown()
