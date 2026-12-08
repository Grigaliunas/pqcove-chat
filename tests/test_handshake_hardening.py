"""Attacks on the handshake that earlier protocol versions allowed."""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from pqcchat.constants import MSG_HELLO_CONFIRM
from pqcchat.crypto.identity import LocalIdentity, create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import sas_commitment
from pqcchat.network.dialer import connect_once
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol import handshake as hs
from pqcchat.protocol.errors import HandshakeFailedError, ProtocolError, ValidationError
from pqcchat.protocol.frames import read_frame, write_frame
from pqcchat.storage.database import Database
from pqcchat.utils.encoding import b64decode, b64encode

Stream = tuple[asyncio.StreamReader, asyncio.StreamWriter]


def _hello_init(
    provider: DeterministicFakeCryptoProvider, identity: LocalIdentity
) -> dict[str, Any]:
    return hs.build_hello_init(
        provider,
        identity,
        provider.generate_x25519_keypair(),
        provider.generate_ml_kem_keypair(),
        sas_commitment(b"\x05" * 32),
    )


async def _run_against_responder(
    provider: DeterministicFakeCryptoProvider,
    responder: LocalIdentity,
    attacker: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
    *,
    handshake_timeout: float = 2,
) -> BaseException | hs.HandshakeResult:
    """Run a real responder against a scripted peer and return its outcome."""
    outcome: asyncio.Future[BaseException | hs.HandshakeResult] = asyncio.Future()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            outcome.set_result(
                await hs.perform_responder_handshake(
                    reader, writer, provider, responder, handshake_timeout=handshake_timeout
                )
            )
        except Exception as exc:
            outcome.set_result(exc)
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    reader, writer = await asyncio.open_connection(host, port)
    try:
        await attacker(reader, writer)
        return await asyncio.wait_for(outcome, timeout=5)
    finally:
        writer.close()
        server.close()
        await server.wait_closed()


async def _run_against_initiator(
    provider: DeterministicFakeCryptoProvider,
    initiator: LocalIdentity,
    attacker: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
) -> BaseException | hs.HandshakeResult:
    """Run a real initiator against a scripted listener and return its outcome."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await attacker(reader, writer)
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    reader, writer = await asyncio.open_connection(host, port)
    try:
        return await hs.perform_initiator_handshake(
            reader, writer, provider, initiator, handshake_timeout=2
        )
    except Exception as exc:
        return exc
    finally:
        writer.close()
        server.close()
        await server.wait_closed()


def test_unsigned_extra_signature_field_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    message = _hello_init(provider, create_identity(provider, "Mallory"))
    message["signature"]["zz"] = "free bytes to search over"
    with pytest.raises(ValidationError):
        hs.validate_hello_init_structure(message)


def test_unknown_top_level_field_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    message = _hello_init(provider, create_identity(provider, "Mallory"))
    message["extra"] = "x"
    with pytest.raises(ValidationError):
        hs.validate_hello_init_structure(message)


def test_transcript_ignores_signature_bytes() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")
    hello_init = _hello_init(provider, alice)
    hello_resp = hs.build_hello_resp(
        provider, bob, provider.generate_x25519_keypair(), b"ciphertext", hello_init
    )
    tampered = copy.deepcopy(hello_resp)
    tampered["signature"]["ed25519"] = b64encode(b"\x00" * 64)
    assert hs.transcript_hash(hello_init, tampered) == hs.transcript_hash(hello_init, hello_resp)


def test_base64url_must_be_canonical() -> None:
    assert b64decode("AA") == b"\x00"
    for malformed in ("AB", "AA==", "A A", "AA\n", "A+", "é"):
        with pytest.raises(ValueError):
            b64decode(malformed)


async def test_protocol_version_mismatch_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = create_identity(provider, "Bob")
    mallory = create_identity(provider, "Mallory")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        message = hs.message_without_signature(_hello_init(provider, mallory))
        message["protocol_version"] = "1.0"
        await write_frame(writer, hs.sign_handshake_message(provider, mallory, message))

    outcome = await _run_against_responder(provider, bob, attacker)
    assert isinstance(outcome, ValidationError)
    assert "protocol version" in str(outcome)


async def test_replayed_hello_init_cannot_complete_handshake() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")
    captured = _hello_init(provider, alice)  # as seen on the wire by an eavesdropper

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await write_frame(writer, captured)
        await read_frame(reader)
        # The attacker knows the commitment's opening here only because the test
        # fixes it; even so it cannot produce the key-confirmation MAC.
        await write_frame(
            writer,
            {
                "type": MSG_HELLO_CONFIRM,
                "sas_reveal": b64encode(b"\x05" * 32),
                "key_confirmation": b64encode(b"\x00" * 32),
            },
        )

    outcome = await _run_against_responder(provider, bob, attacker)
    assert isinstance(outcome, HandshakeFailedError)
    assert "key confirmation" in str(outcome)


async def test_responder_times_out_without_hello_confirm() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await write_frame(writer, _hello_init(provider, alice))
        await read_frame(reader)

    outcome = await _run_against_responder(provider, bob, attacker, handshake_timeout=0.2)
    assert isinstance(outcome, HandshakeFailedError)
    assert "timed out" in str(outcome)


async def test_responder_times_out_on_silent_connection() -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = create_identity(provider, "Bob")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        return None

    outcome = await _run_against_responder(provider, bob, attacker, handshake_timeout=0.2)
    assert isinstance(outcome, HandshakeFailedError)


async def test_wrong_sas_reveal_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await write_frame(writer, _hello_init(provider, alice))
        await read_frame(reader)
        await write_frame(
            writer,
            {
                "type": MSG_HELLO_CONFIRM,
                "sas_reveal": b64encode(b"\x06" * 32),
                "key_confirmation": b64encode(b"\x00" * 32),
            },
        )

    outcome = await _run_against_responder(provider, bob, attacker)
    assert isinstance(outcome, HandshakeFailedError)
    assert "commitment" in str(outcome)


async def test_replayed_hello_resp_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")
    # A genuine HELLO_RESP from Bob, recorded from an earlier handshake.
    earlier_init = _hello_init(provider, alice)
    recorded_resp = hs.build_hello_resp(
        provider, bob, provider.generate_x25519_keypair(), b"\x00" * 32, earlier_init
    )

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await read_frame(reader)
        await write_frame(writer, recorded_resp)

    outcome = await _run_against_initiator(provider, alice, attacker)
    assert isinstance(outcome, HandshakeFailedError)
    assert "does not answer" in str(outcome)


async def test_reflected_own_identity_is_rejected() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await write_frame(writer, _hello_init(provider, alice))

    outcome = await _run_against_responder(provider, alice, attacker)
    assert isinstance(outcome, HandshakeFailedError)
    assert "own identity" in str(outcome)


async def test_responder_cannot_steer_the_pairing_pin() -> None:
    """Whatever HELLO_RESP says, the PIN still moves with the initiator's hidden value."""
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    mallory = create_identity(provider, "Mallory")

    async def attacker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hello_init = await read_frame(reader)
        ciphertext, _ = provider.ml_kem_encapsulate(
            b64decode(hello_init["ephemeral"]["ml_kem_768_public"])
        )
        # Everything in the attacker's reply is fixed apart from the init hash.
        fixed = DeterministicFakeCryptoProvider(seed=b"fixed-reply")
        await write_frame(
            writer,
            hs.build_hello_resp(
                fixed, mallory, fixed.generate_x25519_keypair(), ciphertext, hello_init
            ),
        )
        await read_frame(reader)

    first = await _run_against_initiator(provider, alice, attacker)
    second = await _run_against_initiator(provider, alice, attacker)
    assert isinstance(first, hs.HandshakeResult)
    assert isinstance(second, hs.HandshakeResult)
    assert first.session.pairing_pin != second.session.pairing_pin


@pytest.mark.parametrize("bob_is_greater", [True, False])
async def test_replayed_hello_init_does_not_disturb_live_session(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, bob_is_greater: bool
) -> None:
    """Both peer-ID orderings are covered: the duplicate-connection rule depends on it."""
    provider = DeterministicFakeCryptoProvider()

    def node(name: str) -> PeerManager:
        return PeerManager(
            local_identity=create_identity(provider, name),
            database=Database(tmp_path / f"{name}-{provider.random_bytes(4).hex()}"),
            provider=provider,
        )

    while True:
        alice, bob = node("Alice"), node("Bob")
        if (bob.local_identity.peer_id > alice.local_identity.peer_id) == bob_is_greater:
            break
    alice_id = alice.local_identity.peer_id
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    on_the_wire: list[dict[str, Any]] = []
    original = hs.build_hello_init

    def spy(*args: Any, **kwargs: Any) -> dict[str, Any]:
        on_the_wire.append(original(*args, **kwargs))
        return on_the_wire[-1]

    monkeypatch.setattr(hs, "build_hello_init", spy)
    try:
        await connect_once(alice, host, port)
        for _ in range(50):
            if alice_id in bob.connections:
                break
            await asyncio.sleep(0.02)
        live = bob.connections[alice_id]
        stored = bob.database.get_peer(alice_id)
        assert stored is not None

        reader, writer = await asyncio.open_connection(host, port)
        await write_frame(writer, on_the_wire[0])
        await read_frame(reader)
        writer.close()
        await asyncio.sleep(0.2)

        assert bob.connections.get(alice_id) is live
        assert bob.local_identity.peer_id in alice.connections
        after = bob.database.get_peer(alice_id)
        assert after is not None
        assert after.last_known_port == stored.last_known_port
    finally:
        await listener.close()
        await alice.shutdown()
        await bob.shutdown()


def test_handshake_errors_are_protocol_errors() -> None:
    assert issubclass(HandshakeFailedError, ProtocolError)
    assert issubclass(ValidationError, ProtocolError)
