from __future__ import annotations

import asyncio
import re

import pytest

from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.protocol.errors import HandshakeFailedError
from pqcchat.protocol.handshake import (
    build_hello_init,
    perform_initiator_handshake,
    perform_responder_handshake,
    verify_handshake_message,
)


async def test_handshake_success() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")
    server_result = asyncio.Future()

    accepted: list[asyncio.StreamWriter] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted.append(writer)
        result = await perform_responder_handshake(reader, writer, provider, alice)
        server_result.set_result(result)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    reader, writer = await asyncio.open_connection(host, port)
    try:
        client_result = await perform_initiator_handshake(reader, writer, provider, bob)
        responder_result = await asyncio.wait_for(server_result, timeout=2)
        assert client_result.remote_identity.peer_id == alice.peer_id
        assert responder_result.remote_identity.peer_id == bob.peer_id
        assert client_result.session.session_id == responder_result.session.session_id
        assert client_result.session.pairing_pin == responder_result.session.pairing_pin
        assert re.fullmatch(r"\d{3}-\d{3}-\d{3}", client_result.session.pairing_pin)
        assert client_result.session.send_key == responder_result.session.recv_key
    finally:
        writer.close()
        await writer.wait_closed()
        # Server.wait_closed() waits for accepted connections from Python 3.12.1.
        for accepted_writer in accepted:
            accepted_writer.close()
        server.close()
        await server.wait_closed()


def test_handshake_fails_on_bad_signature() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = create_identity(provider, "Alice")
    x_pair = provider.generate_x25519_keypair()
    kem_pair = provider.generate_ml_kem_keypair()
    message = build_hello_init(provider, alice, x_pair, kem_pair, b"\x00" * 32)
    message["display_name"] = "Mallory"
    with pytest.raises(HandshakeFailedError):
        verify_handshake_message(provider, message)
