"""Handshake and messaging over real ML-KEM-768 and ML-DSA-65.

Skipped unless liboqs-python is installed; every other test uses the insecure
classical shim, so this is the only coverage of the post-quantum code path.
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("oqs")

from pqcchat.crypto.hybrid import decrypt_text_message, encrypt_text_message  # noqa: E402
from pqcchat.crypto.identity import create_identity  # noqa: E402
from pqcchat.crypto.provider import OqsHybridProvider  # noqa: E402
from pqcchat.protocol.handshake import (  # noqa: E402
    perform_initiator_handshake,
    perform_responder_handshake,
)


async def test_real_pqc_handshake_and_message() -> None:
    provider = OqsHybridProvider()
    assert not provider.insecure
    alice = create_identity(provider, "Alice")
    bob = create_identity(provider, "Bob")
    assert len(alice.ml_dsa_public) == 1952  # ML-DSA-65 public key size
    responder: asyncio.Future = asyncio.Future()

    accepted_writers: list[asyncio.StreamWriter] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted_writers.append(writer)
        try:
            responder.set_result(await perform_responder_handshake(reader, writer, provider, bob))
        except Exception as exc:
            responder.set_exception(exc)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    host, port = server.sockets[0].getsockname()[:2]
    reader, writer = await asyncio.open_connection(host, port)
    try:
        initiator = await perform_initiator_handshake(reader, writer, provider, alice)
        accepted = await asyncio.wait_for(responder, timeout=10)
        assert initiator.session.pairing_pin == accepted.session.pairing_pin
        assert initiator.session.send_key == accepted.session.recv_key
        frame = encrypt_text_message(
            provider,
            initiator.session,
            sender_peer_id=alice.peer_id,
            recipient_peer_id=bob.peer_id,
            body="labas",
        )
        message = decrypt_text_message(provider, accepted.session, frame, local_peer_id=bob.peer_id)
        assert message.body == "labas"
    finally:
        writer.close()
        # Server.wait_closed() waits for accepted connections from Python 3.12.1.
        for accepted_writer in accepted_writers:
            accepted_writer.close()
        server.close()
        await server.wait_closed()
