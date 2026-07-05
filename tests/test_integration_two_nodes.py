from __future__ import annotations

import asyncio

from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.network.dialer import connect_once
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.frames import encode_frame
from pqcchat.storage.database import Database


async def _wait_for_connection(manager: PeerManager, peer_id: str) -> None:
    for _ in range(50):
        if peer_id in manager.connections:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"connection to {peer_id} was not established")


async def test_integration_two_nodes_exchange_messages(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    alice_identity = create_identity(provider, "Alice")
    bob_identity = create_identity(provider, "Bob")
    alice_db = Database(tmp_path / "alice")
    bob_db = Database(tmp_path / "bob")
    alice = PeerManager(
        local_identity=alice_identity,
        database=alice_db,
        provider=provider,
    )
    bob = PeerManager(
        local_identity=bob_identity,
        database=bob_db,
        provider=provider,
    )
    alice_listener = InboundListener(alice, "127.0.0.1", 0)
    bob_listener = InboundListener(bob, "127.0.0.1", 0)
    await alice_listener.start()
    await bob_listener.start()
    try:
        await connect_once(bob, *alice_listener.bound_address())
        await _wait_for_connection(alice, bob_identity.peer_id)
        await _wait_for_connection(bob, alice_identity.peer_id)

        frame = await bob.send_message(alice_identity.peer_id, "Hello Alice")
        assert b"Hello Alice" not in encode_frame(frame)
        alice_msg = await asyncio.wait_for(alice.incoming.get(), timeout=2)
        assert alice_msg.body == "Hello Alice"

        await alice.send_message(bob_identity.peer_id, "Hello Bob")
        bob_msg = await asyncio.wait_for(bob.incoming.get(), timeout=2)
        assert bob_msg.body == "Hello Bob"

        alice_session = alice.connections[bob_identity.peer_id].session
        bob_session = bob.connections[alice_identity.peer_id].session
        assert alice_session.session_id == bob_session.session_id
        assert alice_session.pairing_pin == bob_session.pairing_pin
        assert alice_db.latest_pairing_pin(bob_identity.peer_id) == alice_session.pairing_pin
        assert bob_db.latest_pairing_pin(alice_identity.peer_id) == bob_session.pairing_pin
    finally:
        await alice_listener.close()
        await bob_listener.close()
        await alice.shutdown()
        await bob.shutdown()
