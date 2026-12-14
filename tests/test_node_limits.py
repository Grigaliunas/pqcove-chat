"""Resource limits, heartbeat, blocking, and policy settings of a running node."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import pytest

from pqcchat.cli import _require_verified_peers
from pqcchat.config import load_config
from pqcchat.constants import INSECURE_DEV_SUITE, MAX_FRAME_SIZE
from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.network.dialer import connect_once
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.errors import FrameTooLargeError, PeerBlockedError
from pqcchat.protocol.frames import read_frame
from pqcchat.protocol.handshake import perform_initiator_handshake
from pqcchat.storage.database import Database


def _node(provider: DeterministicFakeCryptoProvider, tmp_path: Any, name: str, **kwargs: Any):
    return PeerManager(
        local_identity=create_identity(provider, name),
        database=Database(tmp_path / name),
        provider=provider,
        **kwargs,
    )


async def _until(condition, *, seconds: float = 2) -> bool:
    for _ in range(int(seconds / 0.02)):
        if condition():
            return True
        await asyncio.sleep(0.02)
    return bool(condition())


async def test_read_frame_enforces_caller_limit() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data((100_000).to_bytes(4, "big"))
    with pytest.raises(FrameTooLargeError):
        await read_frame(reader, max_size=64 * 1024)
    # A caller cannot raise the limit above the protocol maximum either.
    reader = asyncio.StreamReader()
    reader.feed_data((MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
    with pytest.raises(FrameTooLargeError):
        await read_frame(reader, max_size=10 * MAX_FRAME_SIZE)


async def test_listener_bounds_pending_handshakes(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    listener = InboundListener(bob, "127.0.0.1", 0, max_pending_handshakes=2)
    await listener.start()
    host, port = listener.bound_address()
    streams = [await asyncio.open_connection(host, port) for _ in range(6)]
    try:
        assert await _until(lambda: sum(reader.at_eof() for reader, _ in streams) == 4)
        assert listener._pending_handshakes == 2
    finally:
        for _, writer in streams:
            writer.close()
        await listener.close()
        await bob.shutdown()


async def test_connection_limit_refuses_extra_peers(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob", max_connections=1)
    alice = _node(provider, tmp_path, "Alice")
    carol = _node(provider, tmp_path, "Carol")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    try:
        await connect_once(alice, host, port)
        assert await _until(lambda: alice.local_identity.peer_id in bob.connections)
        await connect_once(carol, host, port)
        assert await _until(lambda: bob.local_identity.peer_id not in carol.connections)
        assert list(bob.connections) == [alice.local_identity.peer_id]
        assert bob.database.get_peer(carol.local_identity.peer_id) is None
    finally:
        await listener.close()
        for node in (alice, bob, carol):
            await node.shutdown()


async def test_heartbeat_keeps_live_peers_and_drops_silent_ones(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob", heartbeat_interval=0.05)
    alice = _node(provider, tmp_path, "Alice", heartbeat_interval=0.05)
    silent = create_identity(provider, "Silent")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    # Completes the handshake, then never reads or answers a PING again.
    reader, writer = await asyncio.open_connection(host, port)
    try:
        await connect_once(alice, host, port)
        await perform_initiator_handshake(reader, writer, provider, silent)
        assert await _until(lambda: silent.peer_id in bob.connections)
        assert await _until(lambda: silent.peer_id not in bob.connections)
        await asyncio.sleep(0.3)
        assert alice.local_identity.peer_id in bob.connections
        assert bob.local_identity.peer_id in alice.connections
    finally:
        writer.close()
        await listener.close()
        for node in (alice, bob):
            await node.shutdown()


async def test_blocking_drops_the_session_and_refuses_reconnects(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    alice = _node(provider, tmp_path, "Alice")
    alice_id = alice.local_identity.peer_id
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    try:
        await connect_once(alice, host, port)
        assert await _until(lambda: alice_id in bob.connections)
        await bob.block_peer(alice_id)
        assert alice_id not in bob.connections
        assert await _until(lambda: bob.local_identity.peer_id not in alice.connections)

        await connect_once(alice, host, port)
        assert await _until(lambda: bob.local_identity.peer_id not in alice.connections)
        assert alice_id not in bob.connections

        with pytest.raises(PeerBlockedError):
            bob.database.mark_peer_verified(alice_id)
        bob.database.unblock_peer(alice_id)
        peer = bob.database.get_peer(alice_id)
        assert peer is not None and peer.verification_status == "unverified"
        await connect_once(alice, host, port)
        assert await _until(lambda: alice_id in bob.connections)
    finally:
        await listener.close()
        for node in (alice, bob):
            await node.shutdown()


def test_block_commands_reject_unknown_peers(tmp_path) -> None:
    database = Database(tmp_path)
    for action in (database.block_peer, database.unblock_peer, database.mark_peer_verified):
        with pytest.raises(KeyError):
            action("pqc1-unknown")


async def test_shim_sessions_are_not_labelled_post_quantum(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    assert provider.insecure
    bob = _node(provider, tmp_path, "Bob")
    alice = _node(provider, tmp_path, "Alice")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    try:
        connection = await connect_once(alice, host, port)
        assert connection is not None
        assert connection.session.algorithm_suite == INSECURE_DEV_SUITE
        assert await _until(lambda: alice.local_identity.peer_id in bob.connections)
        await alice.send_message(bob.local_identity.peer_id, "hello")
        incoming = await asyncio.wait_for(bob.incoming.get(), timeout=2)
        assert "NOT PQC" in incoming.crypto_label
    finally:
        await listener.close()
        for node in (alice, bob):
            await node.shutdown()


def test_first_contact_setting_is_enforced(tmp_path) -> None:
    assert not _require_verified_peers(load_config(tmp_path))
    (tmp_path / "pqcove.toml").write_text(
        "[security]\nallow_unverified_first_contact = false\n", encoding="utf-8"
    )
    assert _require_verified_peers(load_config(tmp_path))
    (tmp_path / "pqcove.toml").write_text(
        "[security]\nrequire_verified_peers = true\n", encoding="utf-8"
    )
    assert _require_verified_peers(load_config(tmp_path))


async def _peer_that_stops_reading(provider, node):
    """Finish a handshake with ``node`` from a raw socket, then never read again."""
    listener = InboundListener(node, "127.0.0.1", 0)
    await listener.start()
    reader, writer = await asyncio.open_connection(*listener.bound_address())
    stuck = create_identity(provider, "Stuck")
    await perform_initiator_handshake(reader, writer, provider, stuck)
    assert await _until(lambda: stuck.peer_id in node.connections)
    return listener, writer, stuck.peer_id


def _flood(node, peer_id: str) -> list[asyncio.Task[Any]]:
    # Far more than the socket buffers hold, so the writes must block.
    return [asyncio.create_task(node.send_message(peer_id, "x" * 1_000_000)) for _ in range(12)]


def _pin_socket_buffers(node, peer_id: str, writer: asyncio.StreamWriter) -> None:
    """Fix the size of both kernel buffers of the connection to the peer.

    Left to itself Linux can still enlarge the send buffer of a connection
    whose peer has stopped reading, so a write that was blocked a moment ago
    gets out after all.
    """
    sending = node.connections[peer_id].writer.get_extra_info("socket")
    sending.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 64 * 1024)
    receiving = writer.get_extra_info("socket")
    receiving.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)


async def _until_stalled(
    node, peer_id: str, sends: list[asyncio.Task[Any]], *, seconds: float = 5
) -> bool:
    """Wait until the buffers are full and nothing has left for a while."""
    transport = node.connections[peer_id].writer.transport
    seen: tuple[int, int] | None = None
    unchanged = 0
    for _ in range(int(seconds / 0.02)):
        state = (transport.get_write_buffer_size(), sum(send.done() for send in sends))
        unchanged = unchanged + 1 if state == seen and state[0] > 0 else 0
        if unchanged >= 15:
            return True
        seen = state
        await asyncio.sleep(0.02)
    return False


async def _assert_released(node, peer_id: str, sends: list[asyncio.Task[Any]]) -> None:
    assert await _until(lambda: peer_id not in node.connections, seconds=5)
    results = await asyncio.wait_for(asyncio.gather(*sends, return_exceptions=True), timeout=5)
    failures = [result for result in results if isinstance(result, Exception)]
    assert failures and all(isinstance(failure, OSError) for failure in failures)
    await asyncio.wait_for(node.shutdown(), timeout=5)


async def test_heartbeat_drops_a_peer_that_stops_reading(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob", heartbeat_interval=0.05)
    listener, writer, peer_id = await _peer_that_stops_reading(provider, bob)
    try:
        # The blocked writes hold the send lock; the heartbeat must not queue
        # behind them, and the senders must be released, not left hanging.
        await _assert_released(bob, peer_id, _flood(bob, peer_id))
    finally:
        writer.transport.abort()
        await listener.close()


async def test_blocked_send_times_out_without_a_heartbeat(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob", send_timeout=0.2)
    listener, writer, peer_id = await _peer_that_stops_reading(provider, bob)
    try:
        sends = _flood(bob, peer_id)
        await _assert_released(bob, peer_id, sends)
        messages = {str(task.exception()) for task in sends if task.exception()}
        assert any("not reading" in message for message in messages)
    finally:
        writer.transport.abort()
        await listener.close()


async def test_shutdown_does_not_wait_for_a_peer_that_stops_reading(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    listener, writer, peer_id = await _peer_that_stops_reading(provider, bob)
    sends = _flood(bob, peer_id)
    try:
        await asyncio.sleep(0.2)
        assert peer_id in bob.connections
        await asyncio.wait_for(bob.shutdown(), timeout=5)
        assert peer_id not in bob.connections
        await asyncio.wait_for(asyncio.gather(*sends, return_exceptions=True), timeout=5)
    finally:
        writer.transport.abort()
        await listener.close()


async def test_listener_close_does_not_wait_for_connected_peers(tmp_path) -> None:
    # Server.wait_closed() waits for accepted connections from Python 3.12.1
    # and Server.close_clients() only exists from 3.13, so the listener has to
    # end its own connections or a connected peer keeps the node from exiting.
    provider = DeterministicFakeCryptoProvider()
    alice = _node(provider, tmp_path, "Alice")
    bob = _node(provider, tmp_path, "Bob")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    try:
        await connect_once(alice, host, port)
        assert await _until(lambda: alice.local_identity.peer_id in bob.connections)
        await asyncio.wait_for(listener.close(), timeout=5)
        assert await _until(lambda: not bob.connections)
        assert await _until(lambda: not alice.connections)
    finally:
        for node in (alice, bob):
            await node.shutdown()


async def test_listener_close_does_not_wait_for_a_pending_handshake(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    # Connects and then sends nothing, so the handshake stays pending.
    reader, writer = await asyncio.open_connection(host, port)
    try:
        assert await _until(lambda: listener._pending_handshakes == 1)
        await asyncio.wait_for(listener.close(), timeout=5)
        assert await _until(reader.at_eof)
        assert await _until(lambda: listener._pending_handshakes == 0)
    finally:
        writer.close()
        await bob.shutdown()


@pytest.mark.parametrize("drop", ["disconnect", "shutdown"])
async def test_send_cut_off_by_a_drop_is_not_reported_as_sent(tmp_path, drop: str) -> None:
    # Dropping a connection ends a blocked drain() without an error. A send
    # that was still waiting there must fail and must not be kept as sent.
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    listener, writer, peer_id = await _peer_that_stops_reading(provider, bob)
    # A send that is still getting out when the connection is closed
    # gracefully is allowed to finish. Only one that can no longer move is cut
    # off, so the test has to be sure the sends it looks at are of that kind.
    _pin_socket_buffers(bob, peer_id, writer)
    sends = _flood(bob, peer_id)
    try:
        assert await _until_stalled(bob, peer_id, sends)
        blocked = [send for send in sends if not send.done()]
        assert blocked
        kept = len(bob.message_history(peer_id, limit=100))
        if drop == "disconnect":
            await asyncio.wait_for(bob.disconnect(peer_id), timeout=5)
        else:
            await asyncio.wait_for(bob.shutdown(), timeout=5)
        results = await asyncio.wait_for(
            asyncio.gather(*blocked, return_exceptions=True), timeout=5
        )
        assert all(isinstance(result, OSError) for result in results), results
        assert len(bob.message_history(peer_id, limit=100)) == kept
    finally:
        writer.transport.abort()
        await listener.close()
        await bob.shutdown()


async def test_send_is_reported_only_once_its_whole_frame_has_left(tmp_path) -> None:
    # drain() says nothing about a frame that fits the transport's buffer, and
    # returns for a larger one while its last bytes are still there. Dropping
    # the peer discards whatever the transport holds, so a send reported at
    # that point would be kept as sent although part of it never left.
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob", send_timeout=0.2)
    listener, writer, peer_id = await _peer_that_stops_reading(provider, bob)
    # Buffers that grow could take every frame this test sends.
    _pin_socket_buffers(bob, peer_id, writer)
    transport = bob.connections[peer_id].writer.transport
    reported = 0
    try:
        with pytest.raises(ConnectionError, match="not reading"):
            # Small frames: the system takes some whole, then one only in part.
            for _ in range(500):
                await bob.send_message(peer_id, "x" * 10_000)
                assert transport.get_write_buffer_size() == 0
                reported += 1
        assert reported
        assert len(bob.message_history(peer_id, limit=1000)) == reported
    finally:
        writer.transport.abort()
        await listener.close()
        await bob.shutdown()


async def test_disconnect_lets_a_send_that_is_under_way_finish(tmp_path) -> None:
    # A send that is only waiting for a slow peer must not be reported as
    # failed because the connection is closed while its frame still gets out.
    provider = DeterministicFakeCryptoProvider()
    bob = _node(provider, tmp_path, "Bob")
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    reader, writer = await asyncio.open_connection(*listener.bound_address())
    slow = create_identity(provider, "Slow")
    await perform_initiator_handshake(reader, writer, provider, slow)
    assert await _until(lambda: slow.peer_id in bob.connections)
    sends = _flood(bob, slow.peer_id)
    try:
        await asyncio.sleep(0.2)
        waiting = [send for send in sends if not send.done()]
        assert len(waiting) > 1
        kept = len(bob.message_history(slow.peer_id, limit=100))
        closing = asyncio.create_task(bob.disconnect(slow.peer_id))
        await asyncio.sleep(0.05)
        # The peer starts reading again and takes everything until EOF.
        await asyncio.wait_for(reader.read(), timeout=10)
        await asyncio.wait_for(closing, timeout=5)
        results = await asyncio.wait_for(
            asyncio.gather(*waiting, return_exceptions=True), timeout=5
        )
        # The send that was under way went out; the ones queued behind it did not.
        assert not isinstance(results[0], BaseException), results[0]
        assert all(isinstance(result, OSError) for result in results[1:]), results
        assert len(bob.message_history(slow.peer_id, limit=100)) == kept + 1
    finally:
        writer.transport.abort()
        await listener.close()
        await bob.shutdown()
