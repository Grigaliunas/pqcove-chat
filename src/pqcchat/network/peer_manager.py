from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any, Literal

from pqcchat.constants import (
    CLOSE_TIMEOUT_SECONDS,
    HEARTBEAT_MISSED_INTERVALS,
    INSECURE_DEV_SUITE,
    MAX_PEER_CONNECTIONS,
    MSG_ACK,
    MSG_CHAT,
    MSG_ERROR,
    MSG_PING,
    MSG_PONG,
    SEND_TIMEOUT_SECONDS,
)
from pqcchat.crypto.errors import DecryptionError
from pqcchat.crypto.hybrid import (
    DecryptedMessage,
    decrypt_control_frame,
    decrypt_text_message,
    encrypt_control_frame,
    encrypt_text_message,
)
from pqcchat.crypto.identity import LocalIdentity
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.crypto.storage_crypto import (
    NONCE_SIZE,
    decrypt_history_body,
    derive_history_key,
    encrypt_history_body,
)
from pqcchat.network.connection import PeerConnection
from pqcchat.protocol.errors import PeerBlockedError, ProtocolError
from pqcchat.protocol.frames import read_frame, write_frame
from pqcchat.protocol.handshake import HandshakeResult
from pqcchat.storage.database import Database
from pqcchat.utils.time import utcnow, utcnow_iso

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class IncomingMessage:
    peer_id: str
    display_name: str
    verification_status: str
    session_id: str
    body: str
    created_at: str
    crypto_label: str = "PQC"


@dataclass(frozen=True)
class HistoryEntry:
    when: str
    direction: str
    counter: int
    # None when the body was not kept, or was kept but can no longer be read.
    body: str | None
    stored: bool


class PeerManager:
    def __init__(
        self,
        *,
        local_identity: LocalIdentity,
        database: Database,
        provider: CryptoProvider,
        require_verified_peers: bool = False,
        store_plaintext_history: bool = False,
        heartbeat_interval: float | None = None,
        max_connections: int = MAX_PEER_CONNECTIONS,
        send_timeout: float = SEND_TIMEOUT_SECONDS,
    ) -> None:
        self.local_identity = local_identity
        self.database = database
        self.provider = provider
        self.require_verified_peers = require_verified_peers
        self.store_plaintext_history = store_plaintext_history
        self.heartbeat_interval = heartbeat_interval if heartbeat_interval else None
        self.max_connections = max_connections
        self.send_timeout = send_timeout
        self.connections: dict[str, PeerConnection] = {}
        self.incoming: asyncio.Queue[IncomingMessage] = asyncio.Queue()
        self._tasks: set[asyncio.Task[None]] = set()
        self._history_key = derive_history_key(
            local_identity.ed25519_private + local_identity.ml_dsa_private
        )
        # Older versions kept history bodies as plain text; seal any that remain.
        converted = database.encrypt_legacy_history(self._history_key)
        if converted:
            LOGGER.info("Encrypted %d stored message bodies at rest.", converted)

    async def register_connection(
        self,
        result: HandshakeResult,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        direction: Literal["inbound", "outbound"],
        remote_host: str,
        remote_port: int,
    ) -> PeerConnection | None:
        peer_id = result.remote_identity.peer_id
        # Identities are free to create, so without a ceiling one remote host
        # could hold open any number of sessions and fill the peer table.
        if peer_id not in self.connections and len(self.connections) >= self.max_connections:
            writer.close()
            await writer.wait_closed()
            raise PeerBlockedError("connection limit reached")
        peer_record = self.database.remember_peer(
            result.remote_identity,
            host=remote_host,
            port=remote_port,
        )
        if self.require_verified_peers and peer_record.verification_status != "verified":
            writer.close()
            await writer.wait_closed()
            raise PeerBlockedError("peer is not verified")

        result.session.verified_at_start = peer_record.verification_status == "verified"
        if self.provider.insecure:
            # Never record or show a shim session under the post-quantum suite name.
            result.session.algorithm_suite = INSECURE_DEV_SUITE
        self.database.store_session(
            session_id=result.session.session_id,
            peer_id=result.remote_identity.peer_id,
            algorithm_suite=result.session.algorithm_suite,
            pairing_pin=result.session.pairing_pin,
            established_at=result.session.established_at.isoformat(),
            verified_at_start=result.session.verified_at_start,
        )
        # Keep nothing of a frame in the transport once drain() has returned.
        # With the default limits it returns while up to 64 KiB is still
        # buffered in this process, and dropping the peer discards that, so a
        # frame could be reported as sent although part of it never left.
        writer.transport.set_write_buffer_limits(high=0)
        connection = PeerConnection(
            peer_id=result.remote_identity.peer_id,
            reader=reader,
            writer=writer,
            session=result.session,
            direction=direction,
            remote_host=remote_host,
            remote_port=remote_port,
            connected_at=utcnow(),
        )
        keep = await self._deduplicate(connection)
        if not keep:
            return None
        self.connections[connection.peer_id] = connection
        self._start_task(self._read_loop(connection))
        if self.heartbeat_interval is not None:
            self._start_task(self._heartbeat_loop(connection, self.heartbeat_interval))
        LOGGER.info(
            "Peer session established: peer_id=%s session_id=%s direction=%s verified=%s",
            connection.peer_id,
            connection.session.session_id,
            direction,
            result.session.verified_at_start,
        )
        return connection

    def _start_task(self, coroutine: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _deduplicate(self, new_connection: PeerConnection) -> bool:
        existing = self.connections.get(new_connection.peer_id)
        if existing is None:
            return True
        keep_direction = (
            "outbound" if self.local_identity.peer_id < new_connection.peer_id else "inbound"
        )
        LOGGER.info("Duplicate peer connection detected. Keeping deterministic connection.")
        if new_connection.direction == keep_direction:
            await self._close_connection(existing)
            return True
        await self._close_connection(new_connection)
        return False

    async def send_message(self, peer_id: str, body: str) -> dict[str, Any]:
        connection = self.connections.get(peer_id)
        if connection is None:
            raise KeyError(f"not connected to peer: {peer_id}")
        frame = await self._seal_and_write(
            connection,
            lambda: encrypt_text_message(
                self.provider,
                connection.session,
                sender_peer_id=self.local_identity.peer_id,
                recipient_peer_id=peer_id,
                body=body,
            ),
        )
        ciphertext = frame["ciphertext"].encode("utf-8")
        message_id = f"{connection.session.session_id}:{frame['counter']}:out"
        self.database.store_message(
            message_id=message_id,
            peer_id=peer_id,
            direction="outbound",
            session_id=connection.session.session_id,
            counter=int(frame["counter"]),
            ciphertext=ciphertext,
            body_encrypted=self._seal_body(message_id, body),
            created_at=utcnow_iso(),
            received_at=None,
        )
        return frame

    def _seal_body(self, message_id: str, body: str) -> bytes | None:
        if not self.store_plaintext_history:
            return None
        return encrypt_history_body(
            self._history_key,
            body.encode("utf-8"),
            message_id=message_id,
            nonce=self.provider.random_bytes(NONCE_SIZE),
        )

    def message_history(self, peer_id: str, *, limit: int = 20) -> list[HistoryEntry]:
        """Stored messages for a peer, newest first, with readable bodies decrypted."""
        entries = []
        for record in self.database.message_history(peer_id, limit=limit):
            body: str | None = None
            if record.body_encrypted is not None:
                with contextlib.suppress(DecryptionError):
                    body = decrypt_history_body(
                        self._history_key, record.body_encrypted, message_id=record.message_id
                    ).decode("utf-8", errors="replace")
            entries.append(
                HistoryEntry(
                    when=record.received_at or record.created_at,
                    direction=record.direction,
                    counter=record.counter,
                    body=body,
                    stored=record.body_encrypted is not None,
                )
            )
        return entries

    async def _send_control(
        self, connection: PeerConnection, frame_type: str, payload: dict[str, Any]
    ) -> None:
        await self._seal_and_write(
            connection,
            lambda: encrypt_control_frame(
                self.provider,
                connection.session,
                frame_type=frame_type,
                sender_peer_id=self.local_identity.peer_id,
                recipient_peer_id=connection.peer_id,
                payload=payload,
            ),
        )

    async def _seal_and_write(
        self, connection: PeerConnection, seal: Callable[[], dict[str, Any]]
    ) -> dict[str, Any]:
        """Take the next counter, seal a frame and hand it to the network.

        Sealing and writing happen under the connection's send lock so frames
        leave in counter order. The whole step is bounded: a peer that keeps
        the connection open but stops reading fills the socket buffer, and
        without a limit every later sender, the heartbeat included, would
        queue behind the blocked write for as long as TCP stays up.
        """
        try:
            async with asyncio.timeout(self.send_timeout):
                async with connection.send_lock:
                    if self.connections.get(connection.peer_id) is not connection:
                        raise ConnectionError("connection is closed")
                    frame = seal()
                    await write_frame(connection.writer, frame)
                    # drain() has returned, so the transport holds none of the
                    # frame any more (see register_connection). It also
                    # returns, without an error, when the connection is dropped
                    # while it waits, and the bytes still buffered are then
                    # discarded. Such a frame may never have left, so it is not
                    # reported as sent. A graceful close waits for this lock
                    # first, so it does not end up here.
                    if connection.writer.is_closing():
                        raise ConnectionError("connection closed while the frame was being sent")
                    return frame
        except TimeoutError:
            LOGGER.warning("Peer is not reading; dropping: peer_id=%s", connection.peer_id)
            await self._close_connection(connection, abort=True)
            raise ConnectionError("peer is not reading; connection dropped") from None

    def connected_peers(self) -> list[PeerConnection]:
        return list(self.connections.values())

    async def disconnect(self, peer_id: str) -> None:
        connection = self.connections.get(peer_id)
        if connection is None:
            raise KeyError(f"not connected to peer: {peer_id}")
        await self._close_connection(connection)

    async def block_peer(self, peer_id: str) -> None:
        """Refuse this peer from now on and drop any session it has open."""
        self.database.block_peer(peer_id)
        connection = self.connections.get(peer_id)
        if connection is not None:
            await self._close_connection(connection)

    async def _heartbeat_loop(self, connection: PeerConnection, interval: float) -> None:
        """Ping the peer every ``interval`` seconds and drop it once it goes silent.

        Without this a peer that vanished without closing TCP (sleep, lost
        Wi-Fi) would be shown as connected until the next send failed.

        A ping gets one interval to leave. If it cannot, the peer is not
        reading, and waiting longer would also stall the silence check below.
        """
        loop = asyncio.get_running_loop()
        try:
            while True:
                await asyncio.sleep(interval)
                if self.connections.get(connection.peer_id) is not connection:
                    return
                silent_for = loop.time() - connection.last_received_at
                if silent_for > interval * HEARTBEAT_MISSED_INTERVALS:
                    LOGGER.warning("Peer heartbeat timed out: peer_id=%s", connection.peer_id)
                    break
                try:
                    async with asyncio.timeout(interval):
                        await self._send_control(connection, MSG_PING, {"timestamp": utcnow_iso()})
                except TimeoutError:
                    LOGGER.warning("Peer is not reading pings: peer_id=%s", connection.peer_id)
                    break
        except (ConnectionError, OSError) as exc:
            LOGGER.info("Peer heartbeat failed: peer_id=%s error=%s", connection.peer_id, exc)
        # The peer is gone or stuck, so there is nobody to flush unsent data to.
        await self._close_connection(connection, abort=True)

    async def _read_loop(self, connection: PeerConnection) -> None:
        try:
            while True:
                frame = await read_frame(connection.reader)
                await self._handle_frame(connection, frame)
        except asyncio.IncompleteReadError:
            LOGGER.info("Peer disconnected: peer_id=%s", connection.peer_id)
        except (ProtocolError, PeerBlockedError) as exc:
            LOGGER.warning("Peer protocol error: peer_id=%s error=%s", connection.peer_id, exc)
        except Exception as exc:
            LOGGER.warning("Peer connection failed: peer_id=%s error=%s", connection.peer_id, exc)
        finally:
            await self._close_connection(connection)

    async def _handle_frame(self, connection: PeerConnection, frame: dict[str, Any]) -> None:
        message_type = frame.get("type")
        if message_type == MSG_CHAT:
            decrypted = decrypt_text_message(
                self.provider,
                connection.session,
                frame,
                local_peer_id=self.local_identity.peer_id,
            )
            self._mark_alive(connection)
            await self._store_inbound(connection, decrypted)
            peer = self.database.get_peer(connection.peer_id)
            verification = peer.verification_status if peer else "unverified"
            await self.incoming.put(
                IncomingMessage(
                    peer_id=connection.peer_id,
                    display_name=connection.session.peer_display_name,
                    verification_status=verification,
                    session_id=connection.session.session_id,
                    body=decrypted.body,
                    created_at=decrypted.created_at,
                    crypto_label="DEV-SHIM, NOT PQC" if self.provider.insecure else "PQC",
                )
            )
            # Acknowledge last: the message is already stored and shown even if
            # the peer is not reading and the ACK cannot be delivered.
            await self._send_control(
                connection,
                MSG_ACK,
                {"acked_counter": decrypted.counter, "timestamp": utcnow_iso()},
            )
        elif message_type in {MSG_PING, MSG_PONG, MSG_ACK}:
            # Raises unless the frame was sealed with this session's key, which
            # ends the connection: nobody on the path can fake liveness or an ACK.
            decrypt_control_frame(
                self.provider,
                connection.session,
                frame,
                local_peer_id=self.local_identity.peer_id,
            )
            self._mark_alive(connection)
            if message_type == MSG_PING:
                await self._send_control(connection, MSG_PONG, {"timestamp": utcnow_iso()})
        elif message_type == MSG_ERROR:
            # Error frames are not authenticated; they are logged and nothing else.
            LOGGER.warning("Peer sent error frame: peer_id=%s", connection.peer_id)

    @staticmethod
    def _mark_alive(connection: PeerConnection) -> None:
        """Record an authenticated frame; only those count for the heartbeat."""
        connection.last_received_at = asyncio.get_running_loop().time()

    async def _store_inbound(
        self,
        connection: PeerConnection,
        decrypted: DecryptedMessage,
    ) -> None:
        self.database.store_message(
            message_id=decrypted.message_id,
            peer_id=connection.peer_id,
            direction="inbound",
            session_id=connection.session.session_id,
            counter=decrypted.counter,
            ciphertext=decrypted.ciphertext,
            body_encrypted=self._seal_body(decrypted.message_id, decrypted.body),
            created_at=decrypted.created_at,
            received_at=utcnow_iso(),
        )

    async def _close_connection(self, connection: PeerConnection, *, abort: bool = False) -> None:
        """Close a connection. ``abort`` discards unsent data instead of flushing it."""
        current = self.connections.get(connection.peer_id)
        if current is connection:
            self.connections.pop(connection.peer_id, None)
        self.database.close_session(connection.session.session_id)
        writer = connection.writer
        if not abort:
            # Let a send that is already on its way finish first. Closing under
            # it would make it fail although its frame may still be flushed.
            # Senders queued behind it see that the connection is gone.
            try:
                async with asyncio.timeout(CLOSE_TIMEOUT_SECONDS):
                    async with connection.send_lock:
                        pass
            except TimeoutError:
                abort = True
        if abort:
            writer.transport.abort()
        else:
            writer.close()
        try:
            async with asyncio.timeout(CLOSE_TIMEOUT_SECONDS):
                await writer.wait_closed()
        except TimeoutError:
            # Unsent data and a peer that is not reading: a graceful close
            # would wait for as long as the peer keeps the socket open.
            LOGGER.warning("Unsent data discarded on close: peer_id=%s", connection.peer_id)
            writer.transport.abort()
        except Exception:
            LOGGER.debug("Connection closed with an error: peer_id=%s", connection.peer_id)

    async def shutdown(self) -> None:
        # Together, so the time to exit does not grow with the number of peers
        # that are slow to take their last data.
        connections = list(self.connections.values())
        await asyncio.gather(*(self._close_connection(connection) for connection in connections))
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
