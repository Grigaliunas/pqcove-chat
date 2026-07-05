from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass
from typing import Any, Literal

from pqcchat.constants import MSG_ACK, MSG_CHAT, MSG_ERROR, MSG_PING, MSG_PONG
from pqcchat.crypto.hybrid import DecryptedMessage, decrypt_text_message, encrypt_text_message
from pqcchat.crypto.identity import LocalIdentity
from pqcchat.crypto.provider import CryptoProvider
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


class PeerManager:
    def __init__(
        self,
        *,
        local_identity: LocalIdentity,
        database: Database,
        provider: CryptoProvider,
        require_verified_peers: bool = False,
        store_plaintext_history: bool = False,
    ) -> None:
        self.local_identity = local_identity
        self.database = database
        self.provider = provider
        self.require_verified_peers = require_verified_peers
        self.store_plaintext_history = store_plaintext_history
        self.connections: dict[str, PeerConnection] = {}
        self.incoming: asyncio.Queue[IncomingMessage] = asyncio.Queue()
        self._tasks: set[asyncio.Task[None]] = set()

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
        self.database.store_session(
            session_id=result.session.session_id,
            peer_id=result.remote_identity.peer_id,
            algorithm_suite=result.session.algorithm_suite,
            pairing_pin=result.session.pairing_pin,
            established_at=result.session.established_at.isoformat(),
            verified_at_start=result.session.verified_at_start,
        )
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
        task = asyncio.create_task(self._read_loop(connection))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        LOGGER.info(
            "Peer session established: peer_id=%s session_id=%s direction=%s verified=%s",
            connection.peer_id,
            connection.session.session_id,
            direction,
            result.session.verified_at_start,
        )
        return connection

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
        frame = encrypt_text_message(
            self.provider,
            connection.session,
            sender_peer_id=self.local_identity.peer_id,
            recipient_peer_id=peer_id,
            body=body,
        )
        await write_frame(connection.writer, frame)
        ciphertext = frame["ciphertext"].encode("utf-8")
        plaintext = body.encode("utf-8") if self.store_plaintext_history else None
        self.database.store_message(
            message_id=f"{connection.session.session_id}:{frame['counter']}:out",
            peer_id=peer_id,
            direction="outbound",
            session_id=connection.session.session_id,
            counter=int(frame["counter"]),
            ciphertext=ciphertext,
            plaintext_optional=plaintext,
            created_at=utcnow_iso(),
            received_at=None,
        )
        return frame

    def connected_peers(self) -> list[PeerConnection]:
        return list(self.connections.values())

    async def disconnect(self, peer_id: str) -> None:
        connection = self.connections.get(peer_id)
        if connection is None:
            raise KeyError(f"not connected to peer: {peer_id}")
        await self._close_connection(connection)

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
            await self._store_inbound(connection, decrypted)
            await write_frame(
                connection.writer,
                {
                    "type": MSG_ACK,
                    "session_id": connection.session.session_id,
                    "counter": decrypted.counter,
                    "timestamp": utcnow_iso(),
                },
            )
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
                )
            )
        elif message_type == MSG_PING:
            await write_frame(connection.writer, {"type": MSG_PONG, "timestamp": utcnow_iso()})
        elif message_type in {MSG_PONG, MSG_ACK}:
            return
        elif message_type == MSG_ERROR:
            LOGGER.warning("Peer sent error frame: peer_id=%s", connection.peer_id)

    async def _store_inbound(
        self,
        connection: PeerConnection,
        decrypted: DecryptedMessage,
    ) -> None:
        plaintext = decrypted.body.encode("utf-8") if self.store_plaintext_history else None
        self.database.store_message(
            message_id=decrypted.message_id,
            peer_id=connection.peer_id,
            direction="inbound",
            session_id=connection.session.session_id,
            counter=decrypted.counter,
            ciphertext=decrypted.ciphertext,
            plaintext_optional=plaintext,
            created_at=decrypted.created_at,
            received_at=utcnow_iso(),
        )

    async def _close_connection(self, connection: PeerConnection) -> None:
        current = self.connections.get(connection.peer_id)
        if current is connection:
            self.connections.pop(connection.peer_id, None)
        self.database.close_session(connection.session.session_id)
        connection.writer.close()
        with contextlib.suppress(Exception):
            await connection.writer.wait_closed()

    async def shutdown(self) -> None:
        connections = list(self.connections.values())
        for connection in connections:
            await self._close_connection(connection)
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
