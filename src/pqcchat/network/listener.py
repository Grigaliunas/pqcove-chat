from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import weakref
from collections.abc import Sequence

from pqcchat.constants import CLOSE_TIMEOUT_SECONDS, MAX_PENDING_HANDSHAKES
from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.handshake import perform_responder_handshake

LOGGER = logging.getLogger(__name__)


class InboundListener:
    def __init__(
        self,
        manager: PeerManager,
        host: str,
        port: int,
        *,
        max_pending_handshakes: int = MAX_PENDING_HANDSHAKES,
    ) -> None:
        self.manager = manager
        self.host = host
        self.port = port
        self.max_pending_handshakes = max_pending_handshakes
        self._pending_handshakes = 0
        # Every accepted connection, so close() can end them itself.
        self._clients: weakref.WeakSet[asyncio.StreamWriter] = weakref.WeakSet()
        self.server: asyncio.Server | None = None

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle_peer, self.host, self.port)
        sockets: Sequence[socket.socket] = self.server.sockets or []
        if sockets:
            bound_host, bound_port = sockets[0].getsockname()[:2]
            LOGGER.info("Listening on %s:%s", bound_host, bound_port)

    def bound_address(self) -> tuple[str, int]:
        if self.server is None or not self.server.sockets:
            return self.host, self.port
        host, port = self.server.sockets[0].getsockname()[:2]
        return str(host), int(port)

    async def _handle_peer(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peername = writer.get_extra_info("peername") or ("unknown", 0)
        remote_host, remote_port = str(peername[0]), int(peername[1])
        self._clients.add(writer)
        # Anyone who can reach the port can open connections, so the number
        # that may sit in the (time-limited) handshake at once is bounded.
        if self._pending_handshakes >= self.max_pending_handshakes:
            LOGGER.debug("Inbound peer refused, too many pending handshakes: %s", remote_host)
            writer.close()
            return
        self._pending_handshakes += 1
        try:
            try:
                result = await perform_responder_handshake(
                    reader,
                    writer,
                    self.manager.provider,
                    self.manager.local_identity,
                )
            finally:
                self._pending_handshakes -= 1
            await self.manager.register_connection(
                result,
                reader,
                writer,
                direction="inbound",
                remote_host=remote_host,
                remote_port=remote_port,
            )
        except Exception as exc:
            LOGGER.warning(
                "Inbound peer rejected: host=%s port=%s error=%s",
                remote_host,
                remote_port,
                exc,
            )
            writer.close()
            await writer.wait_closed()

    async def close(self) -> None:
        """Stop listening and end every connection this listener accepted.

        From Python 3.12.1 ``Server.wait_closed()`` waits for all accepted
        connections, and ``Server.close_clients()`` only exists from 3.13, so
        the listener closes its own connections and never waits without a
        limit: a peer that is still connected, or one that has stopped
        reading, must not keep the node from shutting down.
        """
        if self.server is None:
            return
        self.server.close()
        for writer in list(self._clients):
            writer.close()
        try:
            async with asyncio.timeout(CLOSE_TIMEOUT_SECONDS):
                await self.server.wait_closed()
        except TimeoutError:
            for writer in list(self._clients):
                writer.transport.abort()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(CLOSE_TIMEOUT_SECONDS):
                    await self.server.wait_closed()
