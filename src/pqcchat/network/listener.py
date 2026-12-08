from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Sequence

from pqcchat.constants import MAX_PENDING_HANDSHAKES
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
        if self.server is None:
            return
        self.server.close()
        close_clients = getattr(self.server, "close_clients", None)
        if close_clients is not None:
            close_clients()
        try:
            await asyncio.wait_for(self.server.wait_closed(), timeout=5)
        except TimeoutError:
            abort_clients = getattr(self.server, "abort_clients", None)
            if abort_clients is not None:
                abort_clients()
            await self.server.wait_closed()
