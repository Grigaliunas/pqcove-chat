from __future__ import annotations

import asyncio
import logging

from pqcchat.network.peer_manager import PeerManager
from pqcchat.protocol.handshake import perform_initiator_handshake

LOGGER = logging.getLogger(__name__)


async def connect_once(
    manager: PeerManager,
    host: str,
    port: int,
    *,
    connect_timeout: float = 10,
):
    async with asyncio.timeout(connect_timeout):
        reader, writer = await asyncio.open_connection(host, port)
    try:
        result = await perform_initiator_handshake(
            reader,
            writer,
            manager.provider,
            manager.local_identity,
        )
        return await manager.register_connection(
            result,
            reader,
            writer,
            direction="outbound",
            remote_host=host,
            remote_port=port,
        )
    except Exception:
        writer.close()
        await writer.wait_closed()
        raise


async def connect_with_backoff(
    manager: PeerManager,
    host: str,
    port: int,
    *,
    connect_timeout: float = 10,
    reconnect: bool = True,
    initial_delay: float = 2,
    max_delay: float = 60,
) -> None:
    delay = initial_delay
    while True:
        try:
            await connect_once(manager, host, port, connect_timeout=connect_timeout)
            return
        except Exception as exc:
            LOGGER.warning(
                "Outbound connection failed: host=%s port=%s error=%s",
                host,
                port,
                exc,
            )
            if not reconnect:
                return
            await asyncio.sleep(delay)
            delay = min(max_delay, delay * 2)
