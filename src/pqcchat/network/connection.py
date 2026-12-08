from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from pqcchat.crypto.session import SecureSession


@dataclass
class PeerConnection:
    peer_id: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    session: SecureSession
    direction: Literal["inbound", "outbound"]
    remote_host: str
    remote_port: int
    connected_at: datetime
    # Event-loop time of the last frame received; drives the heartbeat check.
    last_received_at: float = field(default_factory=lambda: asyncio.get_running_loop().time())
    # Frames must reach the wire in counter order; this keeps "take the next
    # counter" and "write the frame" together across concurrent senders.
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def close(self) -> None:
        self.writer.close()
