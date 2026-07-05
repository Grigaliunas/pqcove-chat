from __future__ import annotations

import asyncio
from dataclasses import dataclass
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

    def close(self) -> None:
        self.writer.close()
