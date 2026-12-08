from __future__ import annotations

import asyncio
from typing import Any

from pqcchat.constants import MAX_FRAME_SIZE, SUPPORTED_MESSAGE_TYPES
from pqcchat.utils.encoding import canonical_json_bytes, parse_json_bytes

from .errors import FrameTooLargeError, InvalidMessageTypeError, ProtocolError


def encode_frame(frame: dict[str, Any]) -> bytes:
    _validate_message_type(frame)
    payload = canonical_json_bytes(frame)
    if len(payload) > MAX_FRAME_SIZE:
        raise FrameTooLargeError("frame exceeds maximum payload size")
    return len(payload).to_bytes(4, "big") + payload


def decode_frame_payload(payload: bytes) -> dict[str, Any]:
    if len(payload) > MAX_FRAME_SIZE:
        raise FrameTooLargeError("frame exceeds maximum payload size")
    try:
        frame = parse_json_bytes(payload)
    except Exception as exc:
        raise ProtocolError("frame is not valid UTF-8 JSON") from exc
    if not isinstance(frame, dict):
        raise ProtocolError("frame payload must be a JSON object")
    _validate_message_type(frame)
    return frame


async def read_frame(
    reader: asyncio.StreamReader, *, max_size: int = MAX_FRAME_SIZE
) -> dict[str, Any]:
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    if length > min(max_size, MAX_FRAME_SIZE):
        raise FrameTooLargeError("frame exceeds maximum payload size")
    payload = await reader.readexactly(length)
    return decode_frame_payload(payload)


async def write_frame(writer: asyncio.StreamWriter, frame: dict[str, Any]) -> None:
    writer.write(encode_frame(frame))
    await writer.drain()


def _validate_message_type(frame: dict[str, Any]) -> None:
    message_type = frame.get("type")
    if message_type not in SUPPORTED_MESSAGE_TYPES:
        raise InvalidMessageTypeError(f"unsupported message type: {message_type!r}")
