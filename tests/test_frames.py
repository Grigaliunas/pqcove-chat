from __future__ import annotations

import pytest

from pqcchat.constants import MAX_FRAME_SIZE, MSG_PING
from pqcchat.protocol.errors import FrameTooLargeError
from pqcchat.protocol.frames import decode_frame_payload, encode_frame
from pqcchat.utils.encoding import canonical_json_bytes


def test_frame_roundtrip() -> None:
    frame = {"type": MSG_PING, "timestamp": "2026-07-05T13:30:00Z"}
    encoded = encode_frame(frame)
    length = int.from_bytes(encoded[:4], "big")
    assert length == len(encoded) - 4
    assert decode_frame_payload(encoded[4:]) == frame


def test_frame_rejects_oversized_payload() -> None:
    frame = {"type": MSG_PING, "payload": "x" * MAX_FRAME_SIZE}
    with pytest.raises(FrameTooLargeError):
        encode_frame(frame)
    with pytest.raises(FrameTooLargeError):
        decode_frame_payload(b"x" * (MAX_FRAME_SIZE + 1))


def test_canonical_json_stability() -> None:
    left = {"b": 2, "a": {"d": 4, "c": 3}}
    right = {"a": {"c": 3, "d": 4}, "b": 2}
    assert canonical_json_bytes(left) == canonical_json_bytes(right)
    assert canonical_json_bytes(left) == b'{"a":{"c":3,"d":4},"b":2}'
