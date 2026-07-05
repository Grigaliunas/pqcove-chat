from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def parse_json_bytes(payload: bytes) -> Any:
    return json.loads(payload.decode("utf-8"))


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def short_b64_digest(data: bytes, length: int = 16) -> str:
    return b64encode(sha256(data)[:length])


def fingerprint(public_material: bytes) -> str:
    digest = hashlib.sha256(public_material).hexdigest().upper()
    grouped = "-".join(digest[i : i + 4] for i in range(0, len(digest), 4))
    return f"SHA256:{grouped}"
