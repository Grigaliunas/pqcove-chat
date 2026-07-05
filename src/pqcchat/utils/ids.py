from __future__ import annotations

import secrets

from .encoding import short_b64_digest


def random_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(12)}"


def peer_id_from_public_keys(ed25519_public: bytes, ml_dsa_public: bytes) -> str:
    return "pqc1-" + short_b64_digest(b"pqcove-peer-id" + ed25519_public + ml_dsa_public, 14)
