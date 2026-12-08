from __future__ import annotations

from typing import Any

from pqcchat.crypto.identity import PublicIdentity
from pqcchat.utils.encoding import b64decode, fingerprint
from pqcchat.utils.ids import peer_id_from_public_keys
from pqcchat.utils.text import sanitize_display_name

from .errors import HandshakeFailedError


def public_identity_from_handshake(message: dict[str, Any]) -> PublicIdentity:
    keys = message.get("identity_public_keys", {})
    try:
        ed25519_public = b64decode(str(keys["ed25519"]))
        ml_dsa_public = b64decode(str(keys["ml_dsa_65"]))
    except Exception as exc:
        raise HandshakeFailedError("handshake contains invalid identity keys") from exc
    peer_id = str(message.get("peer_id", ""))
    expected_peer_id = peer_id_from_public_keys(ed25519_public, ml_dsa_public)
    if peer_id != expected_peer_id:
        raise HandshakeFailedError("peer_id does not match presented identity keys")
    return PublicIdentity(
        peer_id=peer_id,
        # The name is the peer's own choice; clean it once here so that no
        # later code can print or store its control characters.
        display_name=sanitize_display_name(str(message.get("display_name", ""))),
        fingerprint=fingerprint(ed25519_public + ml_dsa_public),
        ed25519_public=ed25519_public,
        ml_dsa_public=ml_dsa_public,
    )
