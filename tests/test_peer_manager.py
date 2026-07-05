from __future__ import annotations

import pytest

from pqcchat.crypto.identity import PublicIdentity, create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.protocol.errors import PeerBlockedError
from pqcchat.storage.database import Database
from pqcchat.utils.encoding import fingerprint


def _public(identity) -> PublicIdentity:
    return PublicIdentity(
        peer_id=identity.peer_id,
        display_name=identity.display_name,
        fingerprint=identity.fingerprint,
        ed25519_public=identity.ed25519_public,
        ml_dsa_public=identity.ml_dsa_public,
    )


def test_peer_identity_change_blocks_connection(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    database = Database(tmp_path)
    alice = create_identity(provider, "Alice")
    database.remember_peer(_public(alice), host="127.0.0.1", port=7443)

    changed = PublicIdentity(
        peer_id=alice.peer_id,
        display_name="Alice",
        fingerprint=fingerprint(b"changed"),
        ed25519_public=b"changed-ed",
        ml_dsa_public=b"changed-ml",
    )
    with pytest.raises(PeerBlockedError):
        database.remember_peer(changed, host="127.0.0.1", port=7443)
    assert database.get_peer(alice.peer_id).verification_status == "blocked"
