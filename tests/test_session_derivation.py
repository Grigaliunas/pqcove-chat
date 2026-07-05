from __future__ import annotations

import re

from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import build_secure_session, derive_session_material


def test_session_id_matches_on_both_sides() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = "pqc1-alice"
    bob = "pqc1-bob"
    kwargs = {
        "x25519_shared_secret": b"x" * 32,
        "mlkem_shared_secret": b"k" * 32,
        "transcript_hash": b"t" * 32,
    }
    alice_material = derive_session_material(
        provider, local_peer_id=alice, remote_peer_id=bob, **kwargs
    )
    bob_material = derive_session_material(
        provider, local_peer_id=bob, remote_peer_id=alice, **kwargs
    )
    assert alice_material.session_id == bob_material.session_id
    assert alice_material.pairing_pin == bob_material.pairing_pin
    assert re.fullmatch(r"\d{3}-\d{3}-\d{3}", alice_material.pairing_pin)
    alice_session = build_secure_session(
        local_peer_id=alice,
        remote_peer_id=bob,
        remote_display_name="Bob",
        verified_at_start=False,
        material=alice_material,
    )
    bob_session = build_secure_session(
        local_peer_id=bob,
        remote_peer_id=alice,
        remote_display_name="Alice",
        verified_at_start=False,
        material=bob_material,
    )
    assert alice_session.send_key == bob_session.recv_key
    assert bob_session.send_key == alice_session.recv_key
    assert alice_session.send_nonce_prefix == bob_session.recv_nonce_prefix
    assert alice_session.pairing_pin == bob_session.pairing_pin
