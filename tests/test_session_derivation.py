from __future__ import annotations

import hashlib
import re

from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import (
    build_secure_session,
    derive_pairing_pin,
    derive_session_material,
    key_confirmation_tag,
    sas_commitment,
)


def test_session_id_matches_on_both_sides() -> None:
    provider = DeterministicFakeCryptoProvider()
    alice = "pqc1-alice"
    bob = "pqc1-bob"
    kwargs = {
        "x25519_shared_secret": b"x" * 32,
        "mlkem_shared_secret": b"k" * 32,
        "transcript_hash": b"t" * 32,
        "sas_reveal": b"r" * 32,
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


def test_session_derivation_matches_shared_vectors() -> None:
    """Same inputs and expected outputs as sessionDerivationMatchesPythonVectors in
    android/core/protocol ProtocolTest.kt. Change both together or not at all."""
    transcript = hashlib.sha256(b"pqcove test transcript").digest()
    sas_reveal = bytes([7]) * 32
    material = derive_session_material(
        DeterministicFakeCryptoProvider(),
        local_peer_id="pqc1-BBBBBBBBBBBBBBBBBBB",
        remote_peer_id="pqc1-AAAAAAAAAAAAAAAAAAA",
        x25519_shared_secret=bytes(range(32)),
        mlkem_shared_secret=bytes(range(32, 64)),
        transcript_hash=transcript,
        sas_reveal=sas_reveal,
    )
    assert material.session_id == "sess_PBhokg7O-aZqm-_teki1zg"
    assert material.pairing_pin == "088-013-254"
    assert material.key_low_to_high.hex() == (
        "5bf3523014bd710af6ef55337b337c04ee1c8836ac9021772d6bc860b17fad6a"
    )
    assert material.key_high_to_low.hex() == (
        "4eb9d65edb1b90564f4a1bcd38b20fab3b562adda4a1643dd3ec3a4d02a2712f"
    )
    assert material.nonce_low_to_high.hex() == "4cfbe691"
    assert material.nonce_high_to_low.hex() == "6a7a927e"
    assert material.initiator_confirm_key.hex() == (
        "ee33a7fae3e9fac02b3cf609f0c576870453520e8340f9b7f1ed1b50f27f67ef"
    )
    assert sas_commitment(sas_reveal).hex() == (
        "9e3ad30f9f224af60c7e2bf5f07c1a3ea6f2fa05e47b3ff25754b1b7e84f236a"
    )
    tag = key_confirmation_tag(
        material.initiator_confirm_key, transcript_hash=transcript, sas_reveal=sas_reveal
    )
    assert tag.hex() == "a0d81d9fa25fbca34355fda0663d74b701f5af3ec0f7f51304bda9bb3c98728f"


def test_pairing_pin_depends_on_the_revealed_value() -> None:
    kwargs = {"transcript_hash": b"t" * 32, "low_peer_id": "pqc1-a", "high_peer_id": "pqc1-b"}
    assert derive_pairing_pin(sas_reveal=b"\x01" * 32, **kwargs) != derive_pairing_pin(
        sas_reveal=b"\x02" * 32, **kwargs
    )
