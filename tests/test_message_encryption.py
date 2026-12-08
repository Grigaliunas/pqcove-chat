from __future__ import annotations

import pytest

from pqcchat.crypto.hybrid import decrypt_text_message, encrypt_text_message
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import build_secure_session, derive_session_material
from pqcchat.protocol.errors import ReplayDetectedError
from pqcchat.protocol.frames import encode_frame


def _paired_sessions():
    provider = DeterministicFakeCryptoProvider()
    alice = "pqc1-alice"
    bob = "pqc1-bob"
    material = derive_session_material(
        provider,
        local_peer_id=alice,
        remote_peer_id=bob,
        x25519_shared_secret=b"x" * 32,
        mlkem_shared_secret=b"k" * 32,
        transcript_hash=b"t" * 32,
        sas_reveal=b"r" * 32,
    )
    alice_session = build_secure_session(
        local_peer_id=alice,
        remote_peer_id=bob,
        remote_display_name="Bob",
        verified_at_start=False,
        material=material,
    )
    bob_session = build_secure_session(
        local_peer_id=bob,
        remote_peer_id=alice,
        remote_display_name="Alice",
        verified_at_start=False,
        material=material,
    )
    return provider, alice, bob, alice_session, bob_session


def test_message_encrypt_decrypt() -> None:
    provider, alice, bob, alice_session, bob_session = _paired_sessions()
    frame = encrypt_text_message(
        provider,
        alice_session,
        sender_peer_id=alice,
        recipient_peer_id=bob,
        body="Hello Bob",
    )
    assert b"Hello Bob" not in encode_frame(frame)
    decrypted = decrypt_text_message(provider, bob_session, frame, local_peer_id=bob)
    assert decrypted.body == "Hello Bob"
    assert decrypted.sender_peer_id == alice


def test_message_rejects_replay_counter() -> None:
    provider, alice, bob, alice_session, bob_session = _paired_sessions()
    frame = encrypt_text_message(
        provider,
        alice_session,
        sender_peer_id=alice,
        recipient_peer_id=bob,
        body="Hello Bob",
    )
    decrypt_text_message(provider, bob_session, frame, local_peer_id=bob)
    with pytest.raises(ReplayDetectedError):
        decrypt_text_message(provider, bob_session, frame, local_peer_id=bob)
