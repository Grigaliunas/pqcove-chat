from __future__ import annotations

from pqcchat.crypto.provider import DeterministicFakeCryptoProvider


def test_fake_provider_sign_verify_and_kem() -> None:
    provider = DeterministicFakeCryptoProvider()
    ed = provider.generate_ed25519_keypair()
    signature = provider.ed25519_sign(ed.private_key, b"hello")
    provider.ed25519_verify(ed.public_key, b"hello", signature)

    ml_sig = provider.generate_ml_dsa_keypair()
    pq_signature = provider.ml_dsa_sign(ml_sig.private_key, b"hello-pq")
    provider.ml_dsa_verify(ml_sig.public_key, b"hello-pq", pq_signature)

    kem = provider.generate_ml_kem_keypair()
    ciphertext, shared_a = provider.ml_kem_encapsulate(kem.public_key)
    shared_b = provider.ml_kem_decapsulate(kem.private_key, ciphertext)
    assert shared_a == shared_b
    assert len(provider.hkdf(shared_a, b"salt", b"info", 32)) == 32
