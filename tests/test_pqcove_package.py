from __future__ import annotations

from pqcove.crypto.provider import DeterministicFakeCryptoProvider


def test_pqcove_package_facade_exposes_crypto_modules() -> None:
    provider = DeterministicFakeCryptoProvider()
    assert provider.insecure is True
