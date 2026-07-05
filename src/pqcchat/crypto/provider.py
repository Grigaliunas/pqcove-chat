from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Protocol, cast, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import CryptoProviderUnavailableError, DecryptionError, SignatureVerificationError


@dataclass(frozen=True)
class Ed25519KeyPair:
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True)
class PqcSignatureKeyPair:
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True)
class X25519KeyPair:
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True)
class KemKeyPair:
    public_key: bytes
    private_key: bytes


@runtime_checkable
class CryptoProvider(Protocol):
    insecure: bool

    def random_bytes(self, length: int) -> bytes: ...

    def generate_ed25519_keypair(self) -> Ed25519KeyPair: ...

    def ed25519_sign(self, private_key: bytes, message: bytes) -> bytes: ...

    def ed25519_verify(self, public_key: bytes, message: bytes, signature: bytes) -> None: ...

    def generate_ml_dsa_keypair(self) -> PqcSignatureKeyPair: ...

    def ml_dsa_sign(self, private_key: bytes, message: bytes) -> bytes: ...

    def ml_dsa_verify(self, public_key: bytes, message: bytes, signature: bytes) -> None: ...

    def generate_x25519_keypair(self) -> X25519KeyPair: ...

    def x25519_shared_secret(self, private_key: bytes, peer_public_key: bytes) -> bytes: ...

    def generate_ml_kem_keypair(self) -> KemKeyPair: ...

    def ml_kem_encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return ciphertext and shared secret."""
        ...

    def ml_kem_decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes: ...

    def hkdf(self, ikm: bytes, salt: bytes | None, info: bytes, length: int) -> bytes: ...

    def aes_gcm_encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes: ...

    def aes_gcm_decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes: ...


class OqsHybridProvider:
    """Hybrid provider using cryptography plus liboqs when available.

    If liboqs is missing, the provider can be constructed only with
    allow_insecure_dev_pqc=True. That mode uses Ed25519 and X25519 as a local
    development shim for the PQC operations and is visibly marked insecure.
    """

    insecure: bool

    def __init__(self, *, allow_insecure_dev_pqc: bool = False) -> None:
        self.insecure = False
        self._oqs = None
        try:
            import oqs  # type: ignore[import-not-found]
        except Exception as exc:
            if not allow_insecure_dev_pqc:
                raise CryptoProviderUnavailableError(
                    "liboqs-python is required for ML-KEM-768 and ML-DSA-65. "
                    "Use --insecure-dev-mode only for local development."
                ) from exc
            self.insecure = True
        else:
            self._oqs = oqs

    def random_bytes(self, length: int) -> bytes:
        return os.urandom(length)

    def generate_ed25519_keypair(self) -> Ed25519KeyPair:
        private = ed25519.Ed25519PrivateKey.generate()
        private_bytes = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return Ed25519KeyPair(public_key=public_bytes, private_key=private_bytes)

    def ed25519_sign(self, private_key: bytes, message: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(private_key).sign(message)

    def ed25519_verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        except InvalidSignature as exc:
            raise SignatureVerificationError("Ed25519 signature verification failed") from exc

    def generate_ml_dsa_keypair(self) -> PqcSignatureKeyPair:
        if self._oqs is None:
            pair = self.generate_ed25519_keypair()
            return PqcSignatureKeyPair(pair.public_key, pair.private_key)
        with self._oqs.Signature("ML-DSA-65") as signer:
            public_key = signer.generate_keypair()
            private_key = signer.export_secret_key()
        return PqcSignatureKeyPair(public_key=public_key, private_key=private_key)

    def ml_dsa_sign(self, private_key: bytes, message: bytes) -> bytes:
        if self._oqs is None:
            return self.ed25519_sign(private_key, message)
        with self._oqs.Signature("ML-DSA-65", private_key) as signer:
            return cast(bytes, signer.sign(message))

    def ml_dsa_verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        if self._oqs is None:
            self.ed25519_verify(public_key, message, signature)
            return
        with self._oqs.Signature("ML-DSA-65") as verifier:
            ok = verifier.verify(message, signature, public_key)
        if not ok:
            raise SignatureVerificationError("ML-DSA-65 signature verification failed")

    def generate_x25519_keypair(self) -> X25519KeyPair:
        private = x25519.X25519PrivateKey.generate()
        private_bytes = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return X25519KeyPair(public_key=public_bytes, private_key=private_bytes)

    def x25519_shared_secret(self, private_key: bytes, peer_public_key: bytes) -> bytes:
        private = x25519.X25519PrivateKey.from_private_bytes(private_key)
        peer_public = x25519.X25519PublicKey.from_public_bytes(peer_public_key)
        return private.exchange(peer_public)

    def generate_ml_kem_keypair(self) -> KemKeyPair:
        if self._oqs is None:
            pair = self.generate_x25519_keypair()
            return KemKeyPair(pair.public_key, pair.private_key)
        with self._oqs.KeyEncapsulation("ML-KEM-768") as kem:
            public_key = kem.generate_keypair()
            private_key = kem.export_secret_key()
        return KemKeyPair(public_key=public_key, private_key=private_key)

    def ml_kem_encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        if self._oqs is None:
            ephemeral = self.generate_x25519_keypair()
            shared = self.x25519_shared_secret(ephemeral.private_key, public_key)
            secret = hashlib.sha256(
                b"pqcove-dev-mlkem" + public_key + ephemeral.public_key + shared
            ).digest()
            return ephemeral.public_key, secret
        with self._oqs.KeyEncapsulation("ML-KEM-768") as kem:
            ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret

    def ml_kem_decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes:
        if self._oqs is None:
            public_key = _x25519_public_from_private(private_key)
            shared = self.x25519_shared_secret(private_key, ciphertext)
            return hashlib.sha256(b"pqcove-dev-mlkem" + public_key + ciphertext + shared).digest()
        with self._oqs.KeyEncapsulation("ML-KEM-768", private_key) as kem:
            return cast(bytes, kem.decap_secret(ciphertext))

    def hkdf(self, ikm: bytes, salt: bytes | None, info: bytes, length: int) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

    def aes_gcm_encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    def aes_gcm_decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise DecryptionError("AES-GCM authentication failed") from exc


class DeterministicFakeCryptoProvider(OqsHybridProvider):
    """Deterministic test provider using the insecure local PQC shim."""

    def __init__(self, seed: bytes = b"pqcove-tests") -> None:
        self.insecure = True
        self._oqs = None
        self._seed = seed
        self._counter = 0

    def random_bytes(self, length: int) -> bytes:
        output = bytearray()
        while len(output) < length:
            self._counter += 1
            output.extend(
                hmac.new(self._seed, self._counter.to_bytes(8, "big"), hashlib.sha256).digest()
            )
        return bytes(output[:length])

    def generate_ed25519_keypair(self) -> Ed25519KeyPair:
        private_bytes = self.random_bytes(32)
        private = ed25519.Ed25519PrivateKey.from_private_bytes(private_bytes)
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return Ed25519KeyPair(public_key=public_bytes, private_key=private_bytes)

    def generate_x25519_keypair(self) -> X25519KeyPair:
        private_bytes = self.random_bytes(32)
        private = x25519.X25519PrivateKey.from_private_bytes(private_bytes)
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return X25519KeyPair(public_key=public_bytes, private_key=private_bytes)


def _x25519_public_from_private(private_key: bytes) -> bytes:
    return (
        x25519.X25519PrivateKey.from_private_bytes(private_key)
        .public_key()
        .public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    )
