from __future__ import annotations

import json

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from pqcchat.utils.encoding import b64decode, b64encode


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_private_key(passphrase: str, plaintext: bytes, random_bytes: bytes) -> bytes:
    if len(random_bytes) < 28:
        raise ValueError("random_bytes must contain at least 28 bytes")
    salt = random_bytes[:16]
    nonce = random_bytes[16:28]
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"pqcove-key-store-v1")
    return json.dumps(
        {
            "type": "pqcove.encrypted_private_key.v1",
            "kdf": "scrypt",
            "aead": "AES-256-GCM",
            "salt": b64encode(salt),
            "nonce": b64encode(nonce),
            "ciphertext": b64encode(ciphertext),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def decrypt_private_key(passphrase: str, payload: bytes) -> bytes:
    envelope = json.loads(payload.decode("utf-8"))
    salt = b64decode(envelope["salt"])
    nonce = b64decode(envelope["nonce"])
    ciphertext = b64decode(envelope["ciphertext"])
    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, b"pqcove-key-store-v1")
    except Exception:
        return aesgcm.decrypt(nonce, ciphertext, b"pqcchat-key-store-v1")
