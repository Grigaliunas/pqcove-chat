from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from pqcchat.crypto.errors import DecryptionError
from pqcchat.utils.encoding import b64decode, b64encode

KEY_STORE_AAD = b"pqcove-key-store-v1"
LEGACY_KEY_STORE_AAD = b"pqcchat-key-store-v1"
HISTORY_KEY_INFO = b"pqcove/local-history/v1"
HISTORY_AAD_PREFIX = b"pqcove-history-v1|"
SALT_SIZE = 16
NONCE_SIZE = 12


@dataclass(frozen=True)
class ScryptParams:
    n: int
    r: int = 8
    p: int = 1


# Unlocking costs about half a second and 128 MiB, which is what makes
# guessing the passphrase of a stolen database slow.
DEFAULT_SCRYPT = ScryptParams(n=2**17)
# Key stores written before the parameters were recorded used this cost.
LEGACY_SCRYPT = ScryptParams(n=2**14)
# The parameters are read from the file, so bound them: too low is a
# downgrade, too high makes the unlock itself exhaust memory.
_MIN_N = 2**14
_MAX_N = 2**20


def _derive_key(passphrase: str, salt: bytes, params: ScryptParams) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=params.n, r=params.r, p=params.p)
    return kdf.derive(passphrase.encode("utf-8"))


def _envelope_params(envelope: dict[str, Any]) -> ScryptParams:
    if "n" not in envelope:
        return LEGACY_SCRYPT
    n, r, p = envelope.get("n"), envelope.get("r"), envelope.get("p")
    if type(n) is not int or n & (n - 1) != 0 or not _MIN_N <= n <= _MAX_N or r != 8 or p != 1:
        raise ValueError("key store has unsupported scrypt parameters")
    return ScryptParams(n=n, r=8, p=1)


def _seal(key: bytes, salt: bytes, nonce: bytes, plaintext: bytes, params: ScryptParams) -> bytes:
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, KEY_STORE_AAD)
    return json.dumps(
        {
            "type": "pqcove.encrypted_private_key.v1",
            "kdf": "scrypt",
            "n": params.n,
            "r": params.r,
            "p": params.p,
            "aead": "AES-256-GCM",
            "salt": b64encode(salt),
            "nonce": b64encode(nonce),
            "ciphertext": b64encode(ciphertext),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_private_keys(
    passphrase: str,
    plaintexts: Sequence[bytes],
    random_bytes: bytes,
    *,
    params: ScryptParams = DEFAULT_SCRYPT,
) -> list[bytes]:
    """Encrypt several private keys under one passphrase-derived key.

    They share a salt, so unlocking pays for a single scrypt run, and each
    gets its own nonce. ``random_bytes`` must hold 16 bytes plus 12 per key.
    """
    needed = SALT_SIZE + NONCE_SIZE * len(plaintexts)
    if len(random_bytes) < needed:
        raise ValueError(f"random_bytes must contain at least {needed} bytes")
    salt = random_bytes[:SALT_SIZE]
    key = _derive_key(passphrase, salt, params)
    envelopes = []
    for index, plaintext in enumerate(plaintexts):
        start = SALT_SIZE + NONCE_SIZE * index
        nonce = random_bytes[start : start + NONCE_SIZE]
        envelopes.append(_seal(key, salt, nonce, plaintext, params))
    return envelopes


def encrypt_private_key(
    passphrase: str,
    plaintext: bytes,
    random_bytes: bytes,
    *,
    params: ScryptParams = DEFAULT_SCRYPT,
) -> bytes:
    return encrypt_private_keys(passphrase, [plaintext], random_bytes, params=params)[0]


def decrypt_private_keys(passphrase: str, payloads: Sequence[bytes]) -> list[bytes]:
    """Decrypt key store envelopes, deriving each distinct key only once."""
    derived: dict[tuple[bytes, ScryptParams], bytes] = {}
    plaintexts = []
    for payload in payloads:
        envelope = json.loads(payload.decode("utf-8"))
        params = _envelope_params(envelope)
        salt = b64decode(envelope["salt"])
        nonce = b64decode(envelope["nonce"])
        ciphertext = b64decode(envelope["ciphertext"])
        cache_key = (salt, params)
        if cache_key not in derived:
            derived[cache_key] = _derive_key(passphrase, salt, params)
        aesgcm = AESGCM(derived[cache_key])
        try:
            plaintexts.append(aesgcm.decrypt(nonce, ciphertext, KEY_STORE_AAD))
        except InvalidTag:
            try:
                plaintexts.append(aesgcm.decrypt(nonce, ciphertext, LEGACY_KEY_STORE_AAD))
            except InvalidTag:
                raise DecryptionError("wrong passphrase or damaged key store") from None
    return plaintexts


def decrypt_private_key(passphrase: str, payload: bytes) -> bytes:
    return decrypt_private_keys(passphrase, [payload])[0]


def needs_rekey(payload: bytes) -> bool:
    """True when an envelope was written with a weaker cost than the current one."""
    return _envelope_params(json.loads(payload.decode("utf-8"))).n < DEFAULT_SCRYPT.n


def derive_history_key(private_key_material: bytes) -> bytes:
    """Key for message bodies kept on disk.

    It is derived from the identity private keys, so stored history can be
    read only after the identity has been unlocked with the passphrase.
    """
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HISTORY_KEY_INFO).derive(
        private_key_material
    )


def encrypt_history_body(key: bytes, body: bytes, *, message_id: str, nonce: bytes) -> bytes:
    if len(nonce) != NONCE_SIZE:
        raise ValueError("history nonce must be 12 bytes")
    aad = HISTORY_AAD_PREFIX + message_id.encode("utf-8")
    return nonce + AESGCM(key).encrypt(nonce, body, aad)


def decrypt_history_body(key: bytes, blob: bytes, *, message_id: str) -> bytes:
    aad = HISTORY_AAD_PREFIX + message_id.encode("utf-8")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], aad)
    except (InvalidTag, ValueError):
        raise DecryptionError("stored message body could not be decrypted") from None
