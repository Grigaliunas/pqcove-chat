"""Key store cost, file permissions, and message history kept on disk."""

from __future__ import annotations

import asyncio
import csv
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from pqcchat.cli import _prompt_new_passphrase
from pqcchat.constants import MIN_PASSPHRASE_LENGTH
from pqcchat.crypto import storage_crypto
from pqcchat.crypto.errors import DecryptionError
from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.storage_crypto import (
    DEFAULT_SCRYPT,
    LEGACY_SCRYPT,
    ScryptParams,
    decrypt_private_key,
    decrypt_private_keys,
    encrypt_private_key,
    encrypt_private_keys,
    needs_rekey,
)
from pqcchat.network.dialer import connect_once
from pqcchat.network.listener import InboundListener
from pqcchat.network.peer_manager import PeerManager
from pqcchat.storage.database import Database
from pqcchat.utils.encoding import b64encode

FAST = ScryptParams(n=2**14)
PASSPHRASE = "correct horse battery"


def _legacy_envelope(passphrase: str, plaintext: bytes, aad: bytes) -> bytes:
    """An envelope exactly as versions up to 0.2.1 wrote it: no cost recorded."""
    salt, nonce = b"s" * 16, b"n" * 12
    key = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(passphrase.encode())
    return json.dumps(
        {
            "type": "pqcove.encrypted_private_key.v1",
            "kdf": "scrypt",
            "aead": "AES-256-GCM",
            "salt": b64encode(salt),
            "nonce": b64encode(nonce),
            "ciphertext": b64encode(AESGCM(key).encrypt(nonce, plaintext, aad)),
        }
    ).encode()


def test_key_store_records_a_strong_scrypt_cost() -> None:
    assert DEFAULT_SCRYPT.n >= 2**17
    envelope = encrypt_private_key(PASSPHRASE, b"secret key", b"\x01" * 28)
    fields = json.loads(envelope)
    assert (fields["n"], fields["r"], fields["p"]) == (DEFAULT_SCRYPT.n, 8, 1)
    assert not needs_rekey(envelope)
    assert decrypt_private_key(PASSPHRASE, envelope) == b"secret key"


def test_wrong_passphrase_is_reported_as_such() -> None:
    envelope = encrypt_private_key(PASSPHRASE, b"secret key", b"\x01" * 28, params=FAST)
    with pytest.raises(DecryptionError, match="wrong passphrase"):
        decrypt_private_key("not the passphrase", envelope)


@pytest.mark.parametrize("aad", [b"pqcove-key-store-v1", b"pqcchat-key-store-v1"])
def test_legacy_key_store_still_opens_and_is_flagged(aad: bytes) -> None:
    envelope = _legacy_envelope(PASSPHRASE, b"old key", aad)
    assert decrypt_private_key(PASSPHRASE, envelope) == b"old key"
    assert needs_rekey(envelope)


@pytest.mark.parametrize("n", [2**10, 2**13, 2**21, 2**14 + 1, "131072", True])
def test_key_store_rejects_out_of_range_cost(n: Any) -> None:
    fields = json.loads(encrypt_private_key(PASSPHRASE, b"k", b"\x01" * 28, params=FAST))
    fields["n"] = n
    with pytest.raises(ValueError, match="scrypt"):
        decrypt_private_key(PASSPHRASE, json.dumps(fields).encode())


def test_identity_keys_share_one_derivation(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real = storage_crypto._derive_key

    def counting(passphrase: str, salt: bytes, params: ScryptParams) -> bytes:
        nonlocal calls
        calls += 1
        return real(passphrase, salt, params)

    monkeypatch.setattr(storage_crypto, "_derive_key", counting)
    envelopes = encrypt_private_keys(PASSPHRASE, [b"ed", b"ml"], bytes(range(40)), params=FAST)
    assert calls == 1
    assert json.loads(envelopes[0])["nonce"] != json.loads(envelopes[1])["nonce"]
    assert decrypt_private_keys(PASSPHRASE, envelopes) == [b"ed", b"ml"]
    assert calls == 2


def test_legacy_identity_is_rekeyed_on_unlock(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    identity = create_identity(provider, "Alice")
    database = Database(tmp_path)
    database.save_local_identity(identity, passphrase=PASSPHRASE, provider=provider)
    with database.connect() as connection:
        connection.execute(
            "UPDATE local_identity SET ed25519_private_encrypted = ?, ml_dsa_private_encrypted = ?",
            (
                _legacy_envelope(PASSPHRASE, identity.ed25519_private, b"pqcove-key-store-v1"),
                _legacy_envelope(PASSPHRASE, identity.ml_dsa_private, b"pqcove-key-store-v1"),
            ),
        )

    def stored_costs() -> list[int]:
        with database.connect() as connection:
            row = connection.execute("SELECT * FROM local_identity").fetchone()
        return [
            json.loads(row[column]).get("n", LEGACY_SCRYPT.n)
            for column in ("ed25519_private_encrypted", "ml_dsa_private_encrypted")
        ]

    assert stored_costs() == [LEGACY_SCRYPT.n] * 2
    with pytest.raises(DecryptionError):
        database.load_local_identity(passphrase="wrong passphrase")
    assert stored_costs() == [LEGACY_SCRYPT.n] * 2
    assert database.load_local_identity(passphrase=PASSPHRASE) == identity
    assert stored_costs() == [DEFAULT_SCRYPT.n] * 2
    assert database.load_local_identity(passphrase=PASSPHRASE) == identity


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_database_is_owner_only(tmp_path) -> None:
    fresh = tmp_path / "fresh"
    database = Database(fresh)
    assert stat.S_IMODE(database.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o700

    # A directory that already existed is the user's; only the file is tightened.
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    database = Database(shared)
    assert stat.S_IMODE(database.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755

    # An existing database with loose permissions is corrected on open.
    database.path.chmod(0o644)
    Database(shared)
    assert stat.S_IMODE(database.path.stat().st_mode) == 0o600


SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
EVERYONE_SID = "S-1-1-0"
FULL_CONTROL = 0x1F01FF

AccessList = tuple[bool, set[tuple[str, str, bool, int]]]


def _windows_access(path: Path) -> AccessList:
    """Read an access control list with PowerShell, not with the code under test.

    Returns whether inheritance is switched off, and one tuple per entry:
    account identifier, Allow or Deny, inherited or not, and the rights.
    """
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "$acl = Get-Acl -LiteralPath $env:PQCOVE_TEST_PATH; "
        "'protected=' + $acl.AreAccessRulesProtected; "
        "foreach ($rule in $acl.Access) { "
        "$sid = $rule.IdentityReference.Translate("
        "[System.Security.Principal.SecurityIdentifier]).Value; "
        "'rule=' + $sid + '|' + $rule.AccessControlType + '|' + $rule.IsInherited + '|' + "
        "[int]$rule.FileSystemRights }"
    )
    # Windows PowerShell cannot load its own modules when it inherits the
    # module path of the newer PowerShell that may have started the tests.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["PQCOVE_TEST_PATH"] = str(path)
    output = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    protected = None
    rules = set()
    for line in output.splitlines():
        key, _, value = line.strip().partition("=")
        if key == "protected":
            protected = value == "True"
        elif key == "rule":
            sid, kind, inherited, rights = value.split("|")
            rules.add((sid, kind, inherited == "True", int(rights)))
    assert protected is not None, output
    return protected, rules


def _windows_user_sid() -> str:
    output = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True
    ).stdout
    return next(csv.reader([output.strip()]))[1]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows access control lists")
def test_database_is_owner_only_on_windows(tmp_path) -> None:
    owner_only = (
        True,
        {
            (sid, "Allow", False, FULL_CONTROL)
            for sid in (_windows_user_sid(), SYSTEM_SID, ADMINISTRATORS_SID)
        },
    )

    fresh = tmp_path / "fresh"
    database = Database(fresh)
    assert _windows_access(database.path) == owner_only
    assert _windows_access(fresh) == owner_only

    # A directory that already existed is the user's; only the file is tightened.
    shared = tmp_path / "shared"
    shared.mkdir()
    before = _windows_access(shared)
    assert not before[0]
    database = Database(shared)
    assert _windows_access(database.path) == owner_only
    assert _windows_access(shared) == before

    # An existing database that other accounts may read is corrected on open.
    subprocess.run(
        ["icacls", str(database.path), "/grant", f"*{EVERYONE_SID}:(R)"],
        capture_output=True,
        check=True,
    )
    assert EVERYONE_SID in {rule[0] for rule in _windows_access(database.path)[1]}
    Database(shared)
    assert _windows_access(database.path) == owner_only


def test_short_passphrases_are_refused_for_new_identities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = iter(["short", "x" * (MIN_PASSPHRASE_LENGTH - 1), "x" * MIN_PASSPHRASE_LENGTH])
    monkeypatch.setattr("pqcchat.cli._prompt_passphrase", lambda confirm=False: next(answers))
    assert _prompt_new_passphrase() == "x" * MIN_PASSPHRASE_LENGTH
    assert next(answers, None) is None


async def _until(condition, *, seconds: float = 2) -> bool:
    for _ in range(int(seconds / 0.02)):
        if condition():
            return True
        await asyncio.sleep(0.02)
    return bool(condition())


def _raw_database_bytes(database: Database) -> bytes:
    return b"".join(path.read_bytes() for path in database.data_dir.iterdir() if path.is_file())


async def _exchange(tmp_path, *, keep_history: bool) -> tuple[PeerManager, PeerManager]:
    provider = DeterministicFakeCryptoProvider()
    nodes = [
        PeerManager(
            local_identity=create_identity(provider, name),
            database=Database(tmp_path / name),
            provider=provider,
            store_plaintext_history=keep_history,
        )
        for name in ("Alice", "Bob")
    ]
    alice, bob = nodes
    listener = InboundListener(bob, "127.0.0.1", 0)
    await listener.start()
    host, port = listener.bound_address()
    try:
        await connect_once(alice, host, port)
        assert await _until(lambda: alice.local_identity.peer_id in bob.connections)
        await alice.send_message(bob.local_identity.peer_id, "meet at the old harbour")
        await asyncio.wait_for(bob.incoming.get(), timeout=2)
    finally:
        await listener.close()
        for node in nodes:
            await node.shutdown()
    return alice, bob


async def test_kept_history_is_encrypted_at_rest(tmp_path) -> None:
    alice, bob = await _exchange(tmp_path, keep_history=True)
    for node, other in ((alice, bob), (bob, alice)):
        entries = node.message_history(other.local_identity.peer_id)
        assert [entry.body for entry in entries] == ["meet at the old harbour"]
        assert entries[0].stored
        assert b"old harbour" not in _raw_database_bytes(node.database)

    # The same database opened under another identity cannot read the bodies.
    provider = DeterministicFakeCryptoProvider()
    stranger = PeerManager(
        local_identity=create_identity(provider, "Mallory"),
        database=bob.database,
        provider=provider,
    )
    entries = stranger.message_history(alice.local_identity.peer_id)
    assert [(entry.body, entry.stored) for entry in entries] == [(None, True)]


async def test_history_off_keeps_no_body(tmp_path) -> None:
    alice, bob = await _exchange(tmp_path, keep_history=False)
    entries = bob.message_history(alice.local_identity.peer_id)
    assert [(entry.body, entry.stored) for entry in entries] == [(None, False)]
    with bob.database.connect() as connection:
        row = connection.execute("SELECT * FROM messages").fetchone()
    assert row["body_encrypted"] is None and row["plaintext_optional"] is None


def test_plaintext_history_from_older_versions_is_sealed(tmp_path) -> None:
    provider = DeterministicFakeCryptoProvider()
    identity = create_identity(provider, "Alice")
    database = Database(tmp_path)
    with database.connect() as connection:
        connection.execute(
            """
            INSERT INTO messages (
                message_id, peer_id, direction, session_id, counter,
                ciphertext, plaintext_optional, created_at
            )
            VALUES ('msg_old', 'pqc1-bob', 'inbound', 'sess_old', 1, x'00', ?, '2026-07-01')
            """,
            (b"written before encryption at rest",),
        )
    assert b"before encryption" in _raw_database_bytes(database)

    manager = PeerManager(local_identity=identity, database=database, provider=provider)
    with database.connect() as connection:
        row = connection.execute("SELECT * FROM messages").fetchone()
    assert row["plaintext_optional"] is None and row["body_encrypted"] is not None
    assert [entry.body for entry in manager.message_history("pqc1-bob")] == [
        "written before encryption at rest"
    ]
    assert database.encrypt_legacy_history(b"\x00" * 32) == 0
