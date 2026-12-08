from __future__ import annotations

import contextlib
import os
import secrets
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path

from pqcchat.crypto.identity import LocalIdentity, PublicIdentity
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.crypto.storage_crypto import (
    NONCE_SIZE,
    SALT_SIZE,
    decrypt_private_keys,
    encrypt_history_body,
    encrypt_private_keys,
    needs_rekey,
)
from pqcchat.protocol.errors import PeerBlockedError
from pqcchat.storage.migrations import SCHEMA_SQL
from pqcchat.storage.models import LocalIdentityRecord, MessageRecord, PeerRecord
from pqcchat.storage.windows_acl import restrict_to_owner
from pqcchat.utils.time import utcnow_iso


class Database:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir.expanduser()
        self.path = self._database_path()
        created_dir = not self.data_dir.exists()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._initialize()
        self._restrict_permissions(created_dir=created_dir)

    def _database_path(self) -> Path:
        pqcove_path = self.data_dir / "pqcove.sqlite3"
        legacy_path = self.data_dir / "pqcchat.sqlite3"
        if legacy_path.exists() and not pqcove_path.exists():
            return legacy_path
        return pqcove_path

    def _restrict_permissions(self, *, created_dir: bool) -> None:
        """Keep other local accounts out of the peer list, sessions and history.

        The database is always made owner-only. The directory is tightened
        only when this run created it, because ``--data-dir`` may point at a
        folder the user shares on purpose. POSIX systems get file modes.
        Windows gets an access control list for the current user, SYSTEM and
        Administrators, because a data directory outside the user profile
        inherits whatever its parent folder allows.
        """
        with contextlib.suppress(OSError):
            if sys.platform == "win32":
                if created_dir:
                    restrict_to_owner(self.data_dir, directory=True)
                restrict_to_owner(self.path)
            elif os.name == "posix":
                if created_dir:
                    self.data_dir.chmod(0o700)
                self.path.chmod(0o600)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA_SQL)
            session_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(sessions)").fetchall()
            }
            if "pairing_pin" not in session_columns:
                connection.execute("ALTER TABLE sessions ADD COLUMN pairing_pin TEXT")
            message_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(messages)").fetchall()
            }
            if "body_encrypted" not in message_columns:
                connection.execute("ALTER TABLE messages ADD COLUMN body_encrypted BLOB")

    def save_local_identity(
        self,
        identity: LocalIdentity,
        *,
        passphrase: str,
        provider: CryptoProvider,
    ) -> None:
        now = utcnow_iso()
        encrypted_ed, encrypted_ml = encrypt_private_keys(
            passphrase,
            [identity.ed25519_private, identity.ml_dsa_private],
            provider.random_bytes(SALT_SIZE + 2 * NONCE_SIZE),
        )
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO local_identity (
                    id, peer_id, display_name, fingerprint,
                    ed25519_public, ed25519_private_encrypted,
                    ml_dsa_public, ml_dsa_private_encrypted, created_at
                )
                VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    identity.peer_id,
                    identity.display_name,
                    identity.fingerprint,
                    identity.ed25519_public,
                    encrypted_ed,
                    identity.ml_dsa_public,
                    encrypted_ml,
                    now,
                ),
            )

    def has_local_identity(self) -> bool:
        with self.connect() as connection:
            row = connection.execute("SELECT 1 FROM local_identity WHERE id = 1").fetchone()
            return row is not None

    def load_local_identity(self, *, passphrase: str) -> LocalIdentity:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM local_identity WHERE id = 1").fetchone()
        if row is None:
            raise FileNotFoundError("local identity has not been initialized")
        envelopes = [row["ed25519_private_encrypted"], row["ml_dsa_private_encrypted"]]
        ed25519_private, ml_dsa_private = decrypt_private_keys(passphrase, envelopes)
        if any(needs_rekey(envelope) for envelope in envelopes):
            # Written with an older, cheaper scrypt cost. The passphrase has
            # just been proven correct, so re-encrypt at the current cost.
            self._rewrite_private_keys(passphrase, ed25519_private, ml_dsa_private)
        return LocalIdentity(
            peer_id=row["peer_id"],
            display_name=row["display_name"],
            fingerprint=row["fingerprint"],
            ed25519_public=row["ed25519_public"],
            ed25519_private=ed25519_private,
            ml_dsa_public=row["ml_dsa_public"],
            ml_dsa_private=ml_dsa_private,
        )

    def _rewrite_private_keys(
        self, passphrase: str, ed25519_private: bytes, ml_dsa_private: bytes
    ) -> None:
        encrypted_ed, encrypted_ml = encrypt_private_keys(
            passphrase,
            [ed25519_private, ml_dsa_private],
            secrets.token_bytes(SALT_SIZE + 2 * NONCE_SIZE),
        )
        with self.connect() as connection:
            connection.execute(
                """
                UPDATE local_identity
                SET ed25519_private_encrypted = ?, ml_dsa_private_encrypted = ?
                WHERE id = 1
                """,
                (encrypted_ed, encrypted_ml),
            )

    def get_local_identity_record(self) -> LocalIdentityRecord:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM local_identity WHERE id = 1").fetchone()
        if row is None:
            raise FileNotFoundError("local identity has not been initialized")
        return LocalIdentityRecord(
            peer_id=row["peer_id"],
            display_name=row["display_name"],
            fingerprint=row["fingerprint"],
            ed25519_public=row["ed25519_public"],
            ml_dsa_public=row["ml_dsa_public"],
            created_at=row["created_at"],
        )

    def remember_peer(
        self,
        identity: PublicIdentity,
        *,
        host: str | None,
        port: int | None,
    ) -> PeerRecord:
        now = utcnow_iso()
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM peers WHERE peer_id = ?", (identity.peer_id,)
            ).fetchone()
            if row is None:
                connection.execute(
                    """
                    INSERT INTO peers (
                        peer_id, display_name, fingerprint, ed25519_public, ml_dsa_public,
                        verification_status, last_known_host, last_known_port,
                        first_seen_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'unverified', ?, ?, ?, ?)
                    """,
                    (
                        identity.peer_id,
                        identity.display_name,
                        identity.fingerprint,
                        identity.ed25519_public,
                        identity.ml_dsa_public,
                        host,
                        port,
                        now,
                        now,
                    ),
                )
            else:
                if (
                    row["fingerprint"] != identity.fingerprint
                    or row["ed25519_public"] != identity.ed25519_public
                    or row["ml_dsa_public"] != identity.ml_dsa_public
                ):
                    connection.execute(
                        "UPDATE peers SET verification_status = 'blocked' WHERE peer_id = ?",
                        (identity.peer_id,),
                    )
                    connection.commit()
                    raise PeerBlockedError(
                        "peer identity changed; connection blocked until manually approved"
                    )
                if row["verification_status"] == "blocked":
                    raise PeerBlockedError("peer is blocked")
                connection.execute(
                    """
                    UPDATE peers
                    SET display_name = ?, last_known_host = ?, last_known_port = ?, last_seen_at = ?
                    WHERE peer_id = ?
                    """,
                    (identity.display_name, host, port, now, identity.peer_id),
                )
        record = self.get_peer(identity.peer_id)
        if record is None:
            raise RuntimeError("failed to persist peer")
        return record

    def get_peer(self, peer_id: str) -> PeerRecord | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM peers WHERE peer_id = ?", (peer_id,)).fetchone()
        return _peer_from_row(row) if row else None

    def list_peers(self) -> list[PeerRecord]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM peers ORDER BY last_seen_at DESC").fetchall()
        return [_peer_from_row(row) for row in rows]

    def mark_peer_verified(self, peer_id: str) -> None:
        self._require_peer(peer_id)
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE peers SET verification_status = 'verified'
                WHERE peer_id = ? AND verification_status != 'blocked'
                """,
                (peer_id,),
            )
            if cursor.rowcount == 0:
                # Verifying must not quietly lift a block.
                raise PeerBlockedError("peer is blocked; unblock it before verifying")

    def block_peer(self, peer_id: str) -> None:
        self._require_peer(peer_id)
        with self.connect() as connection:
            connection.execute(
                "UPDATE peers SET verification_status = 'blocked' WHERE peer_id = ?", (peer_id,)
            )

    def unblock_peer(self, peer_id: str) -> None:
        """Lift a block. The peer comes back unverified and must be verified again."""
        self._require_peer(peer_id)
        with self.connect() as connection:
            connection.execute(
                """
                UPDATE peers SET verification_status = 'unverified'
                WHERE peer_id = ? AND verification_status = 'blocked'
                """,
                (peer_id,),
            )

    def _require_peer(self, peer_id: str) -> None:
        if self.get_peer(peer_id) is None:
            raise KeyError(f"unknown peer: {peer_id}")

    def store_session(
        self,
        *,
        session_id: str,
        peer_id: str,
        algorithm_suite: str,
        pairing_pin: str,
        established_at: str,
        verified_at_start: bool,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    session_id, peer_id, algorithm_suite, pairing_pin, established_at, closed_at,
                    verified_at_start
                )
                VALUES (?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    session_id,
                    peer_id,
                    algorithm_suite,
                    pairing_pin,
                    established_at,
                    int(verified_at_start),
                ),
            )

    def latest_pairing_pin(self, peer_id: str) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT pairing_pin FROM sessions
                WHERE peer_id = ? AND pairing_pin IS NOT NULL
                ORDER BY established_at DESC
                LIMIT 1
                """,
                (peer_id,),
            ).fetchone()
        return str(row["pairing_pin"]) if row else None

    def close_session(self, session_id: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE sessions SET closed_at = ? WHERE session_id = ?",
                (utcnow_iso(), session_id),
            )

    def store_message(
        self,
        *,
        message_id: str,
        peer_id: str,
        direction: str,
        session_id: str,
        counter: int,
        ciphertext: bytes,
        body_encrypted: bytes | None,
        created_at: str,
        received_at: str | None,
    ) -> None:
        """Record a message. ``body_encrypted`` is the body sealed with the
        local history key, or ``None`` when history is off."""
        with self.connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO messages (
                    message_id, peer_id, direction, session_id, counter,
                    ciphertext, body_encrypted, created_at, received_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    peer_id,
                    direction,
                    session_id,
                    counter,
                    ciphertext,
                    body_encrypted,
                    created_at,
                    received_at,
                ),
            )

    def encrypt_legacy_history(self, history_key: bytes) -> int:
        """Seal message bodies that older versions stored as plain text.

        Returns how many rows were converted. ``secure_delete`` makes SQLite
        zero the freed pages so the old text does not linger in the file.
        """
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT message_id, plaintext_optional FROM messages "
                "WHERE plaintext_optional IS NOT NULL"
            ).fetchall()
            if not rows:
                return 0
            connection.execute("PRAGMA secure_delete = ON")
            for row in rows:
                sealed = encrypt_history_body(
                    history_key,
                    bytes(row["plaintext_optional"]),
                    message_id=row["message_id"],
                    nonce=secrets.token_bytes(NONCE_SIZE),
                )
                connection.execute(
                    "UPDATE messages SET body_encrypted = ?, plaintext_optional = NULL "
                    "WHERE message_id = ?",
                    (sealed, row["message_id"]),
                )
        return len(rows)

    def message_history(self, peer_id: str, *, limit: int = 20) -> list[MessageRecord]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM messages
                WHERE peer_id = ?
                ORDER BY COALESCE(received_at, created_at) DESC
                LIMIT ?
                """,
                (peer_id, limit),
            ).fetchall()
        return [_message_from_row(row) for row in rows]

    def import_peer_records(self, peers: Iterable[PublicIdentity]) -> None:
        for peer in peers:
            self.remember_peer(peer, host=None, port=None)


def _peer_from_row(row: sqlite3.Row) -> PeerRecord:
    return PeerRecord(
        peer_id=row["peer_id"],
        display_name=row["display_name"],
        fingerprint=row["fingerprint"],
        ed25519_public=row["ed25519_public"],
        ml_dsa_public=row["ml_dsa_public"],
        verification_status=row["verification_status"],
        last_known_host=row["last_known_host"],
        last_known_port=row["last_known_port"],
        first_seen_at=row["first_seen_at"],
        last_seen_at=row["last_seen_at"],
    )


def _message_from_row(row: sqlite3.Row) -> MessageRecord:
    return MessageRecord(
        message_id=row["message_id"],
        peer_id=row["peer_id"],
        direction=row["direction"],
        session_id=row["session_id"],
        counter=row["counter"],
        ciphertext=row["ciphertext"],
        body_encrypted=row["body_encrypted"],
        created_at=row["created_at"],
        received_at=row["received_at"],
    )
