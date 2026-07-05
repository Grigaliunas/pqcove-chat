from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path

from pqcchat.crypto.identity import LocalIdentity, PublicIdentity
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.crypto.storage_crypto import decrypt_private_key, encrypt_private_key
from pqcchat.protocol.errors import PeerBlockedError
from pqcchat.storage.migrations import SCHEMA_SQL
from pqcchat.storage.models import LocalIdentityRecord, MessageRecord, PeerRecord
from pqcchat.utils.time import utcnow_iso


class Database:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir.expanduser()
        self.path = self._database_path()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _database_path(self) -> Path:
        pqcove_path = self.data_dir / "pqcove.sqlite3"
        legacy_path = self.data_dir / "pqcchat.sqlite3"
        if legacy_path.exists() and not pqcove_path.exists():
            return legacy_path
        return pqcove_path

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

    def save_local_identity(
        self,
        identity: LocalIdentity,
        *,
        passphrase: str,
        provider: CryptoProvider,
    ) -> None:
        now = utcnow_iso()
        encrypted_ed = encrypt_private_key(
            passphrase, identity.ed25519_private, provider.random_bytes(28)
        )
        encrypted_ml = encrypt_private_key(
            passphrase, identity.ml_dsa_private, provider.random_bytes(28)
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
        return LocalIdentity(
            peer_id=row["peer_id"],
            display_name=row["display_name"],
            fingerprint=row["fingerprint"],
            ed25519_public=row["ed25519_public"],
            ed25519_private=decrypt_private_key(passphrase, row["ed25519_private_encrypted"]),
            ml_dsa_public=row["ml_dsa_public"],
            ml_dsa_private=decrypt_private_key(passphrase, row["ml_dsa_private_encrypted"]),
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
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE peers SET verification_status = 'verified' WHERE peer_id = ?", (peer_id,)
            )
            if cursor.rowcount == 0:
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
        plaintext_optional: bytes | None,
        created_at: str,
        received_at: str | None,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO messages (
                    message_id, peer_id, direction, session_id, counter,
                    ciphertext, plaintext_optional, created_at, received_at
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
                    plaintext_optional,
                    created_at,
                    received_at,
                ),
            )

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
        plaintext_optional=row["plaintext_optional"],
        created_at=row["created_at"],
        received_at=row["received_at"],
    )
