from __future__ import annotations

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS local_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    peer_id TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    ed25519_public BLOB NOT NULL,
    ed25519_private_encrypted BLOB NOT NULL,
    ml_dsa_public BLOB NOT NULL,
    ml_dsa_private_encrypted BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
    peer_id TEXT PRIMARY KEY,
    display_name TEXT,
    fingerprint TEXT NOT NULL,
    ed25519_public BLOB NOT NULL,
    ml_dsa_public BLOB NOT NULL,
    verification_status TEXT NOT NULL CHECK (
        verification_status IN ('unverified', 'verified', 'blocked')
    ),
    last_known_host TEXT,
    last_known_port INTEGER,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    session_id TEXT NOT NULL,
    counter INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    plaintext_optional BLOB,
    body_encrypted BLOB,
    created_at TEXT NOT NULL,
    received_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    algorithm_suite TEXT NOT NULL,
    pairing_pin TEXT,
    established_at TEXT NOT NULL,
    closed_at TEXT,
    verified_at_start INTEGER NOT NULL
);
"""
