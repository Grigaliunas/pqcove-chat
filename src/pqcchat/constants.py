from __future__ import annotations

PROTOCOL_VERSION = "1.1"
PRODUCT_NAME = "PQCove"
FULL_PRODUCT_NAME = "PQCove Chat"
CLI_NAME = "pqcove"
PROTOCOL_LABEL = "pqcove/1.1"

MAX_FRAME_SIZE = 2 * 1024 * 1024
# Handshake frames carry a few kilobytes of keys and signatures. Peers that
# have not authenticated yet are not allowed the full message frame size.
HANDSHAKE_MAX_FRAME_SIZE = 64 * 1024
HANDSHAKE_TIMEOUT_SECONDS = 15.0
MAX_PENDING_HANDSHAKES = 32
MAX_PEER_CONNECTIONS = 64
# Longest a frame may wait to be handed to the network. A peer that keeps the
# connection open but stops reading would otherwise block the sender for good.
SEND_TIMEOUT_SECONDS = 30.0
# Grace period for unsent data to flush when a connection is closed.
CLOSE_TIMEOUT_SECONDS = 2.0
# A peer is dropped after this many heartbeat intervals without any frame.
HEARTBEAT_MISSED_INTERVALS = 3
HANDSHAKE_NONCE_SIZE = 32
SAS_REVEAL_SIZE = 32
DEFAULT_PORT = 7443
# The passphrase is the only thing between a copied database and the identity
# keys, so very short ones are refused when an identity is created.
MIN_PASSPHRASE_LENGTH = 12

MSG_HELLO_INIT = "pqcove.hello_init.v1"
MSG_HELLO_RESP = "pqcove.hello_resp.v1"
MSG_HELLO_CONFIRM = "pqcove.hello_confirm.v1"
MSG_CHAT = "pqcove.msg.v1"
MSG_ACK = "pqcove.ack.v1"
MSG_PING = "pqcove.ping.v1"
MSG_PONG = "pqcove.pong.v1"
MSG_ERROR = "pqcove.error.v1"
MSG_PLAINTEXT = "pqcove.plaintext_message.v1"

SUPPORTED_MESSAGE_TYPES = {
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
    MSG_HELLO_CONFIRM,
    MSG_CHAT,
    MSG_ACK,
    MSG_PING,
    MSG_PONG,
    MSG_ERROR,
}

ALG_KEM = "ML-KEM-768"
ALG_PQC_SIGNATURE = "ML-DSA-65"
ALG_CLASSICAL_SIGNATURE = "Ed25519"
ALG_CLASSICAL_KEX = "X25519"
ALG_AEAD = "AES-256-GCM"
ALG_KDF = "HKDF-SHA256"

SUPPORTED = {
    "kem": [ALG_KEM],
    "classical_kex": [ALG_CLASSICAL_KEX],
    "pqc_signature": [ALG_PQC_SIGNATURE],
    "classical_signature": [ALG_CLASSICAL_SIGNATURE],
    "aead": [ALG_AEAD],
    "kdf": [ALG_KDF],
}

SELECTED = {
    "kem": ALG_KEM,
    "classical_kex": ALG_CLASSICAL_KEX,
    "pqc_signature": ALG_PQC_SIGNATURE,
    "classical_signature": ALG_CLASSICAL_SIGNATURE,
    "aead": ALG_AEAD,
    "kdf": ALG_KDF,
}

INSECURE_DEV_SUITE = "INSECURE-DEV-SHIM (X25519/Ed25519/AES-256-GCM, not post-quantum)"

ALGORITHM_SUITE = (
    f"{ALG_CLASSICAL_KEX}+{ALG_KEM}/{ALG_CLASSICAL_SIGNATURE}+{ALG_PQC_SIGNATURE}/{ALG_AEAD}"
)
