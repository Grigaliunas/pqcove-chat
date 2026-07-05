from __future__ import annotations

PROTOCOL_VERSION = "1.0"
PRODUCT_NAME = "PQCove"
FULL_PRODUCT_NAME = "PQCove Chat"
CLI_NAME = "pqcove"
PROTOCOL_LABEL = "pqcove/1.0"

MAX_FRAME_SIZE = 2 * 1024 * 1024
DEFAULT_PORT = 7443

MSG_HELLO_INIT = "pqcove.hello_init.v1"
MSG_HELLO_RESP = "pqcove.hello_resp.v1"
MSG_CHAT = "pqcove.msg.v1"
MSG_ACK = "pqcove.ack.v1"
MSG_PING = "pqcove.ping.v1"
MSG_PONG = "pqcove.pong.v1"
MSG_ERROR = "pqcove.error.v1"
MSG_PLAINTEXT = "pqcove.plaintext_message.v1"

SUPPORTED_MESSAGE_TYPES = {
    MSG_HELLO_INIT,
    MSG_HELLO_RESP,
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

ALGORITHM_SUITE = (
    f"{ALG_CLASSICAL_KEX}+{ALG_KEM}/{ALG_CLASSICAL_SIGNATURE}+{ALG_PQC_SIGNATURE}/{ALG_AEAD}"
)
