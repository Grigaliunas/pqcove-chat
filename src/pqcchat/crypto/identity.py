from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pqcchat.constants import (
    ALG_CLASSICAL_KEX,
    ALG_CLASSICAL_SIGNATURE,
    ALG_KEM,
    ALG_PQC_SIGNATURE,
)
from pqcchat.crypto.provider import CryptoProvider
from pqcchat.utils.encoding import b64encode, fingerprint
from pqcchat.utils.ids import peer_id_from_public_keys


@dataclass(frozen=True)
class LocalIdentity:
    peer_id: str
    display_name: str
    fingerprint: str
    ed25519_public: bytes
    ed25519_private: bytes
    ml_dsa_public: bytes
    ml_dsa_private: bytes

    def public_dict(self) -> dict[str, Any]:
        return {
            "type": "pqcove.public_identity.v1",
            "peer_id": self.peer_id,
            "display_name": self.display_name,
            "fingerprint": self.fingerprint,
            "algorithms": {
                "kem": ALG_KEM,
                "pqc_signature": ALG_PQC_SIGNATURE,
                "classical_signature": ALG_CLASSICAL_SIGNATURE,
                "classical_kex": ALG_CLASSICAL_KEX,
            },
            "public_keys": {
                "ed25519": b64encode(self.ed25519_public),
                "ml_dsa_65": b64encode(self.ml_dsa_public),
            },
        }


@dataclass(frozen=True)
class PublicIdentity:
    peer_id: str
    display_name: str
    fingerprint: str
    ed25519_public: bytes
    ml_dsa_public: bytes


def create_identity(provider: CryptoProvider, display_name: str) -> LocalIdentity:
    ed_pair = provider.generate_ed25519_keypair()
    ml_pair = provider.generate_ml_dsa_keypair()
    peer_id = peer_id_from_public_keys(ed_pair.public_key, ml_pair.public_key)
    fp = fingerprint(ed_pair.public_key + ml_pair.public_key)
    return LocalIdentity(
        peer_id=peer_id,
        display_name=display_name,
        fingerprint=fp,
        ed25519_public=ed_pair.public_key,
        ed25519_private=ed_pair.private_key,
        ml_dsa_public=ml_pair.public_key,
        ml_dsa_private=ml_pair.private_key,
    )
