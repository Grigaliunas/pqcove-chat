from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pqcchat.constants import PROTOCOL_VERSION, SELECTED

from .errors import UnsupportedAlgorithmError, ValidationError

_IDENTITY_KEY_FIELDS = frozenset({"ed25519", "ml_dsa_65"})
_SIGNATURE_FIELDS = frozenset({"ed25519", "ml_dsa_65"})
_COMMON_HELLO_FIELDS = frozenset(
    {
        "type",
        "protocol_version",
        "peer_id",
        "display_name",
        "identity_public_keys",
        "ephemeral",
        "timestamp",
        "nonce",
        "signature",
    }
)
HELLO_INIT_FIELDS = _COMMON_HELLO_FIELDS | {"supported", "sas_commitment"}
HELLO_RESP_FIELDS = _COMMON_HELLO_FIELDS | {"selected", "hello_init_hash"}
HELLO_INIT_EPHEMERAL_FIELDS = frozenset({"x25519_public", "ml_kem_768_public"})
HELLO_RESP_EPHEMERAL_FIELDS = frozenset({"x25519_public", "ml_kem_768_ciphertext"})
HELLO_CONFIRM_FIELDS = frozenset({"type", "sas_reveal", "key_confirmation"})


def require_fields(message: dict[str, Any], fields: Iterable[str]) -> None:
    missing = [field for field in fields if field not in message]
    if missing:
        raise ValidationError(f"missing required fields: {', '.join(missing)}")


def require_exact_fields(value: Any, fields: Iterable[str], *, what: str) -> None:
    """Reject objects that miss a field or carry one the protocol does not define.

    Unknown fields are refused rather than ignored so that nothing outside the
    specified structure can ride along in a handshake message.
    """
    expected = set(fields)
    if not isinstance(value, dict):
        raise ValidationError(f"{what} must be a JSON object")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(str(key) for key in actual - expected)
        raise ValidationError(f"{what} has invalid fields: missing={missing} unknown={unknown}")


def require_string_fields(value: dict[str, Any], fields: Iterable[str], *, what: str) -> None:
    for field in fields:
        if not isinstance(value.get(field), str):
            raise ValidationError(f"{what}.{field} must be a string")


def validate_hello_structure(
    message: dict[str, Any],
    *,
    fields: Iterable[str],
    ephemeral_fields: Iterable[str],
    extra_string_fields: Iterable[str],
    what: str,
) -> None:
    require_exact_fields(message, fields, what=what)
    require_string_fields(
        message,
        ["protocol_version", "peer_id", "display_name", "timestamp", "nonce", *extra_string_fields],
        what=what,
    )
    if message["protocol_version"] != PROTOCOL_VERSION:
        raise ValidationError(
            f"unsupported protocol version {message['protocol_version']!r}; "
            f"this build speaks {PROTOCOL_VERSION}"
        )
    for name, expected in (
        ("identity_public_keys", _IDENTITY_KEY_FIELDS),
        ("ephemeral", ephemeral_fields),
        ("signature", _SIGNATURE_FIELDS),
    ):
        require_exact_fields(message[name], expected, what=f"{what}.{name}")
        require_string_fields(message[name], expected, what=f"{what}.{name}")


def validate_hello_init_structure(message: dict[str, Any]) -> None:
    validate_hello_structure(
        message,
        fields=HELLO_INIT_FIELDS,
        ephemeral_fields=HELLO_INIT_EPHEMERAL_FIELDS,
        extra_string_fields=["sas_commitment"],
        what="HELLO_INIT",
    )


def validate_hello_resp_structure(message: dict[str, Any]) -> None:
    validate_hello_structure(
        message,
        fields=HELLO_RESP_FIELDS,
        ephemeral_fields=HELLO_RESP_EPHEMERAL_FIELDS,
        extra_string_fields=["hello_init_hash"],
        what="HELLO_RESP",
    )


def validate_hello_confirm_structure(message: dict[str, Any]) -> None:
    require_exact_fields(message, HELLO_CONFIRM_FIELDS, what="HELLO_CONFIRM")
    require_string_fields(message, ["sas_reveal", "key_confirmation"], what="HELLO_CONFIRM")


def validate_supported_algorithms(supported: Any) -> None:
    if not isinstance(supported, dict):
        raise UnsupportedAlgorithmError("peer sent no supported-algorithm list")
    for family, selected in SELECTED.items():
        values = supported.get(family)
        if not isinstance(values, list) or selected not in values:
            raise UnsupportedAlgorithmError(f"peer does not support {family}={selected}")


def validate_selected_algorithms(selected: Any) -> None:
    if not isinstance(selected, dict):
        raise UnsupportedAlgorithmError("peer selected no algorithms")
    for family, value in SELECTED.items():
        if selected.get(family) != value:
            selected_value = selected.get(family)
            raise UnsupportedAlgorithmError(
                f"peer selected unsupported {family}={selected_value!r}"
            )
