from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pqcchat.constants import SELECTED

from .errors import UnsupportedAlgorithmError, ValidationError


def require_fields(message: dict[str, Any], fields: Iterable[str]) -> None:
    missing = [field for field in fields if field not in message]
    if missing:
        raise ValidationError(f"missing required fields: {', '.join(missing)}")


def validate_supported_algorithms(supported: dict[str, Any]) -> None:
    for family, selected in SELECTED.items():
        values = supported.get(family)
        if not isinstance(values, list) or selected not in values:
            raise UnsupportedAlgorithmError(f"peer does not support {family}={selected}")


def validate_selected_algorithms(selected: dict[str, Any]) -> None:
    for family, value in SELECTED.items():
        if selected.get(family) != value:
            selected_value = selected.get(family)
            raise UnsupportedAlgorithmError(f"peer selected unsupported {family}={selected_value}")
