from __future__ import annotations

import unicodedata

MAX_DISPLAY_NAME_LENGTH = 64

_REPLACEMENT = "\ufffd"
# Characters that reorder or hide surrounding text without being visible.
_BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
_SPACE_LIKE_CONTROLS = frozenset("\t\n\r\v\f\x85\u2028\u2029")


def sanitize_text(value: str, *, max_length: int | None = None) -> str:
    """Make text chosen by a remote peer safe to show on a terminal.

    Terminals act on control characters: an escape sequence in a chat message
    or display name could otherwise clear the screen, retitle the window, or
    draw a fake "verified" line. Line breaks become spaces so one message
    stays on one line, other control characters become U+FFFD so tampering
    stays visible, and invisible bidirectional overrides are dropped.
    """
    cleaned: list[str] = []
    for char in value:
        if char in _SPACE_LIKE_CONTROLS:
            cleaned.append(" ")
        elif char in _BIDI_CONTROLS:
            continue
        elif unicodedata.category(char) in {"Cc", "Cs"}:
            cleaned.append(_REPLACEMENT)
        else:
            cleaned.append(char)
    text = "".join(cleaned)
    if max_length is not None and len(text) > max_length:
        text = text[: max_length - 1] + "…"
    return text


def sanitize_display_name(value: str) -> str:
    return sanitize_text(value, max_length=MAX_DISPLAY_NAME_LENGTH).strip()
