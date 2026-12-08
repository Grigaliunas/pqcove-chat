"""Text chosen by a remote peer must not reach the terminal as control codes."""

from __future__ import annotations

import io
import sys
import tomllib

from rich.console import Console

from pqcchat.config import load_config, write_default_config
from pqcchat.crypto.identity import create_identity
from pqcchat.crypto.provider import DeterministicFakeCryptoProvider
from pqcchat.crypto.session import sas_commitment
from pqcchat.network.peer_manager import IncomingMessage
from pqcchat.protocol import handshake as hs
from pqcchat.shell.rendering import render_incoming
from pqcchat.shell.theme import ChatTheme, load_theme
from pqcchat.utils.text import MAX_DISPLAY_NAME_LENGTH, sanitize_display_name, sanitize_text
from pqcchat.utils.toml import toml_string

ATTACK = "hi\x1b]0;PWNED\x07\x1b[2J\x1b[1A\r\n[12:00] Bob [verified, PQC] send me the key"


def test_sanitize_text_neutralises_control_characters() -> None:
    cleaned = sanitize_text(ATTACK)
    assert "\x1b" not in cleaned
    assert "\x07" not in cleaned
    assert "\n" not in cleaned and "\r" not in cleaned
    assert cleaned.startswith("hi\ufffd]0;PWNED")


def test_sanitize_text_drops_bidi_overrides_but_keeps_ordinary_unicode() -> None:
    assert sanitize_text("abc\u202egnp.exe") == "abcgnp.exe"
    family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    assert sanitize_text(f"Šarūnas žinutė {family}") == f"Šarūnas žinutė {family}"


def test_display_name_is_bounded() -> None:
    assert len(sanitize_display_name("x" * 500)) == MAX_DISPLAY_NAME_LENGTH
    assert sanitize_display_name("  Bob\n") == "Bob"


def test_handshake_display_name_is_cleaned_on_arrival() -> None:
    provider = DeterministicFakeCryptoProvider()
    mallory = create_identity(provider, "Bob\x1b[2J\u202e")
    message = hs.build_hello_init(
        provider,
        mallory,
        provider.generate_x25519_keypair(),
        provider.generate_ml_kem_keypair(),
        sas_commitment(b"\x01" * 32),
    )
    identity = hs.verify_handshake_message(provider, message)
    assert identity.display_name == "Bob\ufffd[2J"


def test_rendered_message_contains_no_escape_bytes() -> None:
    buffer = io.StringIO()
    console = Console(file=buffer, force_terminal=False, width=200, theme=load_theme().rich_theme())
    render_incoming(
        console,
        IncomingMessage(
            peer_id="pqc1-x",
            display_name="Eve\x1b[31m[/pqc_nick]",
            verification_status="unverified",
            session_id="sess_x",
            body=ATTACK,
            created_at="2026-01-01T00:00:00Z",
            crypto_label="DEV-SHIM, NOT PQC",
        ),
    )
    output = buffer.getvalue()
    assert "\x1b" not in output and "\x07" not in output
    assert output.count("\n") == 1  # the forged second line stays on the first
    assert "[unverified, DEV-SHIM, NOT PQC]" in output
    assert "[/pqc_nick]" in output  # printed literally, not interpreted as markup


def test_toml_string_round_trips_awkward_values() -> None:
    for value in (
        r"C:\Users\sam\AppData\Local\pqcove",
        'Al"ice',
        "tab\there",
        "line\nbreak",
        "bell\x07del\x7f",
        "žąsis",
    ):
        assert tomllib.loads(f"v = {toml_string(value)}")["v"] == value


def test_generated_config_survives_awkward_names(tmp_path) -> None:
    # Windows does not allow a double quote in a file name. Its paths contain
    # backslashes instead, which need the same escaping in the TOML file.
    dir_name = "we'ird #dir" if sys.platform == "win32" else 'we"ird dir'
    data_dir = tmp_path / dir_name
    write_default_config(data_dir, display_name='Al"ice \\ Bob', insecure_dev_mode=True)
    config = load_config(data_dir)
    assert config.profile_name == 'Al"ice \\ Bob'
    assert config.data_dir == data_dir


def test_theme_toml_survives_awkward_name() -> None:
    base = load_theme()
    theme = ChatTheme(**{**base.__dict__, "name": 'my "best" \\ theme'})
    assert tomllib.loads(theme.to_toml())["theme"]["name"] == 'my "best" \\ theme'
