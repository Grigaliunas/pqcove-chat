from __future__ import annotations

import pytest

from pqcchat.config import load_config, write_default_config
from pqcchat.shell.theme import builtin_theme_names, load_theme, write_theme_template


def test_default_theme_is_pqcove() -> None:
    theme = load_theme()

    assert theme.name == "PQCove"
    assert theme.background == "#1c1c1c"
    assert "PQCove" in builtin_theme_names()
    assert "Light" in builtin_theme_names()


def test_custom_theme_template_round_trips(tmp_path) -> None:
    path = write_theme_template(tmp_path / "my-theme.toml", name="My Theme", base="Light")
    loaded = load_theme(theme_file=path)

    assert loaded.name == "My Theme"
    assert loaded.mode == "light"


def test_invalid_theme_color_is_rejected(tmp_path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(
        """[theme]
name = "Bad"
background = "cyan"
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="background"):
        load_theme(theme_file=path)


def test_default_config_includes_ui_theme(tmp_path) -> None:
    write_default_config(tmp_path, display_name="Alice", insecure_dev_mode=True)

    config = load_config(tmp_path)

    assert config.ui.theme == "PQCove"
    assert config.ui.theme_file is None
