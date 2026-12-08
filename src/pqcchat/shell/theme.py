from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from prompt_toolkit.styles import Style
from rich.theme import Theme as RichTheme

from pqcchat.utils.toml import toml_string

ThemeMode = Literal["dark", "light"]

_HEX_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")


@dataclass(frozen=True)
class ChatTheme:
    name: str
    mode: ThemeMode
    background: str
    surface: str
    surface_alt: str
    text: str
    muted: str
    accent: str
    accent_alt: str
    success: str
    warning: str
    error: str
    border: str

    def rich_theme(self) -> RichTheme:
        return RichTheme(
            {
                "pqc_time": f"{self.muted}",
                "pqc_nick": f"bold {self.accent}",
                "pqc_self": f"bold {self.accent_alt}",
                "pqc_meta": f"{self.muted}",
                "pqc_text": f"{self.text}",
                "pqc_system": f"{self.accent}",
                "pqc_success": f"bold {self.success}",
                "pqc_warning": f"bold {self.warning}",
                "pqc_error": f"bold {self.error}",
                "pqc_border": f"{self.border}",
                "pqc_pin": f"bold {self.warning}",
            }
        )

    def prompt_style(self) -> Style:
        return Style.from_dict(
            {
                "prompt": f"{self.accent} bold",
                "prompt.peer": f"{self.accent_alt} bold",
                "bottom-toolbar": f"bg:{self.surface} {self.muted}",
                "bottom-toolbar.key": f"bg:{self.surface} {self.accent} bold",
                "bottom-toolbar.warn": f"bg:{self.surface} {self.warning} bold",
                "completion-menu.completion": f"bg:{self.surface} {self.text}",
                "completion-menu.completion.current": f"bg:{self.accent_alt} {self.background}",
                "scrollbar.background": f"bg:{self.surface}",
                "scrollbar.button": f"bg:{self.border}",
            }
        )

    def to_toml(self) -> str:
        fields = (
            "name",
            "mode",
            "background",
            "surface",
            "surface_alt",
            "text",
            "muted",
            "accent",
            "accent_alt",
            "success",
            "warning",
            "error",
            "border",
        )
        lines = [f"{field} = {toml_string(getattr(self, field))}" for field in fields]
        return "[theme]\n" + "\n".join(lines) + "\n"


BUILTIN_THEMES: dict[str, ChatTheme] = {
    "pqcove": ChatTheme(
        name="PQCove",
        mode="dark",
        background="#1c1c1c",
        surface="#282828",
        surface_alt="#2f2f2f",
        text="#d0d0d0",
        muted="#dcdccc",
        accent="#8cd0d3",
        accent_alt="#93e0e3",
        success="#6fb86f",
        warning="#f0dfaf",
        error="#cc9393",
        border="#7cb8bb",
    ),
    "dark": ChatTheme(
        name="Dark",
        mode="dark",
        background="#071012",
        surface="#10191c",
        surface_alt="#162326",
        text="#eef6f2",
        muted="#a9bab7",
        accent="#62d7cb",
        accent_alt="#f0c96a",
        success="#9de68a",
        warning="#f0c96a",
        error="#ff8f77",
        border="#2a3a3e",
    ),
    "light": ChatTheme(
        name="Light",
        mode="light",
        background="#f7fbfa",
        surface="#e9f1ef",
        surface_alt="#dbe8e5",
        text="#10201f",
        muted="#50635f",
        accent="#067c75",
        accent_alt="#2f6db3",
        success="#287a3e",
        warning="#9b6b00",
        error="#b83b2f",
        border="#b9cbc7",
    ),
}

DEFAULT_THEME_NAME = "PQCove"


def builtin_theme_names() -> list[str]:
    return [theme.name for theme in BUILTIN_THEMES.values()]


def user_theme_dir(data_dir: Path) -> Path:
    return data_dir.expanduser() / "themes"


def load_theme(
    name: str | None = None,
    *,
    data_dir: Path | None = None,
    theme_file: Path | None = None,
) -> ChatTheme:
    if theme_file is not None:
        return _load_theme_file(theme_file.expanduser())
    requested = (name or DEFAULT_THEME_NAME).casefold()
    builtin = BUILTIN_THEMES.get(requested)
    if builtin is not None:
        return builtin
    if data_dir is not None:
        candidate = user_theme_dir(data_dir) / f"{requested}.toml"
        if candidate.exists():
            return _load_theme_file(candidate)
    available = ", ".join(builtin_theme_names())
    raise ValueError(f"Unknown theme: {name}. Built-in themes: {available}")


def write_theme_template(path: Path, *, name: str, base: str = DEFAULT_THEME_NAME) -> Path:
    theme = load_theme(base)
    custom = ChatTheme(
        name=name,
        mode=theme.mode,
        background=theme.background,
        surface=theme.surface,
        surface_alt=theme.surface_alt,
        text=theme.text,
        muted=theme.muted,
        accent=theme.accent,
        accent_alt=theme.accent_alt,
        success=theme.success,
        warning=theme.warning,
        error=theme.error,
        border=theme.border,
    )
    path.expanduser().parent.mkdir(parents=True, exist_ok=True)
    path.expanduser().write_text(custom.to_toml(), encoding="utf-8")
    return path.expanduser()


def _load_theme_file(path: Path) -> ChatTheme:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    data = raw.get("theme", raw)
    if not isinstance(data, dict):
        raise ValueError(f"Theme file has no [theme] table: {path}")
    base = BUILTIN_THEMES["pqcove"]
    mode = str(data.get("mode", base.mode)).casefold()
    if mode not in {"dark", "light"}:
        raise ValueError("theme.mode must be 'dark' or 'light'")
    values = {
        "name": str(data.get("name", path.stem)),
        "mode": mode,
        "background": _color(data, "background", base.background),
        "surface": _color(data, "surface", base.surface),
        "surface_alt": _color(data, "surface_alt", base.surface_alt),
        "text": _color(data, "text", base.text),
        "muted": _color(data, "muted", base.muted),
        "accent": _color(data, "accent", base.accent),
        "accent_alt": _color(data, "accent_alt", base.accent_alt),
        "success": _color(data, "success", base.success),
        "warning": _color(data, "warning", base.warning),
        "error": _color(data, "error", base.error),
        "border": _color(data, "border", base.border),
    }
    return ChatTheme(**values)  # type: ignore[arg-type]


def _color(data: dict[str, object], key: str, default: str) -> str:
    value = str(data.get(key, default))
    if not _HEX_COLOR.fullmatch(value):
        raise ValueError(f"theme.{key} must be a #RRGGBB color")
    return value.lower()
