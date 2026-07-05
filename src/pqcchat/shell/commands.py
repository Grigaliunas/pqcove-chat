from __future__ import annotations

import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class ParsedCommand:
    name: str
    args: list[str]


def parse_command(line: str) -> ParsedCommand | None:
    stripped = line.strip()
    if not stripped.startswith("/"):
        return None
    parts = shlex.split(stripped)
    if not parts:
        return None
    return ParsedCommand(name=parts[0][1:], args=parts[1:])
