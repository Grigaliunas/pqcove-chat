"""PQCove Chat package facade."""

from pathlib import Path

from pqcchat import __version__

__all__ = ["__version__"]

_ROOT = Path(__file__).resolve().parents[1]
__path__ = [str(Path(__file__).resolve().parent), str(_ROOT / "pqcchat")]
