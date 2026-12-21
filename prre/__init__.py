"""Allow python -m prre from a checkout before installation. Excluded from wheels."""

from pathlib import Path

__path__ = [str(Path(__file__).resolve().parents[1] / "src" / "prre")]
