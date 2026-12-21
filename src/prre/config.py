import os
from pathlib import Path

import yaml

from .io import instant

DEFAULT_ROOT = r"D:\pr-regression-eval"
ENDPOINT = "http://localhost:11434"


def load(path: Path | None = None) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8")) if path else {}
    config = config or {}
    config["data_root"] = (
        os.environ.get("PRRE_DATA_ROOT") or config.get("data_root") or DEFAULT_ROOT
    )
    if config.setdefault("adapter", "pandas_github") != "pandas_github":
        raise ValueError("Unsupported adapter")
    for key, model in (("llm", "qwen2.5-coder:7b"), ("embedding", "nomic-embed-text:latest")):
        section = config.setdefault(key, {})
        section.setdefault("endpoint", ENDPOINT)
        section.setdefault("model", model)
    period = config.setdefault("eval", {})
    period["start"] = str(period.get("start", "2023-01-01"))
    period["end"] = str(period["end"]) if period.get("end") else None
    start = instant(period["start"])
    if period["end"] and instant(period["end"]) <= start:
        raise ValueError("eval.end must be later than eval.start")
    if not 0 <= config.setdefault("threshold", 0.5) <= 1:
        raise ValueError("threshold must be in [0,1]")
    k = config.setdefault("retrieval", {}).setdefault("top_k", 5)
    limit = config.setdefault("diff_max_chars", 4000)
    if type(k) is not int or k < 1 or type(limit) is not int or limit < 0:
        raise ValueError("Expected positive top_k and nonnegative diff_max_chars")
    config.setdefault("seed", 42)
    return config


def prepare(config: dict) -> Path:
    root = Path(config["data_root"]).expanduser().resolve()
    for name in ("raw", "processed", "index", "models", "runs"):
        (root / name).mkdir(parents=True, exist_ok=True)
    return root
