import argparse
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import yaml

from .adapters.fetch import fetch
from .adapters.pandas_github import PandasGitHub
from .config import load, prepare
from .core.audit import check_leakage
from .core.pipeline import replay
from .core.review import BASELINE, RAG
from .dataset import Dataset, build
from .fixture import smoke_snapshot
from .io import encode
from .models import MockEmbedder, MockModel, Ollama
from .report import report


def parser():
    cli = argparse.ArgumentParser(
        prog="python -m prre", description="Offline PR regression evaluation"
    )
    sub = cli.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("fetch", "Download or resume the pandas snapshot"),
        ("build-dataset", "Build labels, documents and review events"),
        ("evaluate", "Evaluate with local Ollama models"),
        ("smoke", "Run the offline synthetic evaluation"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--config", type=Path, required=name in ("smoke", "evaluate"))
        if name == "evaluate":
            cmd.add_argument("--system", choices=[RAG, BASELINE, "all"], default="all")
    audit = sub.add_parser("check-leakage", help="Audit saved retrievals and citations")
    audit.add_argument("--run", type=Path, required=True)
    demo = sub.add_parser("demo", help="Serve the local evaluation dashboard and PR tester")
    demo.add_argument("--host", default="127.0.0.1")
    demo.add_argument("--port", type=int, default=8000)
    demo.add_argument("--config", type=Path)
    demo.add_argument(
        "--runs-dir", type=Path, help="Search the runs/ subdirectory of this data root"
    )
    demo.add_argument("--mode", choices=("ollama", "mock"), default="ollama")
    return cli


def execute(args):
    if args.command == "check-leakage":
        print(f"Leakage check passed for {check_leakage(args.run)} events")
        return
    config = load(args.config)
    if args.command == "demo":
        import uvicorn
        from .demo import create_app

        app = create_app(config, args.runs_dir, args.mode)
        uvicorn.run(app, host=args.host, port=args.port)
        return
    root = prepare(config)
    smoke = args.command == "smoke"
    raw, processed = root / "raw", root / "processed"
    if args.command == "fetch":
        print(encode(fetch(raw)))
        return
    if smoke:
        raw, processed = raw / "smoke", processed / "smoke"
        smoke_snapshot(raw)
    if smoke or args.command == "build-dataset":
        info = build(PandasGitHub(raw, config), raw, processed, config)
        print(encode(info["counts"]), file=sys.stderr if smoke else sys.stdout)
        if not smoke:
            return

    dataset = Dataset(processed, raw / "manifest.json", config)
    systems = (RAG, BASELINE) if smoke or args.system == "all" else (args.system,)
    if smoke:
        model, embedder = MockModel(config["seed"]), MockEmbedder()
    else:
        model = Ollama(config["llm"], config["seed"])
        embedder = Ollama(config["embedding"], config["seed"]) if RAG in systems else None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run = root / "runs" / f"{stamp}-{uuid4().hex[:10]}"
    run.mkdir()
    shutil.copyfile(raw / "manifest.json", run / "manifest.json")
    (run / "config.snapshot.yaml").write_text(
        yaml.safe_dump(config, allow_unicode=True), encoding="utf-8"
    )
    results = replay(
        dataset, model, embedder, config, run, root / "index" / "vectors.sqlite", systems, smoke
    )
    report(run, config, results, dataset.info["counts"], smoke)
    print(run)


def main(argv=None):
    try:
        execute(parser().parse_args(argv))
    except (
        ValueError,
        KeyError,
        OSError,
        RuntimeError,
        yaml.YAMLError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"prre: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
