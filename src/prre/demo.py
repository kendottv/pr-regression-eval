"""Local demo. Never prepare the data root or open its SQLite cache."""

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from http.client import HTTPException as HTTPExceptionBase
from pathlib import Path
from threading import Lock
from time import perf_counter

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import dashboard
from .core.contracts import Document, ReviewEvent
from .core.retrieval import Index
from .core.review import RAG, review
from .io import instant, read_json
from .models import MockEmbedder, MockModel, Ollama

STATIC = Path(__file__).with_name("static")


class Change(BaseModel):
    title: str
    diff: str
    body: str = ""
    event_time: str | None = None

    def event(self, limit):
        if not self.title.strip():
            raise ValueError("請輸入 PR 標題")
        when = (
            datetime.now(timezone.utc)
            if self.event_time is None
            else instant(self.event_time)
        )
        files = {}
        added = deleted = 0
        for line in self.diff.splitlines():
            if line.startswith(("+++ ", "--- ")):
                name = line[4:].split("\t")[0].strip()
                if name and name != "/dev/null":
                    files[name.removeprefix("a/").removeprefix("b/")] = None
            elif line.startswith("+"):
                added += 1
            elif line.startswith("-"):
                deleted += 1
        return ReviewEvent(
            "pandas-dev/pandas#0",
            "demo",
            "pandas-dev/pandas",
            0,
            when.isoformat(),
            self.title.strip(),
            self.body,
            list(files),
            added,
            deleted,
            self.diff[:limit],
        )


class Tester:
    def __init__(self, config, mode):
        self.config = config
        self.mode = mode
        self.lock = Lock()
        self.cache = None

    def run(self, event):
        start = perf_counter()
        cfg = self.config
        folder = Path(cfg["data_root"]).expanduser() / "processed"
        smoke = self.mode == "mock" and not any(
            (folder / name).exists() for name in ("documents.jsonl", "dataset.json")
        )
        if smoke:
            folder /= "smoke"
        # Hash exactly the bytes we parse, even if a build replaces the file concurrently.
        with self.lock:
            info = read_json(folder / "dataset.json")
            data = (folder / "documents.jsonl").read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if sha != info.get("files", {}).get("documents.jsonl"):
                raise ValueError("documents.jsonl SHA256 缺失或不符")
            if self.mode == "mock":
                model, embedder = MockModel(cfg["seed"]), MockEmbedder()
            else:
                model = Ollama(cfg["llm"], cfg["seed"])
                embedder = Ollama(cfg["embedding"], cfg["seed"])
            key = (sha, embedder.name, embedder.version)
            if not self.cache or self.cache[0] != key:
                docs = (Document(**json.loads(line)) for line in data.splitlines())
                self.cache = key, Index(":memory:", docs, embedder)
            index = self.cache[1]
        del data
        hits = index.search(event, set(), cfg["retrieval"]["top_k"])
        output = review(model, RAG, event, hits)
        return dict(
            **output,
            risk_label="high" if output["risk_score"] >= cfg["threshold"] else "low",
            threshold=cfg["threshold"],
            model=model.name,
            mode=self.mode,
            dataset="smoke" if smoke else "full",
            event_time=event.event_time,
            documents=[asdict(d) for d in hits],
            latency_ms=round((perf_counter() - start) * 1000, 2),
        )


def error(exc, status):
    return JSONResponse(
        {"error": type(exc).__name__, "message": str(exc) or "操作失敗"},
        status_code=status,
    )


def create_app(config, runs_dir=None, mode="ollama"):
    app = FastAPI(docs_url=None, redoc_url=None)
    search_root = Path(runs_dir or config["data_root"]).expanduser()
    runs = search_root / "runs"
    tester = Tester(config, mode)

    @app.middleware("http")
    async def local_assets(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        return response

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    @app.get("/sandbox")
    def page():
        return FileResponse(STATIC / "index.html")

    def resolve(run, run_path):
        if run_path is not None:
            path = Path(run_path)
            if not path.is_absolute():
                raise HTTPException(400, "請輸入絕對路徑")
        else:
            if Path(run).name != run or run == "..":
                raise HTTPException(400, "無效的執行名稱")
            path = runs / run
        if not (path / "run.json").is_file():
            raise HTTPException(404, "找不到執行目錄或 run.json")
        meta = read_json(path / "run.json")
        if not set(meta["systems"]).issubset(dashboard.SYSTEMS):
            raise HTTPException(400, "未知的評測系統")
        return path, meta

    @app.get("/api/runs")
    def listing():
        result = []
        for path in sorted(runs.glob("*/run.json"), reverse=True):
            folder = path.parent
            try:
                title = (dashboard.report(folder) or "").partition("\n")[0]
                result.append(
                    {
                        "name": folder.name,
                        "systems": read_json(path)["systems"],
                        "smoke": "(synthetic smoke)" in title,
                    }
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return result

    @app.get("/api/runs/{run}/summary")
    def summary(run: str, run_path: str | None = None):
        return dashboard.summary(*resolve(run, run_path))

    @app.get("/api/runs/{run}/predictions")
    def predictions(
        run: str,
        system: str,
        threshold: float = Query(ge=0, le=1),
        run_path: str | None = None,
    ):
        path, meta = resolve(run, run_path)
        if system not in meta["systems"]:
            raise HTTPException(400, "此系統不可用")
        return dashboard.predictions(path, system, threshold)

    @app.get("/api/runs/{run}/events/{event_id:path}")
    def detail(run: str, event_id: str, run_path: str | None = None):
        path, meta = resolve(run, run_path)
        result = dashboard.detail(path, meta["systems"], event_id)
        if not result:
            raise HTTPException(404, "找不到事件")
        return result

    @app.get("/api/samples")
    def samples():
        return [
            {
                "title": "移除索引重複值檢查",
                "body": "簡化索引查找流程",
                "diff": "+++ pandas/core/indexes/base.py\n-    if not self.is_unique:\n-        raise ValueError('duplicate')\n+    return self._engine.get_loc(key)",
            },
            {
                "title": "補充空資料表測試",
                "body": "驗證空資料表的欄位數",
                "diff": "+++ pandas/tests/frame/test_empty.py\n+def test_empty():\n+    assert DataFrame().shape == (0, 0)",
            },
        ]

    @app.post("/api/review")
    def test_change(change: Change):
        try:
            event = change.event(config["diff_max_chars"])
        except (ValueError, OverflowError) as exc:
            return error(exc, 422)
        try:
            return tester.run(event)
        except FileNotFoundError as exc:
            return error(exc, 404)
        except TimeoutError as exc:
            return error(exc, 504)
        except (
            OSError,
            ValueError,
            TypeError,
            LookupError,
            RuntimeError,
            ArithmeticError,
            HTTPExceptionBase,
        ) as exc:
            return error(exc, 502)

    return app
