from copy import copy
from .source import validate_options
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re, json
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from .job import Job


def create_app(c, mode="ollama"):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    pool = ThreadPoolExecutor(c.max_concurrent_scans)
    jobs = {}
    static = Path(__file__).with_name("static")
    app.mount("/static", StaticFiles(directory=static))

    @app.get("/")
    def home():
        return FileResponse(static / "index.html")

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({"error": "輸入格式錯誤"}, 400)

    @app.post("/api/scans", status_code=202)
    def start(body: dict):
        try:
            if body.keys() - {
                "source_type",
                "target",
                "mode",
                "cache",
                "scan_profile",
                "max_workers",
                "workers",
                "specialist_workers",
                "max_concurrent_llm_requests",
                "ignore_data_logs",
                "scan_scope",
                "diff_base",
                "exclude_noncore",
                "adjudication_mode",
                "adjudicator_workers",
                "adjudicator_timeout_seconds",
                "adjudicator_keep_alive",
                "dedup_enabled",
                "dedup_line_tolerance",
                "exclude_tests",
                "static_prefilter",
            }:
                raise ValueError("不支援的欄位")
            selected = body.get("mode", mode)
            if selected not in ("ollama", "mock") or not isinstance(
                body.get("target"), str
            ):
                raise ValueError("目標或模式無效")
            options = copy(c)
            options.scan_profile = body.get("scan_profile", c.scan_profile)
            options.cache_enabled = body.get("cache", c.cache_enabled)
            if "workers" in body and "max_workers" in body:
                raise ValueError("worker 數重複")
            options.max_workers = body.get(
                "max_workers", body.get("workers", c.max_workers)
            )
            for field in (
                "specialist_workers",
                "max_concurrent_llm_requests",
                "ignore_data_logs",
                "scan_scope",
                "diff_base",
                "exclude_noncore",
                "adjudication_mode",
                "adjudicator_workers",
                "adjudicator_timeout_seconds",
                "adjudicator_keep_alive",
                "dedup_enabled",
                "dedup_line_tolerance",
                "exclude_tests",
                "static_prefilter",
            ):
                if field in body:
                    setattr(options, field, body[field])
            validate_options(options)
            j = Job(options, body.get("source_type"), body["target"], selected)
        except (OSError, RuntimeError, ValueError) as e:
            return JSONResponse({"error": str(e)}, 400)
        jobs[j.id] = j
        pool.submit(j.run)
        return dict(
            job_id=j.id,
            status="queued",
            scan_profile=options.scan_profile,
            cache=options.cache_enabled,
        )

    def folder(job_id):
        if not re.fullmatch("[a-f0-9]{32}", job_id):
            raise HTTPException(404)
        if job_id in jobs and jobs[job_id].status != "completed":
            raise HTTPException(409)
        path = c.data_root / "scans" / job_id
        if not (path / "report.json").is_file():
            raise HTTPException(404)
        return path

    @app.get("/api/scans/{job_id}")
    def state(job_id: str):
        if job_id in jobs:
            return jobs[job_id].state()
        r = json.loads((folder(job_id) / "report.json").read_text(encoding="utf-8"))
        t = r["target"]
        n = r["file_stats"]["analyzed"]
        m = r["chunk_stats"]["total"]
        from datetime import datetime

        steps = sum(x["calls"] for x in r.get("agent_stats", {}).values())
        judges = r.get("agent_stats", {}).get("adjudicator", {}).get("calls", 0)
        elapsed = (
            datetime.fromisoformat(r["finished_at"])
            - datetime.fromisoformat(r["started_at"])
        ).total_seconds()
        return dict(
            job_id=job_id,
            status="completed",
            target=t.get("url") or t.get("path"),
            mode=r["mode"],
            scan_profile=r.get("scan_profile", "full"),
            partial_findings=r["findings"],
            source_type=t["source_type"],
            error=None,
            cleanup_error=None,
            progress=dict(
                stage="completed",
                adjudication_mode_effective=r.get("acceleration", {}).get(
                    "adjudication_mode_effective", "interleaved"
                ),
                specialists_steps_total=steps - judges,
                specialists_steps_done=steps - judges,
                adjudication_steps_total=judges,
                adjudication_steps_done=judges,
                current_agent=None,
                active_agents=[],
                active_files=[],
                active_workers=0,
                max_concurrent_llm_requests=r.get("acceleration", {}).get(
                    "max_concurrent_llm_requests", c.max_concurrent_llm_requests
                ),
                agent_steps_total=steps,
                agent_steps_done=steps,
                files_total=n,
                files_done=n,
                chunks_total=m,
                chunks_done=m,
                current_file=None,
                errors=len(r["errors"]),
                elapsed_seconds=elapsed,
                elapsed_ms=round(elapsed * 1000),
                eta_ms=0,
                chunks_per_minute=m * 60 / elapsed if elapsed else 0,
                cache_hits=r.get("cache_stats", {}).get("hits", 0),
                cache_misses=r.get("cache_stats", {}).get("misses", 0),
                cache_stats=r.get("cache_stats", {}),
                triage_skipped=r.get("triage_stats", {}).get("chunks_skipped", 0),
            ),
        )

    @app.post("/api/scans/{job_id}/cancel")
    def cancel(job_id: str):
        return jobs[job_id].cancel() if job_id in jobs else state(job_id)

    @app.get("/api/scans/{job_id}/report")
    def report(job_id: str):
        return FileResponse(
            folder(job_id) / "report.json", media_type="application/json"
        )

    @app.get("/api/scans/{job_id}/export")
    def export(job_id: str, format: str):
        if format not in ("json", "md"):
            raise HTTPException(400)
        name = "report." + format
        return FileResponse(folder(job_id) / name, filename=name)

    return app
