import argparse, json, sys
from pathlib import Path
from .source import config, protected
from .job import Job


def main():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError, TypeError):
                # Some embedded or captured streams cannot change encoding.
                pass
    parser = argparse.ArgumentParser(
        prog="python -m prre",
        epilog="scan 選項：--include-data-logs --specialist-workers --max-concurrent-llm-requests",
    )
    sub = parser.add_subparsers(required=True, dest="command")
    scan = sub.add_parser("scan", help="掃描專案")
    serve = sub.add_parser("serve", help="啟動網頁")
    for p in (scan, serve):
        p.add_argument("--mode", choices=["ollama", "mock"], default="ollama")
        p.add_argument("--config")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    scan.add_argument("target")
    scan.add_argument("--diff", nargs="?", const="HEAD", metavar="REF")
    scan.add_argument("--include-noncore", action="store_true")
    tests = scan.add_mutually_exclusive_group()
    tests.add_argument("--exclude-tests", action="store_true", default=None)
    tests.add_argument("--include-tests", dest="exclude_tests", action="store_false")
    scan.add_argument("--adjudication-mode", choices=["auto", "interleaved", "two_phase"])
    scan.add_argument("--adjudicator-workers", type=int, choices=range(1, 5))
    scan.add_argument("--adjudicator-timeout", type=float)
    scan.add_argument("--no-dedup", action="store_true")
    filters = scan.add_mutually_exclusive_group()
    filters.add_argument("--prefilter", action="store_true", default=None)
    filters.add_argument("--no-prefilter", dest="prefilter", action="store_false")
    scan.add_argument("--scan-profile", choices=["full", "fast"])
    scan.add_argument("--no-cache", action="store_true")
    scan.add_argument("--workers", type=int, choices=range(1, 5))
    scan.add_argument("--include-data-logs", action="store_true")
    scan.add_argument("--specialist-workers", type=int, choices=range(1, 4))
    scan.add_argument("--max-concurrent-llm-requests", type=int, choices=range(1, 5))
    scan.add_argument("--model")
    scan.add_argument(
        "--agent-model", action="append", default=[], metavar="ROLE=MODEL"
    )
    scan.add_argument("--endpoint")
    scan.add_argument("--chunk-timeout", type=float)
    scan.add_argument("--num-ctx", type=int)
    scan.add_argument("--export-json", type=Path)
    scan.add_argument("--export-md", type=Path)
    a = parser.parse_args()
    try:
        if a.command == "serve":
            import uvicorn
            from .web import create_app

            uvicorn.run(create_app(config(a.config), a.mode), host=a.host, port=a.port)
            return
        c = config(
            a.config,
            scan_scope="diff" if a.diff is not None else "all",
            diff_base=a.diff,
            exclude_noncore=False if a.include_noncore else None,
            exclude_tests=a.exclude_tests,
            adjudication_mode=a.adjudication_mode,
            adjudicator_workers=a.adjudicator_workers,
            adjudicator_timeout_seconds=a.adjudicator_timeout,
            dedup_enabled=False if a.no_dedup else None,
            static_prefilter=a.prefilter,
            model=a.model,
            scan_profile=a.scan_profile,
            max_workers=a.workers,
            specialist_workers=a.specialist_workers,
            max_concurrent_llm_requests=a.max_concurrent_llm_requests,
            ignore_data_logs=False if a.include_data_logs else None,
            agent_models=a.agent_model,
            endpoint=a.endpoint,
            chunk_timeout_seconds=a.chunk_timeout,
            num_ctx=a.num_ctx,
        )
        if a.no_cache:
            c.cache_enabled = False
        kind = "github" if "://" in a.target or a.target.startswith("git@") else "local"
        j = Job(c, kind, a.target, a.mode)
        outputs = {"json": a.export_json, "md": a.export_md}
        for path in outputs.values():
            if path and (
                protected(path, c.sensitive_patterns)
                or protected(path.resolve(), c.sensitive_patterns)
                or path.is_symlink()
                or (path.exists() and path.stat().st_nlink > 1)
                or (kind == "local" and path.resolve().is_relative_to(j.target))
            ):
                raise ValueError("禁止寫入此匯出位置")
        j.run(
            lambda p: print(
                p["files_done"],
                "/",
                p["files_total"],
                repr(p["current_file"]),
                flush=True,
            )
        )
        if j.cleanup_error:
            print(j.cleanup_error)
        if j.error:
            parser.error(j.error)
        for ext, path in outputs.items():
            if path:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((j.folder / ("report." + ext)).read_bytes())
        r = json.loads((j.folder / "report.json").read_text(encoding="utf-8"))
        if r["diff_files"] == 0:
            print("沒有變更檔案")
        print(
            "完成",
            j.folder,
            "發現",
            len(r["findings"]),
            "錯誤",
            len(r["errors"]),
            r["severity_counts"],
            r["adjudication_summary"],
            r["agent_stats"],
        )
    except (ValueError, OSError, RuntimeError) as e:
        parser.error(str(e))


if __name__ == "__main__":
    main()
