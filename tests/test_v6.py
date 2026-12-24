"""Offline regression tests for bounded generation, concurrency and filtering."""

import json
import random
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event, Lock

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from prre import agents, source
from prre.job import Job
from prre.report import markdown, order_findings
from prre.source import ROLES, config
from prre.web import create_app
from test_scanner import cfg, cli, project, timed, wait
from test_v4 import endpoint, scan
from test_v5 import read, run, write


@pytest.mark.parametrize(
    "ctx,base,cap,retries,penalty",
    [
        (8192, 1024, 2048, 1, None),
        (2048, 1024, 1024, 2, 1.2),
        (8192, 5000, 2048, 0, 0),
        (4096, 11, 22, 1, None),
    ],
)
def test_exhaustion(
    cfg, project, endpoint, monkeypatch, ctx, base, cap, retries, penalty
):
    cfg.static_prefilter = False
    (project / "main.py").rename(project / "notes.md")
    cfg.dynamic_num_ctx = False
    cfg.num_ctx = ctx
    cfg.num_predict = base
    cfg.truncation_retries = retries
    cfg.repeat_penalty = penalty
    sent = []

    def truncate(client, url, **kwargs):
        sent.append(kwargs["json"]["options"])
        return httpx.Response(
            200,
            json=dict(response='{"findings":[', done_reason="length"),
            request=httpx.Request("POST", cfg.endpoint),
        )

    monkeypatch.setattr(httpx.Client, "post", truncate)
    r = scan(cfg, project)
    count = (cfg.chunk_retries + 1) * (retries + 1)
    assert [x["num_predict"] for x in sent] == [min(base, cap)] + [cap] * (count - 1)
    for opt in sent:
        assert type(opt["num_predict"]) is int
        if penalty is None:
            assert "repeat_penalty" not in opt
        else:
            assert opt["repeat_penalty"] == penalty
    assert r["errors"] == [
        dict(
            file="notes.md",
            start_line=1,
            end_line=1,
            reason="truncated_after_retry",
            agent="security",
        )
    ]
    assert r["inference_stats"]["truncated_after_retry"] == 1
    assert r["inference_stats"]["truncated_retries"] == 2 * retries


def test_three_live_specialists(cfg, project, endpoint, monkeypatch):
    cfg.static_prefilter = False
    (project / "main.py").rename(project / "setup.py")
    barrier = Barrier(4, timeout=6)
    release = Event()
    finished = set()
    original = httpx.Client.post

    def post(client, url, **kwargs):
        if url != "/api/generate" or not kwargs["json"]["prompt"]:
            return original(client, url, **kwargs)
        role = kwargs["json"]["prompt"].splitlines()[0].split("=")[1]
        if role == "adjudicator":
            assert finished == set(ROLES[:3])
        else:
            barrier.wait()
            assert release.wait(6)
        result = original(client, url, **kwargs)
        if role != "adjudicator":
            finished.add(role)
        return result

    monkeypatch.setattr(httpx.Client, "post", post)
    with TestClient(create_app(cfg)) as client:
        body = dict(
            source_type="local",
            target=str(project),
            specialist_workers=3,
            max_concurrent_llm_requests=3,
            ignore_data_logs=False,
        )
        for field, value in (
            ("specialist_workers", 4),
            ("max_concurrent_llm_requests", True),
            ("ignore_data_logs", 0),
            ("unknown", 1),
        ):
            timed(client, "/api/scans", 400, json={**body, field: value})
        url = (
            "/api/scans/" + timed(client, "/api/scans", 202, json=body).json()["job_id"]
        )
        try:
            barrier.wait()
            state = timed(client, url).json()
            p = state["progress"]
            assert p["active_agents"] == list(ROLES[:3])
            assert p["active_files"] == ["setup.py"] * 3
            assert p["current_agent"] == "security"
            assert "print(123)" not in str(state)
        finally:
            release.set()
        p = wait(client, url)["progress"]
        assert p["active_agents"] == p["active_files"] == []
        assert p["current_agent"] is None and p["agent_steps_done"] == 6


def test_global_limit_and_models(cfg, project, endpoint, monkeypatch):
    cfg.max_workers = 4
    cfg.specialist_workers = 3
    cfg.max_concurrent_llm_requests = 2
    cfg.cache_enabled = False
    cfg.agent_models["quality"] = "other"
    for i in range(6):
        write(project / f"{i}.txt", str(i))
    cfg.scan_profile = "full"
    lock = Lock()
    active = []
    peak = 0
    original = httpx.Client.post

    def post(client, url, **kwargs):
        nonlocal peak
        model = kwargs["json"]["model"]
        with lock:
            active.append(model)
            assert len(set(active)) == 1
            peak = max(peak, len(active))
        try:
            time.sleep(0.004)
            return original(client, url, **kwargs)
        finally:
            with lock:
                active.remove(model)

    monkeypatch.setattr(httpx.Client, "post", post)
    with ThreadPoolExecutor(2) as pool:
        reports = list(pool.map(lambda _: scan(cfg, project), range(2)))
    assert peak == 2 and all(not r["errors"] for r in reports)


def test_concurrent_cache(cfg, project):
    cfg.max_workers = 4
    cfg.scan_profile = "full"
    for i in range(8):
        write(project / f"{i}.txt", str(i))
    with ThreadPoolExecutor(3) as pool:
        reports = list(pool.map(lambda _: run(cfg, project), range(3)))
    for r in reports:
        stats = r["cache_stats"]
        assert not r["errors"]
        assert stats["writes"] == stats["misses"]
        assert stats["hits"] + stats["writes"] == 52
    warm = run(cfg, project)["cache_stats"]
    assert warm["hits"] == 52 and warm["writes"] == 0


def test_determinism(cfg, project, monkeypatch):
    cfg.cache_enabled = False
    cfg.scan_profile = "full"
    for i in range(4):
        write(project / f"{i}.txt", str(i))
    original = agents.mock

    def delayed(role, text, candidate):
        time.sleep(random.uniform(0, 0.004))
        if text == "1" and not candidate:
            raise ValueError()
        return original(role, text, candidate)

    monkeypatch.setattr(agents, "mock", delayed)

    def snapshot():
        r = run(cfg, project)
        assert r["errors"] and r["rejected_findings"] and r["findings"]
        r["concurrency_stats"] = {}
        for field in ("job_id", "timing", "started_at", "finished_at", "acceleration"):
            r[field] = {} if field in ("timing", "acceleration") else ""
        return json.dumps(r, ensure_ascii=False).encode("utf-8"), markdown(r).encode(
            "utf-8"
        )

    cfg.specialist_workers = 1
    baseline = snapshot()
    cfg.specialist_workers = 3
    cfg.max_workers = 4
    for _ in range(5):
        assert snapshot() == baseline
    rows = [
        dict(
            file="f",
            severity="low",
            start_line=1,
            chunk=1,
            specialist_agent=role,
            title=t,
            evidence=e,
        )
        for role, t, e in (
            ("quality", "a", "a"),
            ("security", "b", "a"),
            ("security", "a", "z"),
            ("security", "a", "b"),
        )
    ]
    order_findings(rows)
    assert [x["evidence"] for x in rows] == ["b", "z", "a", "a"]
    assert rows[-1]["specialist_agent"] == "quality"


@pytest.mark.parametrize("remote", [False, True])
def test_inventory_before_read(cfg, project, remote, monkeypatch):
    excluded = {
        "a.CSV",
        "data/x.TSV",
        "APP.log",
        "app.LOG.2026-01-01",
        "log/sub/code.py",
        "x/LOGS/a.txt",
    }
    allowed = {
        "main.py",
        "logger.py",
        "catalog.ts",
        "csv_parser.py",
        "login.log.md",
        "logs/keep.csv",
    }
    blocked = {"logs/.env", "x/private.key"}
    extra = {"generated/test.py", "generated/more.csv"}
    paths = sorted(excluded | allowed | blocked | extra)
    cfg.extra_ignore_patterns = ["GENERATED/*", "logs/keep.*"]
    cfg.include_patterns = ["LOGS/keep.csv", "*.key", "*/.env"]
    fetched = set()
    if remote:

        def git(root, cmd, *args, **kwargs):
            if cmd == "clone":
                Path(args[-1]).mkdir()
            elif cmd == "ls-tree":
                return "".join(
                    f"100644 blob {i}\t{name}\0" for i, name in enumerate(paths)
                )
            else:
                assert cmd == "cat-file"
                fetched.add(paths[int(args[-1])])
                return b"example"

        monkeypatch.setattr(source, "git", git)
        job = Job(cfg, "github", "https://github.com/example/project", "mock")
    else:
        for name in paths:
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write(path, "example")
        original = Path.read_bytes

        def tracked(path):
            fetched.add(path.relative_to(project).as_posix())
            return original(path)

        monkeypatch.setattr(Path, "read_bytes", tracked)
        job = Job(cfg, "local", str(project), "mock")
    job.run()
    assert job.status == "completed", job.error
    report = json.loads(read(job.folder / "report.json"))
    assert fetched == set(report["dispatch"]) == allowed
    assert report["file_stats"]["excluded_data_log_files"] == len(excluded)
    assert report["file_stats"]["skipped_by_reason"] == dict(
        data_log=6, extra_ignore=2, sensitive=2
    )
    md = read(job.folder / "report.md")
    for key in (
        "data_log",
        "extra_ignore",
        "specialist_workers",
        "max_concurrent_llm_requests",
        "retry_multiplier",
        "max_retry_num_predict",
        "retry_num_predict_ctx_ratio",
        "truncation_retries",
    ):
        assert key in md


@pytest.mark.parametrize(
    "key,value",
    [
        ("specialist_workers", 4),
        ("max_concurrent_llm_requests", 5),
        ("ignore_data_logs", "true"),
        ("include_patterns", "*"),
        ("extra_ignore_patterns", [1]),
        ("retry_multiplier", 0.9),
        ("max_retry_num_predict", False),
        ("truncation_retries", 3),
        ("retry_num_predict_ctx_ratio", 0),
        ("repeat_penalty", "yes"),
    ],
)
def test_invalid_config(cfg, tmp_path, key, value):
    path = tmp_path / "options.yaml"
    settings = {key: value}
    if (
        key
        in yaml.safe_load(read(Path(source.__file__).with_name("defaults.yaml")))["llm"]
    ):
        settings = {"llm": settings}
    write(path, yaml.safe_dump(settings))
    with pytest.raises(ValueError, match=key):
        config(path)


def test_cli_and_defaults(cfg, project, tmp_path):
    flags = [
        "--include-data-logs",
        "--specialist-workers",
        "--max-concurrent-llm-requests",
    ]
    help_text = cli("--help").stdout
    assert all(flag in help_text for flag in flags)
    write(project / "test.log", "log")
    path = tmp_path / "result.json"
    result = cli(
        "scan",
        str(project),
        "--mode",
        "mock",
        flags[0],
        flags[1],
        "2",
        flags[2],
        "1",
        "--export-json",
        str(path),
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(read(path))
    assert report["schema_version"] == 7 and "test.log" in report["dispatch"]
    assert report["acceleration"]["specialist_workers"] == 2
    assert report["acceleration"]["max_concurrent_llm_requests"] == 1
    options = tmp_path / "options.yaml"
    write(options, "ignore_data_logs: false")
    assert "test.log" in run(config(options), project)["dispatch"]
    assert read(Path("configs/scanner.yaml")) == read(
        Path(source.__file__).with_name("defaults.yaml")
    )


def test_fractional_retry_and_recovery(cfg, project, endpoint, monkeypatch):
    cfg.static_prefilter = False
    cfg.num_predict = 101
    cfg.retry_multiplier = 1.5
    cfg.repeat_penalty = 1.15
    (project / "main.py").rename(project / "readme.md")
    sent = []
    original = httpx.Client.post

    def post(client, url, **kwargs):
        sent.append(kwargs["json"]["options"])
        if len(sent) == 1:
            return httpx.Response(
                200,
                json=dict(response='{"findings":[', done=False),
                request=httpx.Request("POST", cfg.endpoint),
            )
        return original(client, url, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", post)
    report = scan(cfg, project)
    assert [x["num_predict"] for x in sent] == [101, 151, 101]
    assert all(x["repeat_penalty"] == 1.15 for x in sent)
    assert report["inference_stats"]["truncated_after_retry"] == 0
    assert not report["errors"]
