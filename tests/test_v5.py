"""Offline acceptance tests for the accelerated review pipeline."""

import json
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from threading import Barrier, Event, Thread
import httpx
import pytest
from fastapi.testclient import TestClient
from prre import agents
from prre.job import Job
from prre.inference import context_size
from prre.source import config
from prre.web import create_app
from test_scanner import cfg, project, cli, timed, wait
from test_v4 import endpoint, scan


def write(path, text):
    path.write_text(text, encoding="utf-8")


def read(path):
    return path.read_text(encoding="utf-8")


def run(cfg, project, notify=lambda p: None):
    j = Job(cfg, "local", str(project), "mock")
    j.run(notify)
    assert j.status == "completed", j.error
    r = json.loads(read(j.folder / "report.json"))
    assert r["findings"] == j.state()["partial_findings"]
    return r


def db(cfg):
    return cfg.data_root / "cache" / "chunk_cache.sqlite"


def test_full_empty_files_match_v4(cfg, project):
    cfg.scan_profile = "full"
    cfg.cache_enabled = False
    write(project / "a.py", "x = 1")
    write(project / "b.py", "print(x)")
    control = run(cfg, project)

    (project / "empty.py").touch()
    (project / "pkg").mkdir()
    (project / "pkg" / "__init__.py").touch()
    job = Job(cfg, "local", str(project), "mock")
    job.run()
    assert job.status == "completed", job.error
    report = json.loads(read(job.folder / "report.json"))
    # v4 visits all five files, but only the three nonempty files dispatch roles.
    assert report["chunk_stats"] == dict(total=3, succeeded=3, failed=0)
    assert report["agent_stats"] == {
        role: dict(calls=n, succeeded=n, failed=0, candidates=n)
        for role, n in (
            ("security", 3),
            ("quality", 3),
            ("dependency_config", 0),
            ("adjudicator", 6),
        )
    }
    assert len(report["findings"]) == 3
    assert all(f["merged_count"] == 2 for f in report["findings"])
    for field in ("chunk_stats", "agent_stats", "findings", "rejected_findings"):
        assert report[field] == control[field]
    progress = job.state()["progress"]
    assert progress["chunks_total"] == progress["chunks_done"] == 3
    assert progress["files_total"] == progress["files_done"] == 5
    assert not db(cfg).exists()


def test_order(cfg, project):
    cfg.adjudication_mode = "interleaved"
    cfg.specialist_workers = 1
    cfg.static_prefilter = False
    def git(*args):
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Offline",
                "-c",
                "user.email=offline@example.invalid",
                *args,
            ],
            cwd=project,
            check=True,
            encoding="utf-8",
            errors="replace",
            env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"),
        )

    git("init")
    git("add", "main.py")
    git("commit", "-m", "sample")
    cases = {
        "main.py": ("print(123)", "high", "git_hotspot"),
        "danger.py": ("subprocess.run([])", "high", "risk_signal"),
        "a.py": ("print(42)", "normal", "default"),
        "README.md": ("Hello", "low", "docs"),
        "requirements.txt": ("PyYAML", "low", "docs"),
        "__init__.py": ("", "skip", "empty"),
        "lib/__INIT__.PY": ('"""Doc"""\n# comment', "skip", "trivial_init"),
        "comments.py": ("# eval(\n", "skip", "comments_only"),
    }
    (project / "lib").mkdir()
    for name, (body, _, _) in cases.items():
        write(project / name, body)
    for profile in ("fast", "full"):
        cfg.scan_profile = profile
        order = []
        r = run(cfg, project, lambda p: order.append(p["current_file"]))
        assert order[:3] == ["main.py", "danger.py", "a.py"]
        assert r["triage"] == {
            name + "#1": dict(priority=p, reason=reason)
            for name, (body, p, reason) in cases.items()
            if body or profile == "fast"
        }
        assert r["triage_stats"]["chunks_skipped"] == (3 if profile == "fast" else 0)
        assert r["git_hotspots"]["files"][0]["file"] == "main.py"


def test_profiles(cfg, project, endpoint):
    cfg.agent_models["adjudicator"] = cfg.model
    cfg.adjudication_mode = "interleaved"
    cfg.static_prefilter = False
    cfg.specialist_workers = 1
    cfg.cache_enabled = False
    for name, body in (
        ("empty.py", "# hi"),
        ("readme.md", "intro"),
        ("requirements.txt", "package"),
        ("risk.py", "eval(x)"),
    ):
        write(project / name, body)
    for profile in ("fast", "full"):
        cfg.scan_profile = profile
        endpoint.clear()
        r = scan(cfg, project)
        for name, roles in r["dispatch"].items():
            expected = (
                {"empty.py": [], "readme.md": ["security"]}.get(name, roles)
                if profile == "fast"
                else roles
            )
            assert [
                role for role, body in endpoint if json.dumps(name) in body["prompt"]
            ] == expected + ["adjudicator"] * len(expected)
        assert r["triage_stats"]["specialist_calls_saved"] == (
            4 if profile == "fast" else 0
        )
        assert r["timing"]["llm_calls"] == len(endpoint)
        assert {b["model"] for _, b in endpoint} == {cfg.model}
        assert not db(cfg).exists()


def test_cache(cfg, project, monkeypatch):
    cfg.static_prefilter = False
    write(project / "other.py", "example")
    first = run(cfg, project)
    assert first["cache_stats"]["writes"] == 8
    second = run(cfg, project)
    assert first["findings"] == second["findings"]
    assert second["cache_stats"] == dict(
        enabled=True, hits=8, misses=0, writes=0, specialist_hits=4, adjudicator_hits=4
    )
    write(project / "main.py", "different")
    assert run(cfg, project)["cache_stats"]["misses"] == 4
    cfg.agent_models["security"] = "new"
    assert run(cfg, project)["cache_stats"]["misses"] == 2
    monkeypatch.setattr(agents, "JUDGE", agents.JUDGE + "\n")
    assert run(cfg, project)["cache_stats"]["misses"] == 4
    cfg.chunk_overlap_lines += 1
    assert run(cfg, project)["cache_stats"]["misses"] == 8
    with closing(sqlite3.connect(db(cfg))) as connection:
        assert connection.execute("pragma journal_mode").fetchone() == ("wal",)
        for role, sha, result in connection.execute(
            "select agent_role,candidate_sha256,result_json from chunk_cache"
        ):
            assert len(sha) == (64 if role == "adjudicator" else 0)
            assert "different" not in result
    before = db(cfg).stat().st_mtime_ns
    cfg.cache_enabled = False
    assert not run(cfg, project)["cache_stats"]["enabled"]
    assert db(cfg).stat().st_mtime_ns == before


@pytest.mark.parametrize("profile", ["full", "fast"])
@pytest.mark.parametrize("enabled", [True, False])
def test_masking(cfg, project, endpoint, profile, enabled):
    cfg.cache_enabled = enabled
    cfg.scan_profile = profile
    write(project / "credentials.json", "BLOCKED_MARKER")
    write(project / "main.py", "api_key=RAW_MARKER")
    job = Job(cfg, "local", str(project), "ollama")
    job.run()
    assert job.status == "completed"
    outputs = repr(
        [
            endpoint,
            job.state(),
            read(job.folder / "report.json"),
            read(job.folder / "report.md"),
            db(cfg).read_bytes() if enabled else None,
        ]
    )
    assert "[REDACTED]" in outputs
    for marker in ("BLOCKED_MARKER", "RAW_MARKER", "expert_marker", "judge_marker"):
        assert marker not in outputs
    if enabled:
        endpoint.clear()
        assert scan(cfg, project)["cache_stats"]["hits"] == 4
        assert not endpoint


@pytest.mark.parametrize("directory", [True, False])
def test_cache_link(cfg, project, directory):
    link = db(cfg).parent if directory else db(cfg)
    link.parent.mkdir(parents=True)
    try:
        link.symlink_to(
            project if directory else project / "main.py", target_is_directory=directory
        )
    except OSError as e:
        if isinstance(e, PermissionError) or getattr(e, "winerror", None) == 1314:
            pytest.skip("Symlinks unavailable")
        raise
    j = Job(cfg, "local", str(project), "mock")
    j.run()
    assert j.status == "failed" and "符號連結" in j.error
    cfg.cache_enabled = False
    assert run(cfg, project)["cache_stats"]["hits"] == 0


def test_inference(cfg, project, endpoint, monkeypatch):
    cfg.specialist_workers = 1
    write(project / "file.md", "a" * 1800)
    write(project / "big.py", "b" * 4000)
    cfg.scan_profile = "full"
    cfg.model_tiering = True
    original = httpx.Client.post
    attempts = []

    def post(client, url, **kwargs):
        if kwargs["json"].get("keep_alive") == 0:
            return original(client, url, **kwargs)
        attempts.append(kwargs["json"])
        if len(attempts) == 1:
            return httpx.Response(
                200,
                json=dict(response='{"findings":[', done_reason="length"),
                request=httpx.Request("POST", cfg.endpoint),
            )
        return original(client, url, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", post)
    r = scan(cfg, project)
    assert r["inference_stats"]["truncated_retries"] == 1
    assert r["inference_stats"]["models_used"][cfg.light_model] == 1
    assert attempts[0]["prompt"] == attempts[1]["prompt"]
    assert attempts[1]["options"]["num_predict"] == min(
        2048, attempts[1]["options"]["num_ctx"] // 2
    )
    prefixes = set()
    for i, b in enumerate(attempts):
        assert b["format"] == "json"
        if i != 1:
            assert b["options"]["num_predict"] == (512 if b["prompt"].startswith("role=quality") else 1024)
        prompt = b["prompt"]
        need = len(prompt) + 1280
        assert b["options"]["num_ctx"] == next(
            x for x in (2048, 4096, 8192) if x >= need
        )
        assert (b["model"] == cfg.light_model) == (
            prompt.startswith("role=quality") and '"file.md"' in prompt
        )
        if prompt.startswith("role=security"):
            prefixes.add(prompt.split('\n"')[0])
    assert len(prefixes) == 1
    cfg.num_ctx = 16384
    assert context_size(cfg, "x" * 9000) == 16384
    cfg.num_ctx = 3000
    assert context_size(cfg, "x" * 4096) == 3000
    cfg.dynamic_num_ctx = False
    assert context_size(cfg, "x") == 3000


def test_parallel_failure(cfg, project, endpoint):
    cfg.static_prefilter = False
    cfg.max_workers = 2
    write(project / "fail.py", "FAIL_CASE")
    r = scan(cfg, project)
    assert r["chunk_stats"]["failed"] == 1 and len(r["errors"]) == 2
    assert r["cache_stats"]["writes"] == 5
    endpoint.clear()
    assert scan(cfg, project)["cache_stats"]["hits"] == 5
    assert len(endpoint) == 4


def test_parallel_cancel(cfg, project, endpoint, monkeypatch):
    cfg.static_prefilter = False
    cfg.specialist_workers = 1
    cfg.max_workers = 2
    for i in range(4):
        write(project / f"{i}.py", str(i))
    arrived = Barrier(3, timeout=5)
    release = Event()
    original = httpx.Client.post

    def pause(client, url, **kwargs):
        arrived.wait()
        assert release.wait(5)
        return original(client, url, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", pause)
    job = Job(cfg, "local", str(project), "ollama")
    thread = Thread(target=job.run)
    thread.start()
    try:
        arrived.wait()
        job.cancel()
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive() and len(endpoint) == 2
    assert job.status == "cancelled" and not job.folder.exists()


@pytest.mark.parametrize("profile", ["fast", "full"])
def test_rq3(cfg, tmp_path, profile):
    out = tmp_path / "out.json"
    md = tmp_path / "out.md"
    reports = []
    for workers in (1, 2):
        result = cli(
            "scan",
            '"sample"',
            "--mode",
            "mock",
            "--workers",
            str(workers),
            "--scan-profile",
            profile,
            "--no-cache",
            "--export-json",
            out,
            "--export-md",
            md,
        )
        assert result.returncode == 0, result.stderr
        r = json.loads(read(out))
        reports.append(r)
        assert r["scan_profile"] == profile and r["schema_version"] == 7
        assert r["acceleration"]["max_workers"] == workers
        assert r["timing"]["llm_calls"] == 0
        assert r["finding_counts"]["findings"] == len(r["findings"])
        assert not any(r["cache_stats"].values())
        assert "加速與效能統計" in read(md)
        for field in (
            "scan_profile",
            "acceleration",
            "timing",
            "triage_stats",
            "cache_stats",
            "inference_stats",
            "finding_counts",
        ):
            assert field in r and field in read(md)
    for key in ("findings", "rejected_findings", "triage_stats"):
        assert reports[0][key] == reports[1][key]
    assert not db(cfg).exists()
    with TestClient(create_app(cfg, "mock")) as client:
        params = dict(
            target="sample",
            source_type="local",
            cache=False,
            scan_profile=profile,
            max_workers=2,
        )
        created = timed(client, "/api/scans", 202, json=params).json()
        assert created["scan_profile"] == profile and created["cache"] is False
        url = "/api/scans/" + created["job_id"]
        state = wait(client, url)
        web = timed(client, url + "/report").json()
        assert state["partial_findings"] == web["findings"]
        assert timed(client, url + "/export?format=json").json() == web
        assert "加速與效能統計" in timed(client, url + "/export?format=md").text
        for key in ("started_at", "finished_at", "timing", "job_id", "concurrency_stats"):
            del r[key], web[key]
        assert r == web


@pytest.mark.parametrize("cancel", [False, True])
def test_live_mock(cfg, project, monkeypatch, cancel):
    cfg.adjudication_mode = "interleaved"
    cfg.static_prefilter = False
    cfg.specialist_workers = 1
    write(project / "a.py", "password=PRIVATE_MARKER")
    paused = Event()
    release = Event()
    original = agents.mock

    def pause(role, text, candidate):
        if text == "print(123)":
            paused.set()
            assert release.wait(5)
        return original(role, text, candidate)

    monkeypatch.setattr(agents, "mock", pause)
    with TestClient(create_app(cfg, "mock")) as client:
        body = dict(target=str(project), source_type="local")
        url = (
            "/api/scans/" + timed(client, "/api/scans", 202, json=body).json()["job_id"]
        )
        try:
            assert paused.wait(5)
            state = timed(client, url).json()
            assert state["status"] == "scanning" and state["scan_profile"] == "fast"
            assert state["partial_findings"] and "PRIVATE_MARKER" not in repr(state)
            assert "[REDACTED]" in repr(state)
            p = state["progress"]
            assert p["chunks_done"] == 1 and p["chunks_total"] == 2
            assert (
                p["cache_misses"] == 5 and p["cache_hits"] == p["triage_skipped"] == 0
            )
            assert all(p[k] >= 0 for k in ("eta_ms", "elapsed_ms", "chunks_per_minute"))
            if cancel:
                assert timed(client, url + "/cancel").json()["status"] == "cancelled"
        finally:
            release.set()
        wait(client, url, "cancelled" if cancel else "completed")
        if cancel:
            timed(client, url + "/report", 409)
            assert not (cfg.data_root / "scans" / url.split("/")[-1]).exists()


def test_settings(cfg, tmp_path):
    assert cfg.scan_profile == "fast" and cfg.cache_enabled and cfg.max_workers == 1
    path = tmp_path / "options.yaml"
    write(
        path,
        "scan_profile: full\ncache: {enabled: false}\nmax_workers: 3\ntiering: {enabled: true}",
    )
    settings = config(path)
    assert (
        settings.scan_profile == "full"
        and not settings.cache_enabled
        and settings.max_workers == 3
    )
    assert settings.model_tiering and settings.light_model == "qwen2.5:3b"
    assert config(path, scan_profile="fast").scan_profile == "fast"
    with TestClient(create_app(settings, "mock")) as client:
        for bad in (
            dict(scan_profile="bad"),
            dict(cache=1),
            dict(max_workers=True),
            dict(max_workers=5),
            dict(workers=0),
        ):
            assert timed(
                client,
                "/api/scans",
                400,
                json=dict(target="sample", source_type="local", **bad),
            ).json()["error"]
    for bad in (
        "max_workers: 0",
        "scan_profile: wrong",
        "llm: {num_predict: -1}",
        "cache: {enabled: 1}",
    ):
        write(path, bad)
        with pytest.raises(ValueError):
            config(path)
    for flag, value in (
        ("--workers", "0"),
        ("--workers", "5"),
        ("--scan-profile", "other"),
    ):
        assert cli("scan", "sample", "--mode", "mock", flag, value).returncode != 0


def test_cli_cache(cfg, tmp_path):
    out = tmp_path / "sample.json"
    for warm in (False, True):
        assert (
            cli("scan", "sample", "--mode", "mock", "--export-json", out).returncode
            == 0
        )
        stats = json.loads(read(out))["cache_stats"]
        assert bool(stats["hits"]) == warm and bool(stats["misses"]) != warm


def test_ui_and_docs():
    static = Path("src/prre/static")
    ui = read(static / "app.js") + read(static / "index.html")
    for value in (
        'value="fast">加速',
        'value="full">全量',
        "停用快取",
        "scan_profile",
        "partial_findings",
        "掃描中，以下為目前已完成結果",
        "cache_hits",
        "cache_misses",
        "triage_skipped",
        "elapsed_ms",
        "eta_ms",
    ):
        assert value in ui
    docs = read(Path("README.md"))
    for word in (
        "--scan-profile fast --no-cache",
        "--scan-profile full --no-cache",
        "chunk_cache.sqlite",
        "OLLAMA_NUM_PARALLEL",
        "tiering.enabled",
        "dynamic_num_ctx",
        "RQ3",
    ):
        assert word in docs
