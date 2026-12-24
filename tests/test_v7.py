"""Offline v7 acceptance tests."""

import json
import random
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event, Lock

import httpx
import pytest
from fastapi.testclient import TestClient

from prre import agents
from prre.job import Job
from prre.report import markdown
from prre.source import config
from prre.web import create_app
from test_scanner import cfg, cli, project, timed, wait
from test_v4 import endpoint, scan
from test_v5 import read, run, write


@pytest.mark.parametrize("limit", [1, 2, 3, 4])
def test_pipeline(cfg, project, endpoint, monkeypatch, limit):
    cfg.scan_profile = "full"
    cfg.max_concurrent_llm_requests = limit
    cfg.agent_models["adjudicator"] = cfg.model
    cfg.adjudicator_workers = limit
    for i in range(4):
        write(project / f"{i}.py", str(i))
    events = []
    lock = Lock()
    active = peak = 0
    original = httpx.Client.post

    def post(client, url, **kwargs):
        nonlocal active, peak
        prompt = kwargs["json"]["prompt"].splitlines()
        role = prompt[0].split("=")[1]
        name = json.loads(prompt[-2])
        with lock:
            events.append((name, role, "start"))
            active += 1
            peak = max(peak, active)
        try:
            time.sleep(0.2 if (name, role) == ("0.py", "quality") else 0.02)
            return original(client, url, **kwargs)
        finally:
            with lock:
                active -= 1
                events.append((name, role, "end"))

    monkeypatch.setattr(httpx.Client, "post", post)
    report = scan(cfg, project)
    assert (
        peak
        == min(3, limit)
        == report["concurrency_stats"]["peak_inflight_llm_requests"]
    )
    for name in report["dispatch"]:
        trace = [(role, action) for f, role, action in events if f == name]
        assert sorted(trace[:4]) == sorted(
            (r, a) for r in ("quality", "security") for a in ("start", "end")
        )
        assert trace[4:] == [("adjudicator", "start"), ("adjudicator", "end")] * 2
    if limit >= 3:
        assert events.index(("1.py", "security", "start")) < events.index(
            ("0.py", "quality", "end")
        )
        assert events.index(("1.py", "adjudicator", "start")) < events.index(
            ("0.py", "quality", "end")
        )


def test_determinism_and_cache(cfg, project, monkeypatch):
    cfg.scan_profile = "full"
    cfg.cache_enabled = False
    original = agents.mock
    for i in range(5):
        write(project / f"{i}.txt", str(i))

    def delayed(role, text, candidate):
        time.sleep(random.uniform(0, 0.005))
        if not cfg.cache_enabled and role == "quality" and text in ("1", "2"):
            raise ValueError()
        return original(role, text, candidate)

    monkeypatch.setattr(agents, "mock", delayed)
    snapshots = set()
    for workers in (1, 4):
        for specialists in (1, 3):
            cfg.max_workers, cfg.specialist_workers = workers, specialists
            for _ in range(2):
                r = run(cfg, project)
                assert [e["file"] for e in r["errors"]] == ["1.txt", "2.txt"]
                assert [x["id"] for x in r["rejected_findings"]] == [
                    f"R{i}" for i in range(1, 6)
                ]
                for field in ("job_id", "started_at", "finished_at"):
                    r[field] = ""
                r["timing"] = r["acceleration"] = {}
                for key in ("peak_active_steps", "peak_inflight_llm_requests"):
                    del r["concurrency_stats"][key]
                snapshots.add((json.dumps(r).encode(), markdown(r).encode()))
    assert len(snapshots) == 1
    cfg.cache_enabled = True
    with ThreadPoolExecutor(3) as pool:
        reports = list(pool.map(lambda _: run(cfg, project), range(3)))
    warm = run(cfg, project)
    assert warm["cache_stats"]["hits"] == 34 and not warm["cache_stats"]["misses"]
    for r in reports:
        for field in ("findings", "rejected_findings", "errors", "agent_stats"):
            assert r[field] == warm[field]


def test_cancel_progress(cfg, project, monkeypatch):
    entered, release = Event(), Event()
    calls = []
    original = agents.mock

    def block(*args):
        calls.append(args)
        if len(calls) == 3:
            entered.set()
        assert release.wait(5)
        return original(*args)

    monkeypatch.setattr(agents, "mock", block)
    for i in range(4):
        write(project / f"{i}.py", str(i))
    with TestClient(create_app(cfg, "mock")) as client:
        body = dict(target=str(project), source_type="local", static_prefilter=False)
        url = (
            "/api/scans/" + timed(client, "/api/scans", 202, json=body).json()["job_id"]
        )
        try:
            assert entered.wait(5)
            p = timed(client, url).json()["progress"]
            assert (
                p["active_workers"]
                == p["max_concurrent_llm_requests"]
                == len(p["active_agents"])
                == 3
            )
            assert len(set(p["active_files"])) == 2
            timed(client, url + "/cancel")
        finally:
            release.set()
        assert wait(client, url, "cancelled")["progress"]["active_workers"] == 0
    assert len(calls) == 3


@pytest.mark.parametrize(
    "case,expected,count",
    [
        ("recover", None, 2),
        (500, "ollama_http_error", 2),
        (400, "ollama_http_error", 1),
        ("invalid", "invalid_json_after_retry", 2),
        ("structure", "invalid_json_after_retry", 2),
        ("length", "truncated_after_retry", 4),
        ("timeout", "timeout", 2),
    ],
)
def test_errors(cfg, project, endpoint, monkeypatch, case, expected, count):
    cfg.scan_profile = "full"
    cfg.http_retry_backoff_seconds = 0
    sent = []
    original = httpx.Client.post

    def post(client, url, **kwargs):
        body = kwargs["json"]
        if not body["prompt"].startswith("role=quality"):
            assert "120 字" not in body["prompt"]
            return original(client, url, **kwargs)
        assert all(
            token in body["prompt"]
            for token in ("3 筆", "120 字", "只輸出 JSON", "禁止重複")
        )
        sent.append(body["options"]["num_predict"])
        if case == "timeout":
            raise httpx.ReadTimeout("timeout")
        if case == "recover" and len(sent) > 1:
            return original(client, url, **kwargs)
        raw = {"invalid": "not JSON", "structure": "{}", "length": '{"findings":['}
        status = 200 if case in raw else 500 if case == "recover" else case
        return httpx.Response(
            status,
            json=dict(response=raw.get(case, "")),
            request=httpx.Request("POST", cfg.endpoint),
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    r = scan(cfg, project)
    assert sent == [512] + [1024] * (count - 1)
    assert [e["reason"] for e in r["errors"]] == ([expected] if expected else [])
    assert r["findings"] and r["agent_stats"]["security"]["succeeded"] == 1
    for role, stats in r["agent_stats"].items():
        assert sum(r["errors_by_role"][role].values()) == stats["failed"]


def test_quality_cache(cfg, project, monkeypatch):
    cfg.dedup_enabled = False
    cfg.scan_profile = "full"
    write(project / "main.py", "a\nb\nc")
    original = agents.mock

    def many(role, text, candidate):
        result = original(role, text, candidate)
        if role == "quality":
            result["findings"] = [
                dict(
                    result["findings"][0],
                    title=title,
                    severity=level,
                    start_line=line,
                    end_line=line,
                )
                for title, level, line in [
                    ("Z", "info", 1),
                    ("D", "high", 2),
                    ("C", "high", 2),
                    ("B", "high", 1),
                    ("A", "critical", 3),
                ]
            ]
        return result

    monkeypatch.setattr(agents, "mock", many)
    for cold in (True, False):
        r = run(cfg, project)
        assert sorted(
            f["title"] for f in r["findings"] if f["category"] == "quality"
        ) == list("ABC")
        assert r["cache_stats"]["hits"] == (0 if cold else 6)


def git(root, *args):
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=Offline",
            "-c",
            "user.email=test@example.invalid",
            *args,
        ],
        cwd=root,
        capture_output=True,
        check=True,
        encoding="utf-8",
        errors="replace",
    ).stdout.strip()


def test_diff(cfg, project, monkeypatch):
    cfg.scan_scope = "diff"
    git(project, "init", "-b", "main")
    for name in ("old.py", "gone.py", "edit.py", "same.py"):
        write(project / name, name)
    write(project / ".gitignore", "ignore.py\n")
    git(project, "add", ".")
    git(project, "commit", "-m", "base")
    base = git(project, "rev-parse", "HEAD")
    git(project, "branch", "base")
    write(project / "prior.py", "earlier")
    git(project, "add", ".")
    git(project, "commit", "-m", "second")
    empty = cli("scan", project, "--diff")
    assert empty.returncode == 0 and "沒有變更檔案" in empty.stdout
    job = Job(cfg, "local", str(project), "mock")
    job.run()
    assert job.status == "completed" and job.p["files_total"] == 0
    assert json.loads(read(job.folder / "report.json"))["diff_files"] == 0
    assert cli("scan", project, "--diff", "bad-ref").returncode
    git(project, "mv", "old.py", "新 name.py")
    (project / "gone.py").unlink()
    write(project / "edit.py", "staged")
    git(project, "add", "edit.py")
    write(project / "main.py", "current")
    write(project / ".env", "hidden")
    write(project / "ignore.py", "ignored")
    sub = project / "sub"
    sub.mkdir()
    write(sub / "new.py", "new")
    cfg.include_patterns = ["*"]
    original = Path.read_bytes

    def guard(path):
        assert path.name not in (".env", "same.py", "ignore.py")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", guard)
    expected = {"edit.py", "main.py", "新 name.py", "sub/new.py"}
    r = run(cfg, project)
    assert set(r["dispatch"]) == expected
    assert r["diff_files"] == 5 and r["scan_scope"] == "diff"
    assert r["skipped"] == [dict(path=".env", reason="sensitive")]
    assert any(f["evidence"] == "current" for f in r["findings"])
    assert set(run(cfg, sub)["dispatch"]) == {"new.py"}
    for ref in ("base", "HEAD~1"):
        cfg.diff_base = ref
        r = run(cfg, project)
        assert r["diff_base"] == base and set(r["dispatch"]) == expected | {"prior.py"}
    assert cli("scan", project, "--mode", "mock", "--diff", "main").returncode == 0
    with TestClient(create_app(config(), "mock")) as client:
        body = dict(target=str(project), source_type="local", scan_scope="diff")
        timed(client, "/api/scans", 400, json=dict(body, diff_base="bad-ref"))
        req = timed(client, "/api/scans", 202, json=body)
        url = "/api/scans/" + req.json()["job_id"]
        assert wait(client, url)["progress"]["active_workers"] == 0
        assert timed(client, url + "/report").json()["diff_files"] == 5
        monkeypatch.setenv("PATH", "")
        assert timed(client, "/api/scans", 400, json=body).json()["error"]


def test_invalid(cfg, project, tmp_path):
    assert "--diff" in cli("scan", "--help").stdout
    assert cli("scan", project, "--diff").returncode
    with TestClient(create_app(cfg, "mock")) as client:
        body = dict(target=str(project), source_type="local")
        for overrides in (
            dict(scan_scope="diff"),
            dict(scan_scope="wrong"),
            dict(diff_base=1),
            dict(
                scan_scope="diff",
                target="https://github.com/example/demo",
                source_type="github",
            ),
            dict(exclude_noncore=1),
            dict(exclude_tests=None),
            dict(static_prefilter="yes"),
        ):
            assert timed(
                client, "/api/scans", 400, json=dict(body, **overrides)
            ).json()["error"]
    for field, value in (
        ("quality_num_predict", 0),
        ("max_findings_per_chunk", False),
        ("http_retry_backoff_seconds", -1),
        ("prefilter_min_code_lines", 1.5),
        ("static_prefilter", 1),
        ("exclude_tests", "true"),
        ("exclude_noncore", 0),
        ("specialist_workers", 4),
        ("max_concurrent_llm_requests", 5),
    ):
        path = tmp_path / "bad.yaml"
        write(path, json.dumps({field: value}))
        with pytest.raises(ValueError):
            config(path)
        assert cli("scan", project, "--mode", "mock", "--config", path).returncode
    assert not (cfg.data_root / "scans").exists()


def test_prefilter(cfg, project):
    git(project, "init")
    git(project, "add", "main.py")
    git(project, "commit", "-m", "hot")
    for name, body in {
        "imports.py": "import a\n# comment\nfrom a import b\nimport c",
        "inc.h": "#include <a>\n#include <b>\n#include <c>",
        "includes.php": "include 'a';\ninclude 'b';\ninclude 'c';",
        "use.rs": "use a;\nuse b;\nuse c;",
        "short.py": "a=1\n# empty\nb=2",
        "auto.py": "# @GENERATED\na=1\nb=2\nc=3",
        "generated.py": "# auto-generated\nx=1",
        "generated.js": "// Do Not Edit\nx=1",
        "risk.py": "# @generated\neval(x)",
        "query.py": "select x + y",
        "masked.py": "password=example",
        "a.yaml": "# @generated\na: b",
        "requirements.txt": "package",
        "comments.py": "# comment",
    }.items():
        write(project / name, body)
    r = run(cfg, project)
    stats = r["prefilter_stats"]
    assert stats["enabled"] and stats["skipped_chunks"] == len(stats["skipped"]) == 8
    assert stats["skip_reasons"] == dict(
        imports_only=4, generated=3, too_few_code_lines=1
    )
    assert r["triage_stats"]["skip_reasons"] == dict(comments_only=2)
    assert {f["file"] for f in r["findings"]} == {
        "main.py",
        "query.py",
        "risk.py",
        "masked.py",
        "a.yaml",
        "requirements.txt",
    }
    assert r["agent_stats"]["security"]["calls"] == 6
    cfg.scan_profile = "full"
    assert not run(cfg, project)["prefilter_stats"]["enabled"]


def test_exclusions_and_overrides(cfg, project, tmp_path, monkeypatch):
    noncore = {
        "migrations/a.py",
        "x/alembic/versions/a.py",
        "static/a",
        "assets/a",
        "public/a",
        "icon.svg",
    }
    tests = {"test/a", "tests/b", "test_a.py", "b_test.py", "c.spec.ts", "d.test.js"}
    for name in (
        noncore | tests | {"public/.env", "a.min.js", "b.min.css", "a.map", "a.lock"}
    ):
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write(path, "sample")
    assert cfg.exclude_tests
    cfg.exclude_tests = False
    assert tests <= run(cfg, project)["dispatch"].keys()
    cfg.exclude_tests = True
    original = Path.read_bytes

    def guard(path):
        assert path.relative_to(project).as_posix() not in noncore | tests | {
            "public/.env"
        }
        return original(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", guard)
        r = run(cfg, project)
    assert (
        r["file_stats"]["excluded_by_reason"]
        == r["file_stats"]["skipped_by_reason"]
        == dict(sensitive=1, noncore=6, test_file=6)
    )
    assert r["schema_version"] == 7 and r["diff_base"] is r["diff_files"] is None
    assert set(r["dispatch"]) == {"main.py", "a.min.js", "b.min.css", "a.map", "a.lock"}
    for field in (
        "excluded_by_reason",
        "prefilter_stats",
        "scan_scope",
        "diff_base",
        "diff_files",
        "errors_by_role",
        "concurrency_stats",
    ):
        assert field in markdown(r)
    cfg.include_patterns = ["*"]
    assert run(cfg, project)["skipped"] == [
        dict(path="public/.env", reason="sensitive")
    ]
    out = tmp_path / "report.json"
    for profile, flag, enabled in (
        ("full", "--prefilter", True),
        ("fast", "--no-prefilter", False),
    ):
        result = cli(
            "scan",
            project,
            "--mode",
            "mock",
            "--scan-profile",
            profile,
            flag,
            "--include-noncore",
            "--exclude-tests",
            "--export-json",
            out,
        )
        assert result.returncode == 0
        r = json.loads(read(out))
        assert r["prefilter_stats"]["enabled"] is enabled
        assert noncore <= r["dispatch"].keys() and tests.isdisjoint(r["dispatch"])
    with TestClient(create_app(config(), "mock")) as client:
        body = dict(
            target=str(project),
            source_type="local",
            exclude_tests=True,
            exclude_noncore=False,
            static_prefilter=False,
        )
        url = (
            "/api/scans/" + timed(client, "/api/scans", 202, json=body).json()["job_id"]
        )
        wait(client, url)
        api = timed(client, url + "/report").json()
        assert (
            api["dispatch"] == r["dispatch"] and not api["prefilter_stats"]["enabled"]
        )


@pytest.mark.parametrize("statuses", [(500, 200, 200, 200), (200, 500, 200, 500)])
def test_mixed_retry_budget(cfg, project, endpoint, monkeypatch, statuses):
    cfg.scan_profile = "full"
    cfg.num_predict = 64
    cfg.quality_num_predict = 300
    cfg.http_retry_backoff_seconds = 0.01
    cfg.max_concurrent_llm_requests = 1
    original = httpx.Client.post
    sent = []

    def post(client, url, **kwargs):
        body = kwargs["json"]
        if not body["prompt"].startswith("role=quality"):
            return original(client, url, **kwargs)
        status = statuses[len(sent)]
        sent.append((time.monotonic(), body["options"]["num_predict"]))
        return httpx.Response(
            status,
            json=dict(response='{"findings":[', done_reason="length"),
            request=httpx.Request("POST", cfg.endpoint),
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    report = scan(cfg, project)
    assert [size for _, size in sent] == [128] * 4
    first = statuses.index(500)
    assert sent[first + 1][0] - sent[first][0] >= cfg.http_retry_backoff_seconds
    assert report["concurrency_stats"]["peak_inflight_llm_requests"] == 1
    assert report["errors_by_role"]["quality"] == {
        ("ollama_http_error" if statuses[-1] == 500 else "truncated_after_retry"): 1
    }


def test_failed_specialist_precedes_judgment(cfg, project, monkeypatch):
    cfg.adjudication_mode = "interleaved"
    cfg.scan_profile = "full"
    cfg.chunk_retries = 0
    original = agents.mock
    events = []
    write(project / "other.py", "other")
    judged = Event()

    def mock(role, text, candidate):
        if text == "other" and role == "quality":
            assert judged.wait(5)
        if text == "print(123)":
            if role == "quality":
                events.append("failed")
                raise ValueError()
            if role == "adjudicator":
                events.append("judged")
                judged.set()
            else:
                events.append("success")
        return original(role, text, candidate)

    monkeypatch.setattr(agents, "mock", mock)
    report = run(cfg, project)
    assert sorted(events[:2]) == ["failed", "success"] and events[2:] == ["judged"]
    assert report["agent_stats"]["adjudicator"]["succeeded"] == 3
    assert report["chunk_stats"]["failed"] == 1


def test_full_prefilter_includes_and_comments(cfg, project, endpoint, tmp_path):
    (project / "main.py").rename(project / "comments.py")
    write(project / "comments.py", "# note\n# another note")
    write(project / "inc.h", '#include <stdio.h>\n#include "local.h"')
    write(project / "c2.js", "// note\n/* more\n notes */")
    write(project / "blank.py", "  \n\n")
    expected = {
        "inc.h": "imports_only",
        "comments.py": "too_few_code_lines",
        "c2.js": "too_few_code_lines",
        "blank.py": "too_few_code_lines",
    }
    out = tmp_path / "full.json"
    result = cli(
        "scan", project, "--scan-profile", "full", "--prefilter",
        "--mode", "mock", "--export-json", out,
    )
    assert result.returncode == 0, result.stderr
    cfg.scan_profile = "full"
    cfg.static_prefilter = True
    for report in (json.loads(read(out)), scan(cfg, project)):
        stats = report["prefilter_stats"]
        assert {row["file"]: row["reason"] for row in stats["skipped"]} == expected
        assert stats["skipped_chunks"] == 4
        assert all(role["calls"] == 0 for role in report["agent_stats"].values())
        assert report["timing"]["llm_calls"] == 0
    assert endpoint == []
