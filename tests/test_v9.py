"""Offline regression coverage for the two-phase scanner."""

import json
import sys
import time
from pathlib import Path
from threading import Lock

import httpx
import pytest
from fastapi.testclient import TestClient

from prre import agents
from prre.__main__ import main
from prre.job import Job
from prre.report import deduplicate
from prre.source import config, ROLES
from prre.web import create_app
from test_scanner import cfg, cli, project, submit, wait
from test_v4 import endpoint, scan
from test_v5 import run, read, write


def test_defaults_and_overrides(cfg, project, tmp_path, monkeypatch):
    assert cfg.model == "qwen2.5-coder:7b"
    assert [cfg.agent_models[r] for r in ROLES] == [cfg.model] * 3 + [
        "cascade-3:iq4_nl"
    ]
    assert cfg.adjudication_mode == "auto"
    assert cfg.adjudication_mode_effective == "two_phase"
    same = ["adjudicator=" + cfg.model]
    assert config(agent_models=same).adjudication_mode_effective == "interleaved"
    path = tmp_path / "config.yaml"
    write(path, "tiering: {enabled: true}\nagents: {adjudicator: {model: judge}}")
    assert config(path, agent_models=same).adjudication_mode_effective == "two_phase"
    assert config(path).agent_models["adjudicator"] == "judge"
    monkeypatch.setenv("PRRE_AGENT_MODEL_ADJUDICATOR", "env")
    monkeypatch.setenv("PRRE_ADJUDICATOR_KEEP_ALIVE", "0")
    assert config(path).agent_models["adjudicator"] == "env"
    assert config(path).adjudicator_keep_alive == "0"
    assert config(path, agent_models=same).agent_models["adjudicator"] == cfg.model
    for mode in ("interleaved", "two_phase"):
        assert config(adjudication_mode=mode).adjudication_mode_effective == mode
    assert set(run(cfg, project)["agent_models"].values()) == {"mock"}


def test_barrier(cfg, project, endpoint, monkeypatch):
    cfg.scan_profile = "full"
    cfg.adjudicator_workers = 2
    cfg.adjudicator_keep_alive = "5m"
    cfg.adjudicator_num_ctx = 4096
    cfg.adjudicator_num_predict = 320
    cfg.chunk_timeout_seconds = 17
    cfg.cache_enabled = False
    for i in range(4):
        write(project / f"{i}.py", str(i))
    events = []
    lock = Lock()
    active = peak = 0
    post = httpx.Client.post

    def record(client, url, **kwargs):
        nonlocal active, peak
        body = kwargs["json"]
        if not body["prompt"]:
            events.append(("unload", body))
            raise httpx.ReadTimeout("unload")
        judge = body["prompt"].startswith("role=adjudicator")
        with lock:
            events.append(("start", judge))
            active += judge
            peak = max(peak, active)
        try:
            time.sleep(0.01)
            response = post(client, url, **kwargs)
            timeout = response.request.extensions["timeout"]["read"]
            if judge:
                assert timeout == 300 and body["keep_alive"] == "5m"
                assert body["options"]["num_ctx"] == 4096
                assert body["options"]["num_predict"] == 320
            else:
                assert timeout == 17 and "keep_alive" not in body
            return response
        finally:
            with lock:
                active -= judge
                events.append(("end", judge))

    monkeypatch.setattr(httpx.Client, "post", record)
    report = scan(cfg, project)
    assert not report["errors"] and peak == 2
    assert events[20] == (
        "unload",
        dict(model=cfg.model, prompt="", stream=False, keep_alive=0),
    )
    assert events[:20].count(("end", False)) == 10
    assert events[21] == ("start", True)
    events.clear()
    cfg.agent_models["adjudicator"] = cfg.model
    cfg.specialist_workers = 1
    assert (
        scan(cfg, project)["acceleration"]["adjudication_mode_effective"]
        == "interleaved"
    )
    assert events.index(("start", True)) < len(events) - 1 - events[::-1].index(
        ("end", False)
    )


def test_order_and_progress(cfg, project, monkeypatch):
    cfg.cache_enabled = False
    cfg.scan_profile = "full"
    for i in range(3):
        write(project / f"{i}.md", str(i))
    mock = agents.mock
    stages = []
    check = Job.check

    def observe(job, status=None):
        check(job, status)
        with job.lock:
            stage = job.p["stage"]
            if stage in ("specialists", "adjudication", "summarizing"):
                if not stages or stages[-1] != stage:
                    stages.append(stage)

    def delayed(role, text, candidate):
        time.sleep(
            0.005 if (text == "1") == (cfg.adjudication_mode == "two_phase") else 0
        )
        if text == "2" and role == "quality":
            raise ValueError()
        return mock(role, text, candidate)

    monkeypatch.setattr(Job, "check", observe)
    monkeypatch.setattr(agents, "mock", delayed)
    cfg.adjudication_mode = "interleaved"
    a = run(cfg, project)
    stages.clear()
    cfg.adjudication_mode = "two_phase"
    with TestClient(create_app(cfg)) as client:
        url = submit(client, project)
        progress = wait(client, url)["progress"]
        b = client.get(url + "/report").json()
    stages.append(progress["stage"])
    assert stages == [
        "specialists",
        "adjudication",
        "summarizing",
        "completed",
    ]
    assert progress["adjudication_mode_effective"] == "two_phase"
    with TestClient(create_app(cfg)) as client:
        restored = client.get(url).json()["progress"]
    for phase in ("specialists", "adjudication"):
        for p in (progress, restored):
            assert p[phase + "_steps_done"] == p[phase + "_steps_total"] > 0
            assert p[phase + "_steps_done"] == progress[phase + "_steps_done"]
    for key in (
        "findings",
        "rejected_findings",
        "errors",
        "agent_stats",
        "adjudication_summary",
        "dedup_stats",
        "finding_counts",
    ):
        assert a[key] == b[key]


def test_exclusions(cfg, project, tmp_path, monkeypatch):
    files = {
        "TEST_x.PY",
        "x_test.py",
        "Test_a.js",
        "a_test.js",
        "test_b.ts",
        "b_test.ts",
        "test_c.jsx",
        "test_d.tsx",
        "x.spec.js",
        "y.TEST.ts",
        "nested/__TESTS__/x.js",
        "tests/file.py",
        "TEST/z.ts",
    }
    for name in files | {"tests/.env"}:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write(path, "example")
    original = Path.open

    def guard(path, *args, **kwargs):
        if path.is_relative_to(project):
            assert path.name == "main.py"
        return original(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", guard)
        r = run(cfg, project)
    assert {x["path"] for x in r["skipped"] if x["reason"] == "test_file"} == files
    cfg.include_patterns = ["*"]
    assert set(run(cfg, project)["dispatch"]) == files | {"main.py"}
    out = tmp_path / "out.json"
    args = ("scan", str(project), "--mode", "mock", "--include-tests")
    assert cli(*args, "--exclude-tests").returncode
    assert not cli(*args, "--no-dedup", "--export-json", str(out)).returncode
    r = json.loads(read(out))
    assert set(r["dispatch"]) == files | {"main.py"}
    assert not r["dedup_stats"]["enabled"]
    assert files <= run(config(exclude_tests=False), project)["dispatch"].keys()


@pytest.mark.parametrize(
    "original,verdict,level,expected",
    [
        ("high", "downgraded", "low", "low"),
        ("high", "downgraded", "high", "medium"),
        ("high", "downgraded", "critical", "medium"),
        ("info", "downgraded", "info", "info"),
        ("high", "confirmed", "low", "low"),
        ("high", "confirmed", "critical", "high"),
    ],
)
def test_normalize(cfg, project, monkeypatch, original, verdict, level, expected):
    cfg.scan_profile = "full"
    cfg.dedup_enabled = False
    mock = agents.mock

    def decide(role, text, candidate):
        if candidate:
            return dict(verdict=verdict, final_severity=level, rationale="複核")
        data = mock(role, text, candidate)
        data["findings"][0]["severity"] = original
        return data

    monkeypatch.setattr(agents, "mock", decide)
    for hits in (0, 2):
        report = run(cfg, project)
        assert report["cache_stats"]["adjudicator_hits"] == hits
        assert report["adjudication_summary"]["downgraded"] == (
            2 if expected != original else 0
        )
        assert len(report["findings"]) == 2
        for row in report["findings"]:
            decision = row["adjudication"]
            assert (
                decision["original_severity"] == row["specialist_severity"] == original
            )
            assert decision["final_severity"] == row["severity"] == expected


def test_merge(cfg):
    for word in (
        "confirmed",
        "downgraded",
        "rejected_false_positive",
        "XSS",
        "例外",
        "企劃書",
        "靜態文字",
        "critical",
        "high",
    ):
        assert word in agents.JUDGE
    low = dict(
        file="a",
        specialist_agent="security",
        severity="low",
        start_line=1,
        end_line=3,
        title="password=hidden",
        evidence="x",
    )
    high = dict(
        low,
        specialist_agent="quality",
        severity="high",
        start_line=5,
        end_line=6,
        title="issue",
    )
    items = [low, high, dict(low, start_line=9, end_line=9), dict(low, file="b")]
    rows = items.copy()
    reverse = items[::-1]
    assert deduplicate(rows, cfg)["deduplicated_count"] == 1
    deduplicate(reverse, cfg)
    assert reverse == rows and len(rows) == 3
    assert rows[0] == dict(
        high,
        start_line=1,
        source_agents=["security", "quality"],
        merged_count=2,
        merged_titles=["[REDACTED]"],
    )
    cfg.dedup_enabled = False
    assert deduplicate(items, cfg)["deduplicated_count"] == 0
    assert len(items) == 4 and all(x["merged_count"] == 1 for x in items)


@pytest.mark.parametrize(
    "field,value",
    [
        ("adjudication_mode", "other"),
        ("adjudicator_workers", True),
        ("adjudicator_workers", 5),
        ("adjudicator_timeout_seconds", 0),
        ("adjudicator_timeout_seconds", False),
        ("adjudicator_keep_alive", " "),
        ("adjudicator_keep_alive", 0),
        ("dedup_enabled", 1),
        ("dedup_line_tolerance", 11),
        ("dedup_line_tolerance", -1),
        ("dedup_line_tolerance", 1.5),
        ("adjudicator_num_ctx", 0),
        ("adjudicator_num_predict", True),
        ("unload_specialists_before_adjudication", 0),
    ],
)
def test_invalid(cfg, project, tmp_path, field, value):
    path = tmp_path / "bad.yaml"
    write(path, json.dumps({field: value}))
    assert cli("scan", str(project), "--config", str(path), "--mode", "mock").returncode
    with TestClient(create_app(cfg, "mock")) as client:
        body = {"source_type": "local", "target": str(project), field: value}
        assert client.post("/api/scans", json=body).status_code == 400
    assert not (cfg.data_root / "scans").exists()


def test_preflight(cfg, project, monkeypatch, capsys):
    requests = []
    models = [{"name": cfg.model}]

    def handler(request):
        requests.append(request.url.path)
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": models})
        return httpx.Response(200, json={"response": '{"findings":[]}'})

    init = httpx.Client.__init__

    def stub(self, *args, **kwargs):
        if kwargs.get("base_url") == cfg.endpoint:
            kwargs["transport"] = httpx.MockTransport(handler)
        init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "__init__", stub)
    monkeypatch.setattr(sys, "argv", ["prre", "scan", str(project)])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code != 0
    with TestClient(create_app(cfg)) as client:
        state = wait(client, submit(client, project, "ollama"), "failed")
    for message in (state["error"], capsys.readouterr().err):
        assert (
            "cascade-3:iq4_nl" in message
            and "--agent-model adjudicator=<已安裝模型>" in message
        )
    run(cfg, project)
    assert requests == ["/api/tags"] * 2
    cfg.agent_models["adjudicator"] = "judge"
    cfg.scan_profile = "full"
    models.append({"name": "judge:latest"})
    assert scan(cfg, project)["agent_models"]["adjudicator"] == "judge"
    assert "/api/generate" in requests


def test_cli_and_api_settings(cfg, project, tmp_path):
    write(project / "test_example.py", "example")
    out = tmp_path / "out.json"
    args = (
        "scan",
        str(project),
        "--mode",
        "mock",
        "--include-tests",
        "--adjudication-mode",
        "interleaved",
        "--adjudicator-workers",
        "2",
        "--adjudicator-timeout",
        "15.5",
        "--no-dedup",
        "--export-json",
        str(out),
    )
    result = cli(*args)
    assert result.returncode == 0, result.stderr
    options = dict(
        adjudication_mode="interleaved",
        adjudicator_workers=2,
        adjudicator_timeout_seconds=15.5,
        dedup_enabled=False,
        exclude_tests=False,
    )
    with TestClient(create_app(cfg, "mock")) as client:
        body = dict(
            options,
            target=str(project),
            source_type="local",
            adjudicator_keep_alive="2m",
            dedup_line_tolerance=0,
        )
        response = client.post("/api/scans", json=body)
        assert response.status_code == 202
        url = "/api/scans/" + response.json()["job_id"]
        wait(client, url)
        api = client.get(url + "/report").json()
    assert api["acceleration"]["adjudicator_keep_alive"] == "2m"
    assert api["dedup_stats"]["line_tolerance"] == 0
    for report in (api, json.loads(read(out))):
        assert options.items() <= report["acceleration"].items()
        assert "test_example.py" in report["dispatch"]
        assert report["schema_version"] == 7
