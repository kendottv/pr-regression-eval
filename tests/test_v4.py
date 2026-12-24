import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from prre.agents import dispatch
from prre.job import Job
from prre.source import config, ROLES
from prre.web import create_app
from test_scanner import cfg, cli, project, submit, timed, wait

STATIC = Path("src/prre/static")


@pytest.mark.parametrize(
    "value", ['"sample"', "'sample'", "  sample  ", '  "sample"  ', '"sample "']
)
def test_quotes(cfg, value):
    client = TestClient(create_app(cfg))
    url = submit(client, value)
    state = wait(client, url)
    assert state["target"] == str(Path("sample").resolve())
    assert cli("scan", value, "--mode", "mock").returncode == 0


@pytest.mark.parametrize(
    "value",
    [
        '"sample',
        "sample'",
        "\"sample'",
        """'"sample"'""",
        '"https://github.com/test/demo"',
    ],
)
def test_invalid_quotes(cfg, value):
    kind = "github" if "://" in value else "local"
    response = timed(
        TestClient(create_app(cfg)),
        "/api/scans",
        400,
        json=dict(source_type=kind, target=value),
    )
    assert response.json()["error"]
    assert cli("scan", value, "--mode", "mock").returncode != 0


def test_models(cfg, tmp_path, monkeypatch):
    assert set(cfg.agent_models.values()) == {"qwen2.5-coder:7b", "cascade-3:iq4_nl"}
    path = tmp_path / "config.yaml"
    path.write_text(
        "llm: {model: shared}\nagents: {security: {model: file}}\nagent_timeout_seconds: 2.5",
        encoding="utf-8",
    )
    assert config(path).agent_models["security"] == "file"
    monkeypatch.setenv("PRRE_AGENT_MODEL_SECURITY", "env")
    assert config(path).agent_models["security"] == "env"
    c = config(path, agent_models=["security=cli", "quality=local:7b"])
    assert list(c.agent_models.values()) == ["cli", "shared", "local:7b", "cascade-3:iq4_nl"]
    assert c.agent_timeout_seconds == 2.5
    for bad in ["security=cloud", "quality=REMOTE", "unknown=x", "adjudicator=a/b"]:
        assert cli("scan", "sample", "--mode", "mock", "--agent-model", bad).returncode
    monkeypatch.setenv("PRRE_AGENT_MODEL_QUALITY", "cloud")
    with pytest.raises(ValueError):
        config()


@pytest.fixture
def endpoint(monkeypatch, cfg):
    requests = []

    def handler(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": cfg.model}, {"name": cfg.agent_models["adjudicator"]}]})
        body = json.loads(request.content)
        if body.get("keep_alive") == 0:
            return httpx.Response(200)
        prompt = body["prompt"]
        role = prompt.splitlines()[0].split("=")[1]
        requests.append((role, body))
        if "FAIL_CASE" in prompt:
            if role == "security":
                raise httpx.ReadTimeout("timeout")
            if role != "quality":
                return httpx.Response(200, json={"response": "{"})
        if "HTTP_CASE" in prompt and role == "quality":
            return httpx.Response(503)
        if role == "adjudicator":
            candidate = json.loads(prompt.splitlines()[-3])
            verdict, level = {
                "security": ("confirmed", "high"),
                "dependency_config": ("rejected_false_positive", "info"),
                "quality": ("downgraded", "low"),
            }[candidate["category"]]
            if "BAD_LEVEL" in prompt:
                verdict, level = "downgraded", "high"
            data = dict(
                verdict=verdict, final_severity=level, rationale="token=judge_marker"
            )
        else:
            data = dict(
                findings=[
                    dict(
                        category=role,
                        severity="high",
                        start_line=1,
                        end_line=1,
                        title="專家意見",
                        evidence="password=expert_marker",
                        remediation="修正",
                    )
                ]
            )
        return httpx.Response(200, json={"response": json.dumps(data)})

    original = httpx.Client.__init__

    def init(self, *args, **kwargs):
        if kwargs.get("base_url") == cfg.endpoint:
            kwargs["transport"] = httpx.MockTransport(handler)
        original(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "__init__", init)
    return requests


def scan(cfg, project):
    job = Job(cfg, "local", str(project), "ollama")
    job.run()
    assert job.status == "completed", job.error
    return json.loads((job.folder / "report.json").read_text(encoding="utf-8"))


def test_dispatch(cfg, project, endpoint):
    cfg.specialist_workers = 1
    cfg.scan_profile = "full"
    cfg.cache_enabled = False
    code = ["security", "quality"]
    settings = ["security", "dependency_config"]
    expected = {
        "main.py": code,
        "app.JS": code,
        "Dockerfile": settings,
        "requirements.txt": settings,
        "settings.yaml": settings,
        "test.md": list(ROLES[:3]),
        "setup.py": list(ROLES[:3]),
    }
    for name in expected:
        (project / name).write_text("example", encoding="utf-8")
    assert dispatch(r"dir\DOCKERFILE.dev") == settings
    cfg.adjudication_mode = "interleaved"
    cfg.agent_models = dict(zip(ROLES, ["first", "second", "third", "fourth"]))
    report = scan(cfg, project)
    assert report["dispatch"] == expected
    assert report["agent_models"] == cfg.agent_models
    for name, roles in expected.items():
        calls = [role for role, body in endpoint if json.dumps(name) in body["prompt"]]
        assert calls == roles + ["adjudicator"] * len(roles)
    for role, body in endpoint:
        assert body["model"] == cfg.agent_models[role]
        assert ("專家意見" in body["prompt"]) == (role == "adjudicator")
        assert body["prompt"].endswith("1: example")


def test_verdicts_and_redaction(cfg, project, endpoint, caplog, capsys):
    cfg.dedup_enabled = False
    cfg.scan_profile = "full"
    cfg.cache_enabled = False
    (project / "main.py").rename(project / "note.md")
    (project / "note.md").write_text("api_key=source_marker", encoding="utf-8")
    (project / "secrets.test").write_text("blocked_marker", encoding="utf-8")
    client = TestClient(create_app(cfg))
    url = submit(client, f'"{project}"', "ollama")
    state = wait(client, url)
    r = timed(client, url + "/report").json()
    assert r["schema_version"] == 7
    assert r["adjudication_summary"] == dict(
        candidates=3, confirmed=1, downgraded=1, rejected_false_positive=1, unreviewed=0
    )
    assert [x["severity"] for x in r["findings"]] == ["high", "low"]
    assert r["findings"][1]["specialist_severity"] == "high"
    assert (
        r["rejected_findings"][0]["adjudication"]["verdict"]
        == "rejected_false_positive"
    )
    assert (
        r["category_counts"]["dependency_config"] == 0
        and sum(r["severity_counts"].values()) == 2
    )
    md = timed(client, url + "/export?format=md").text
    assert all(
        k in md for k in ["多代理人統計", "已判定誤報", "裁決理由", "[REDACTED]"]
    )
    assert timed(client, url + "/export?format=json").json() == r
    assert set(role for role, _ in endpoint) == set(ROLES)
    assert all("1: [REDACTED]" in body["prompt"] for _, body in endpoint)
    assert "_marker" not in repr(
        [state, r, md, endpoint, caplog.text, capsys.readouterr()]
    )


def test_isolated_failures(cfg, project, endpoint):
    cfg.scan_profile = "full"
    cfg.cache_enabled = False
    for case in ["FAIL_CASE", "HTTP_CASE", "BAD_LEVEL"]:
        (project / (case + ".md")).write_text(case, encoding="utf-8")
    r = scan(cfg, project)
    assert len(r["errors"]) == 4
    assert r["chunk_stats"] == dict(total=4, succeeded=2, failed=2)
    assert {x["agent"] for x in r["errors"]} == set(ROLES)
    assert {x["reason"] for x in r["errors"]} == {
        "timeout",
        "ollama_http_error",
        "invalid_json_after_retry",
    }
    assert r["adjudication_summary"]["unreviewed"] == 1
    bad = next(f for f in r["findings"] if f["file"] == "BAD_LEVEL.md")
    assert bad["severity"] == "medium" and bad["merged_count"] == 3
    assert r["adjudication_summary"]["confirmed"] > 0
    for row in r["findings"]:
        if row["adjudication"]["status"] == "unreviewed":
            assert row["severity"] == row["specialist_severity"] == "high"
    for role, stats in r["agent_stats"].items():
        assert stats["calls"] == stats["failed"] + stats["succeeded"]
        assert sum(k == role for k, _ in endpoint) == stats["calls"] + stats["failed"]


def test_mock_progress(cfg):
    cfg.static_prefilter = False
    client = TestClient(create_app(cfg))
    url = submit(client, '"sample"')
    state = wait(client, url)
    r = timed(client, url + "/report").json()
    assert all(stats["calls"] for stats in r["agent_stats"].values())
    assert set(r["agent_models"].values()) == {"mock"}
    assert r["adjudication_summary"]["confirmed"] and r["rejected_findings"]
    for result in (state, timed(TestClient(create_app(cfg)), url).json()):
        p = result["progress"]
        assert p["stage"] == "completed" and p["current_agent"] is None
        assert (
            p["agent_steps_total"]
            == p["agent_steps_done"]
            == sum(x["calls"] for x in r["agent_stats"].values())
        )


def test_interface():
    html, js, css = [
        (STATIC / name).read_text(encoding="utf-8")
        for name in ["index.html", "app.js", "style.css"]
    ]
    for role in ROLES:
        assert re.search(f'data-role="{role}"[^>]*>\\s*<svg', html)
    assert all(
        x in js
        for x in [
            "paste",
            "blur",
            "onsubmit",
            "normalize",
            "rejected_findings",
            "agent_stats",
            "specialist_severity",
            "rationale",
            "未複核",
            "current_agent",
            "agent_steps_total",
        ]
    )
    assert "顯示已判定誤報" in html and "distribution" in html
    for key in [
        "--black: #000000",
        "--white: #FFFFFF",
        "--lime: #C6FF00",
        "box-shadow",
        "@media (max-width",
        "prefers-reduced-motion",
        "monospace",
        "confirmed",
        "downgraded",
        "rejected_false_positive",
        "unreviewed",
    ]:
        assert key in css
    for theme, bg, fg in [("light", "white", "black"), ("dark", "black", "white")]:
        block = css.split(f'data-theme="{theme}"')[1].split("}")[0]
        assert f"--base: var(--{bg})" in block and f"--ink: var(--{fg})" in block
    other = re.sub(r"--sev-(critical|high|medium|low|info): #[0-9A-Fa-f]{6};", "", css)
    unexpected = [
        v
        for v in re.findall(r"#[0-9a-fA-F]{6,8}\b|(?:rgb|hsl)a?\([^)]*\)", other)
        if v[:7].upper() not in {"#000000", "#FFFFFF", "#C6FF00"}
    ]
    assert not unexpected, unexpected


def test_live_progress_cancel(cfg, project, endpoint, monkeypatch):
    cfg.static_prefilter = False
    cfg.specialist_workers = 1
    from threading import Event

    arrived = [Event(), Event()]
    release = [Event(), Event()]
    original = httpx.Client.post

    def pause(client, url, **kwargs):
        if url == "/api/generate" and kwargs["json"]["prompt"]:
            role = kwargs["json"]["prompt"].splitlines()[0]
            if role in ("role=security", "role=adjudicator"):
                index = int(role == "role=adjudicator")
                arrived[index].set()
                assert release[index].wait(10)
        return original(client, url, **kwargs)

    monkeypatch.setattr(httpx.Client, "post", pause)
    client = TestClient(create_app(cfg))
    url = submit(client, f'"{project}"', "ollama")
    try:
        for i, (stage, role) in enumerate(
            [("specialists", "security"), ("adjudication", "adjudicator")]
        ):
            assert arrived[i].wait(5)
            progress = timed(client, url).json()["progress"]
            assert (progress["stage"], progress["current_agent"]) == (stage, role)
            assert progress["agent_steps_done"] == 2 * i
            assert progress["agent_steps_total"] == 2 + 2 * i
            if i:
                assert timed(client, url + "/cancel").json()["status"] == "cancelled"
            release[i].set()
        timed(client, url + "/report", 409)
    finally:
        for event in release:
            event.set()
