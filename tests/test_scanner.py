import hashlib, json, os, re, subprocess, sys, time, threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
from fastapi.testclient import TestClient
from prre import source
from prre.source import config, chunks, inventory
from prre.web import create_app
from prre.job import Job
from prre.report import clean, escape


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path / "data"))
    return config()


@pytest.fixture
def project(tmp_path):
    p = tmp_path / "測 試"
    p.mkdir()
    (p / "main.py").write_text("print(123)", encoding="utf-8")
    return p


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "prre", *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"),
    )


def timed(client, url, status=200, **kw):
    start = time.monotonic()
    response = client.request(
        "POST" if kw or url.endswith("/cancel") else "GET", url, **kw
    )
    assert response.status_code == status, response.text
    assert time.monotonic() - start < 5
    return response


def submit(client, target, mode="mock", kind="local"):
    d = timed(
        client,
        "/api/scans",
        202,
        json=dict(source_type=kind, target=str(target), mode=mode),
    ).json()
    assert d["status"] == "queued"
    return "/api/scans/" + d["job_id"]


def wait(client, url, expected="completed"):
    for _ in range(500):
        state = timed(client, url).json()
        if state["status"] in ("completed", "cancelled", "failed"):
            assert state["status"] == expected, state
            return state
        time.sleep(0.01)
    pytest.fail("timeout")


def test_help(cfg):
    r = cli("--help")
    assert r.returncode == 0 and "{scan,serve}" in r.stdout
    assert all(
        k not in r.stdout
        for k in (
            "fetch",
            "demo",
            "evaluate",
            "smoke",
            "build-dataset",
            "check-leakage",
        )
    )
    assert all(
        k in cli("serve", "--help").stdout
        for k in ("--host", "--mode", "--port", "--config")
    )
    assert TestClient(create_app(cfg)).get("/").status_code == 200
    assert not cfg.data_root.exists()


def test_readonly(cfg, project):
    def snapshot():
        return [
            (p.name, hashlib.sha256(p.read_bytes()).digest()) for p in project.iterdir()
        ]

    before = snapshot()
    assert cli("scan", project, "--mode", "mock").returncode == 0
    client = TestClient(create_app(cfg))
    wait(client, submit(client, project))
    assert snapshot() == before
    for bad in (project / "main.py", project / "missing"):
        assert cli("scan", bad, "--mode", "mock").returncode
        assert (
            "error"
            in timed(
                client,
                "/api/scans",
                400,
                json=dict(source_type="local", target=str(bad)),
            ).json()
        )


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b",
        "https://bad.com/a/b",
        "https://user@github.com/a/b",
        "file:///tmp/x",
        "git@github.com:a/b",
        "https://github.com/a/..",
        "https://github.com/a/b/x",
        "https://github.com/a/b?q",
        "https://github.com/a/.git",
    ],
)
def test_invalid_url(cfg, url, monkeypatch):
    monkeypatch.setattr(source, "git", lambda *a, **k: pytest.fail())
    timed(
        TestClient(create_app(cfg)),
        "/api/scans",
        400,
        json=dict(source_type="github", target=url),
    )
    assert cli("scan", url, "--mode", "mock").returncode


def test_clone_hotspots(cfg, project, monkeypatch):
    def git(*args):
        subprocess.check_call(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.invalid",
                *args,
            ],
            cwd=project,
        )

    git("init", "-q")
    git("add", "main.py")
    git("commit", "-qm", "one")
    (project / "main.py").write_text("new\nline\n", encoding="utf-8")
    git("commit", "-qam", "Revert previous")
    original = source.git

    def local(root, *args, **kwargs):
        if args[0] == "clone":
            assert args[1:3] == ("--depth", "200")
            assert args[-2] == "https://github.com/test/demo"
            subprocess.check_call(
                [
                    "git",
                    "clone",
                    "--no-checkout",
                    "--depth",
                    "200",
                    project.as_uri(),
                    args[-1],
                ]
            )
            return ""
        return original(root, *args, **kwargs)

    monkeypatch.setattr(source, "git", local)
    client = TestClient(create_app(cfg))
    url = "https://github.com/test/demo.git/"
    path = submit(client, url, "mock", "github")
    wait(client, path)
    r = timed(client, path + "/report").json()
    f = r["git_hotspots"]["files"][0]
    assert (f["commits"], f["added"], f["deleted"], f["reverts"]) == (2, 3, 1, 1)
    assert r["category_counts"]["git_hotspot"] == 1
    git("rev-parse", "HEAD")
    cfg.max_clone_bytes = 1
    wait(client, submit(client, url, "mock", "github"), "failed")
    assert not list((cfg.data_root / "tmp").iterdir())


@pytest.mark.parametrize(
    "error",
    [FileNotFoundError(), TimeoutError(), subprocess.CalledProcessError(1, "git")],
)
def test_clone_failure(cfg, monkeypatch, error):
    def fail(*args, **kw):
        raise error

    monkeypatch.setattr(source, "git", fail)
    j = Job(cfg, "github", "https://github.com/test/demo", "mock")
    j.run()
    assert (
        j.status == "failed" and j.error and not (cfg.data_root / "tmp" / j.id).exists()
    )


@pytest.fixture
def fake(cfg):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def send(self, data):
            self.send_response(200)
            self.end_headers()
            try:
                self.wfile.write(json.dumps(data).encode())
            except OSError:
                pass

        def do_GET(self):
            self.send(dict(models=[dict(name="qwen2.5-coder:7b", digest="v1"), dict(name="cascade-3:iq4_nl")]))

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if data.get("keep_alive") == 0:
                return self.send({})
            requests.append(data)
            prompt = data["prompt"]
            role = prompt.splitlines()[0].removeprefix("role=")
            if role == "adjudicator":
                decision = dict(
                    verdict="confirmed", final_severity="high", rationale="符合證據"
                )
                return self.send(dict(response=json.dumps(decision)))
            expected = "security" if "DEFENSIVE_SAMPLE" in prompt else "quality"
            if role != expected:
                return self.send(dict(response=json.dumps(dict(findings=[]))))
            if prompt.endswith("1: print(42)"):
                return self.send(dict(response=json.dumps(dict(findings=[]))))
            if "DELAY" in prompt:
                time.sleep(0.25)
            if "BADJSON" in prompt:
                return self.send(dict(response="{"))
            row = dict(
                category="quality",
                severity="high",
                title="<script>",
                start_line=1,
                end_line=1,
                evidence="password=fake " + "a" * 400,
                remediation="a|b\nc",
            )
            if "DEFENSIVE_SAMPLE" in prompt:
                row.update(
                    category="security",
                    evidence="Authorization: Bearer simulated_value",
                )
            if "INVALID" in prompt:
                row["end_line"] = 999
            self.send(dict(response=json.dumps(dict(findings=[row]))))

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    cfg.endpoint = "http://127.0.0.1:" + str(server.server_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield requests
    server.shutdown()
    server.server_close()
    thread.join()


@pytest.mark.parametrize("mode", ["mock", "ollama"])
@pytest.mark.parametrize("deny_link", [False, True])
def test_sensitive(cfg, project, fake, mode, caplog, capsys, monkeypatch, deny_link):
    cfg.static_prefilter = False
    if deny_link:

        def denied(*args):
            error = OSError("symlink privilege required")
            error.winerror = 1314
            raise error

        monkeypatch.setattr(Path, "symlink_to", denied)

    marker = "UNIQUE_BLOCKED_73921"
    cfg.sensitive_patterns = ["private.extra"]
    names = ".ENV .env.dev broker_secrets.json a.pem a.key a.p12 a.pfx a.keystore a.jks id_rsa.pub id_dsa id_ecdsa id_ed25519 credentials.json service-account42.json secrets.yaml .npmrc .pypirc .netrc .git-credentials private.extra".split()
    for name in names:
        (project / name).write_text(marker, encoding="utf-8")
    alias = project / "alias"
    try:
        alias.symlink_to(project / ".ENV")
    except OSError as exc:
        if (
            not isinstance(exc, PermissionError)
            and getattr(exc, "winerror", None) != 1314
        ):
            raise
        alias.touch()
        real_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path, "is_symlink", lambda path: path == alias or real_is_symlink(path)
        )
    (project / ".git").mkdir()
    (project / ".git" / "config").write_text("#" + marker, encoding="utf-8")
    original = Path.open

    def guard(p, *a, **kw):
        assert p.name not in names and p.name != "alias" and p.parent.name != ".git"
        return original(p, *a, **kw)

    monkeypatch.setattr(Path, "open", guard)
    client = TestClient(create_app(cfg))
    url = submit(client, project, mode)
    state = wait(client, url)
    report = timed(client, url + "/report").json()
    assert {"path": "alias", "reason": "symlink"} in report["skipped"]
    assert report["file_stats"]["skipped_by_reason"]["sensitive"] == len(names) + 1
    assert report["chunk_stats"]["succeeded"] == 1
    assert bool(fake) == (mode == "ollama")
    exports = [timed(client, url + "/export?format=" + x).text for x in ("md", "json")]
    assert marker not in repr(
        [exports, report, state, fake, caplog.text, capsys.readouterr()]
    )


def test_filters(cfg, project):
    cfg.minified_bytes = cfg.lockfile_bytes = 5
    cfg.max_file_bytes = 20
    for name in source.IGNORE:
        (project / name).mkdir()
    for name, value in {
        "x.bin": "a",
        "nul": "\0",
        "x.lock": "123456",
        "large": "a" * 21,
        "x.min.css": "123456",
        "a.abc": "a",
        "Dockerfile": "a",
        "z.yml": "x",
    }.items():
        (project / name).write_text(value, encoding="utf-8")
    a = inventory(project, cfg, lambda: None)
    assert a == inventory(project, cfg, lambda: None)
    assert list(a[0]) == ["Dockerfile", "a.abc", "z.yml"]
    assert {x["reason"] for x in a[1]} == {
        "binary",
        "too_large",
        "lockfile",
        "ignored_dir",
        "minified",
    }


def test_chunks():
    expected = [(1, 2, "a\nb\n"), (2, 3, "b\nc\n"), (4, 4, "1234"), (4, 4, "5")]
    for _ in range(2):
        assert list(chunks("a\nb\nc\n12345", 4, 1)) == expected


@pytest.mark.parametrize(
    "override",
    [
        dict(endpoint="http://example.org"),
        dict(endpoint="http://localhost@evil"),
        dict(model="abc-cloud"),
        dict(model="x/y"),
    ],
)
def test_local_only(override):
    with pytest.raises(ValueError):
        config(**override)


def test_ollama_retry(cfg, project, fake):
    cfg.static_prefilter = False
    cfg.chunk_timeout_seconds = 0.08
    for name in ["DELAY", "BADJSON"]:
        (project / name).write_text(name, encoding="utf-8")
    client = TestClient(create_app(cfg))
    url = submit(client, project, "ollama")
    wait(client, url)
    r = timed(client, url + "/report").json()
    # The original quality reviewer still makes five attempts. The other
    # specialists add five calls and one candidate receives a decision.
    assert len(fake) == 11
    quality_calls = [x for x in fake if x["prompt"].startswith("role=quality\n")]
    assert len(quality_calls) == 5 and len(r["errors"]) == 2 and len(r["findings"]) == 1
    assert r["model"]["version"] == "v1" and len(r["findings"][0]["evidence"]) == 300
    assert "&lt;script&gt;" in timed(client, url + "/export?format=md").text
    assert timed(client, url + "/export?format=json").json() == r


def test_ollama_lines(cfg, project, fake):
    cfg.static_prefilter = False
    cfg.chunk_max_chars = 7
    (project / "main.py").write_text("INVALID\nabcdefg", encoding="utf-8")
    client = TestClient(create_app(cfg))
    url = submit(client, project, "ollama")
    wait(client, url)
    r = timed(client, url + "/report").json()
    assert len(r["errors"]) == 1 and r["findings"][-1]["start_line"] == 2
    cfg.model = "missing"
    wait(client, submit(client, project, "ollama"), "failed")


def test_api_cancel(cfg, project, fake):
    cfg.static_prefilter = False
    (project / "main.py").write_text("DELAY", encoding="utf-8")
    client = TestClient(create_app(cfg))
    first = submit(client, project, "ollama")
    second = submit(client, project)
    assert timed(client, second).json()["status"] == "queued"
    timed(client, first + "/report", 409)
    for u in (first, second):
        assert (
            timed(client, u + "/cancel", 200, json={}).json()["status"] == "cancelled"
        )
        timed(client, u + "/report", 409)
        assert not (cfg.data_root / "scans" / u.split("/")[-1]).exists()


def test_api_cli(cfg, tmp_path):
    cfg.dedup_enabled = False
    cfg.static_prefilter = False
    cfg.cache_enabled = False
    client = TestClient(create_app(cfg, "mock"))
    timed(client, "/api/scans/unknown/report", 404)
    timed(client, "/api/scans/unknown", 404)
    url = submit(client, "sample")
    wait(client, url)
    timed(client, url + "/export?format=html", 400)
    r = timed(client, url + "/report").json()
    assert timed(client, url + "/export?format=json").json() == r
    assert timed(TestClient(create_app(cfg)), url + "/report").json() == r
    assert "略過清單" in timed(client, url + "/export?format=md").text
    out = tmp_path / "report.json"
    md = tmp_path / "report.md"
    assert (
        cli(
            "scan",
            "sample",
            "--mode",
            "mock",
            "--no-cache",
            "--no-dedup",
            "--no-prefilter",
            "--export-json",
            out,
            "--export-md",
            md,
        ).returncode
        == 0
    )
    result = json.loads(out.read_text(encoding="utf-8"))
    assert (
        md.read_bytes()
        == (cfg.data_root / "scans" / result["job_id"] / "report.md").read_bytes()
    )
    for k in ["started_at", "finished_at", "job_id", "timing", "concurrency_stats"]:
        del result[k], r[k]
    assert all(
        result["category_counts"][k] > 0
        for k in ("security", "dependency_config", "quality")
    )
    exported = md.read_text(encoding="utf-8")
    assert "Counter(" not in exported and "## 略過統計" in exported
    assert "| binary | 1 |" in exported and "| sensitive | 1 |" in exported
    assert result == r and r["git_hotspots"]["note"] == "無 Git 歷史"


def test_redact():
    for s in [
        "AKIA" + "A" * 16,
        "ghp_" + "b" * 36,
        "-----BEGIN PRIVATE KEY-----",
        "password=fake",
        'api_key="fake"',
    ]:
        assert clean(s) == "[REDACTED]"
    assert "|" not in escape("|\n")


def test_theme_svg():
    text = "".join(
        p.read_text(encoding="utf-8") for p in Path("src/prre/static").iterdir()
    )
    for s in [
        'id="theme"',
        'data-theme="light"',
        'data-theme="dark"',
        "rrs-theme",
        "localStorage.getItem",
        "localStorage.setItem",
        "prefers-color-scheme",
        "var(--",
        "<svg",
        "textContent",
        "category",
        "severity",
        "remediation",
        "git_hotspots",
        "/cancel",
    ]:
        assert s in text
    assert not re.search(
        r"[\U0001f000-\U0001faff\u2600-\u27bf\ufe0f]|@font-face|https?://|<img|<i\b|innerHTML|outerHTML|insertAdjacentHTML|\.(png|jpg|gif|ico)\b",
        text,
        re.I,
    )


def test_root(monkeypatch, tmp_path):
    monkeypatch.delenv("PRRE_DATA_ROOT", raising=False)
    assert config().data_root == Path(r"D:\repo-risk-scanner").resolve()
    file = tmp_path / "config.yaml"
    file.write_text("data_root: custom", encoding="utf-8")
    assert config(file).data_root == Path("custom").resolve()
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path))
    assert config(file).data_root == tmp_path


def test_defensive_review(cfg, project, fake):
    (project / "main.py").write_text(
        "DEFENSIVE_SAMPLE\napi_key='input_marker'", encoding="utf-8"
    )
    client = TestClient(create_app(cfg))
    url = submit(client, project, "ollama")
    state = wait(client, url)
    assert state["progress"]["errors"] == 0
    prompt = fake[0]["prompt"]
    assert "input_marker" not in prompt and "[REDACTED]" in prompt
    assert all(k in prompt for k in ("security", "quality", "dependency_config"))
    report = timed(client, url + "/report").json()
    assert report["errors"] == [] and report["category_counts"]["security"] == 1
    (finding,) = report["findings"]
    assert finding["category"] == "security"
    assert finding["evidence"] == "Authorization: [REDACTED]"
    for ext in ("md", "json"):
        data = timed(client, url + "/export?format=" + ext).text
        assert "[REDACTED]" in data and "simulated_value" not in data
    assert "a&#124;b<br>c" in timed(client, url + "/export?format=md").text


def test_grounded_benign_chunk(cfg, project, fake):
    cfg.static_prefilter = False
    (project / "main.py").write_text("print(42)\n", encoding="utf-8")
    client = TestClient(create_app(cfg))
    url = submit(client, project, "ollama")
    wait(client, url)
    report = timed(client, url + "/report").json()
    assert report["findings"] == report["errors"] == []
    prompt = fake[0]["prompt"]
    assert prompt.endswith("\n1: print(42)")
    assert '{"findings": []}' in prompt and "不得推測" in prompt


@pytest.mark.parametrize("minor", [10, 11, 12, 13])
def test_readonly_cleanup(tmp_path, monkeypatch, minor):
    from types import SimpleNamespace
    from prre import job

    pack = tmp_path / "test.pack"
    pack.touch()
    pack.chmod(0o400)

    def simulate_windows(path, **callbacks):
        error = PermissionError("read-only")
        if minor >= 12:
            callbacks["onexc"](os.unlink, pack, error)
        else:
            callbacks["onerror"](os.unlink, pack, (PermissionError, error, None))
        assert not pack.exists()

    monkeypatch.setattr(job, "sys", SimpleNamespace(version_info=(3, minor)))
    monkeypatch.setattr(job.shutil, "rmtree", simulate_windows)
    job.remove_tree(tmp_path)
