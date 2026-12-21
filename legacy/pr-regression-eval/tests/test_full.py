import hashlib
import html
import io
import json
import subprocess
import time
from http.client import RemoteDisconnected
from unittest.mock import Mock
from urllib import error, request

import pytest

from prre.__main__ import main
from prre.adapters.fetch import GitHub, pulls
from prre.adapters.history import PIN, classify, comparison, git, reference_counts
from prre.core.contracts import Label
from prre.core.metrics import Vram, metrics
from prre.io import digest, read_json, rows, write_json
from prre.models import Ollama


def github_response(data, link=None):
    response = io.BytesIO(json.dumps(data).encode())
    response.headers = {"Link": link} if link else {}
    return response


def fetch_pull(files, changed_files):
    api = Mock(spec=GitHub)
    api.get.return_value = {
        "title": "Benchmark update",
        "body": "",
        "created_at": "2023-01-01T00:00:00Z",
        "merged_at": "2023-01-02T00:00:00Z",
        "merge_commit_sha": "a" * 40,
        "labels": [],
        "additions": 1,
        "deletions": 1,
        "changed_files": changed_files,
    }
    api.pages.return_value = iter(files)
    item = {"number": 10928, "pull_request": {"merged_at": api.get.return_value["merged_at"]}}
    return next(pulls(api, [item], "2023-01-03T00:00:00Z"))


def test_pull_deduplicates_filenames_but_preserves_all_hunks():
    name = "asv_bench/benchmarks/pandas_vb_common.py"
    paths = [name] + [f"file_{i}.py" for i in range(67)]
    files = [{"filename": path, "patch": f"+line {i}"} for i, path in enumerate(paths)]
    files.insert(20, {"filename": name, "patch": "-old line"})
    pr = fetch_pull(files, changed_files=68)
    assert pr["files"] == paths
    assert pr["diff"].splitlines()[1::2] == [f["patch"] for f in files]


def test_pull_rejects_truncation_even_when_raw_count_matches():
    files = [{"filename": "a.py"}, {"filename": "b.py"}, {"filename": "a.py"}]
    with pytest.raises(ValueError, match=r"Incomplete files for PR 10928 \(2/3\)"):
        fetch_pull(files, changed_files=3)


def test_pull_accepts_github_file_cap():
    paths = [f"file_{i}.py" for i in range(3000)]
    pr = fetch_pull([{"filename": path} for path in paths], changed_files=3001)
    assert pr["files"] == paths


def history(repo):
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)

    def commit(title, target=None):
        body = f"This reverts commit {target}." if target else "No marker"
        git(
            repo,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--allow-empty",
            "-m",
            title,
            "-m",
            body,
        )
        return git(repo, "rev-parse", "HEAD").strip()

    target = commit("original (#1)")
    git(repo, "checkout", "-q", "-b", "side")
    side = commit("Revert side (#2)", target)
    git(repo, "checkout", "-q", "main")
    commit("Revert non-main (#3)", side)
    commit("BUG: unrelated (#4)", target)
    commit("Revert missing (#5)", "a" * 40)
    accepted = commit("Revert original (#6)", target)
    git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=test@example.org",
        "merge",
        "--no-ff",
        "-m",
        "merge branch",
        "side",
    )
    return target, accepted, git(repo, "rev-parse", "main").strip()


def test_git_classification(tmp_path):
    target, accepted, head = history(tmp_path)
    good, bad, stats = classify(tmp_path, head, {})
    assert len(good) == 1 and good[0]["reverted_sha"] == target
    assert good[0]["revert_sha"] == accepted and good[0]["revert_pr_number"] == 6
    assert stats == {
        "a": 5,
        "ab": 3,
        "target_reachable_not_first_parent": 1,
        "abcd": 1,
        "excluded": {
            "target_not_first_parent": 2,
            "title_not_revert": 1,
            "revert_not_first_parent": 1,
        },
    }
    assert len(bad) == 4
    explanation = comparison(head, stats)
    assert "4df45fc0" in explanation
    # One target is on the merged branch. The missing SHA is not reachable.
    assert "4 - 1 = 3" in explanation


def test_reference_first_parent_breakdown(tmp_path):
    stats = {
        "a": 229,
        "ab": 134,
        "abcd": 114,
        "target_reachable_not_first_parent": 12,
        "excluded": {"target_not_first_parent": 95},
    }
    pinned = reference_counts(tmp_path, PIN, stats)
    assert pinned["target_reachable_not_first_parent"] == 12
    text = comparison(PIN, stats)
    assert "146 rows have targets reachable from main" in text
    assert "12 rows have targets outside main's first-parent chain" in text
    assert "146 - 12 = 134" in text
    assert "Delta vs" not in text

    later = dict(stats, a=230, ab=135, reference_recomputed=pinned)
    text = comparison("b" * 40, later)
    assert "Delta due to history" in text and "146 - 12 = 134" in text
    del stats["target_reachable_not_first_parent"]
    assert "146 - 12 = 134" in comparison(PIN, stats)


def test_full_commands_without_external_services(tmp_path, monkeypatch):
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path))
    raw = tmp_path / "raw"
    target, _accepted, head = history(raw / "pandas-dev_pandas")
    write_json(raw / "fetch_in_progress.json", {"head": head, "when": "2026-01-01T00:00:00Z"})
    item = {
        "number": 1,
        "title": "array change",
        "body": None,
        "created_at": "2023-01-01T00:00:00Z",
        "labels": [],
        "pull_request": {"merged_at": "2023-01-02T00:00:00Z"},
    }
    issue = {
        "number": 7,
        "title": "array issue",
        "body": "since #1",
        "created_at": "2023-01-03T00:00:00Z",
        "closed_at": None,
        "labels": [],
    }
    responses = {
        "issues?state=all&sort=created&direction=asc&per_page=100": [item, issue],
        "pulls/1": dict(
            item,
            merged_at=item["pull_request"]["merged_at"],
            merge_commit_sha=target,
            additions=10,
            deletions=2,
            changed_files=1,
        ),
        "pulls/1/files?per_page=100": [{"filename": "file.py", "patch": "+print(1)"}],
        "issues/7/events?per_page=100": [
            {
                "label": {"name": "Regression"},
                "event": "labeled",
                "created_at": "2023-01-04T00:00:00Z",
            }
        ],
    }
    called = []

    def api(req, timeout):
        route = req.full_url.split("/repos/pandas-dev/pandas/")[1]
        called.append(route)
        if len(called) == 3:
            raise OSError("interruption")
        return github_response(responses[route])

    monkeypatch.setattr(request, "urlopen", api)
    assert main(["fetch"]) == 1
    assert main(["fetch"]) == 0
    assert called.count("pulls/1") == 1
    manifest = read_json(raw / "manifest.json")
    assert manifest["git_head"] == head
    assert len(manifest["files"]) == 5
    for name, meta in manifest["files"].items():
        assert meta["sha256"] == digest(raw / name)
        assert meta["count"] == len(list(rows(raw / name)))
    assert main(["build-dataset"]) == 0
    assert "+print(1)" in next(rows(tmp_path / "processed/events.jsonl"))["diff_excerpt"]
    assert next(rows(tmp_path / "processed/labels.jsonl"))["label"] == "positive"

    def local(self, route, **kwargs):
        if route == "tags":
            return {"models": [{"name": self.name, "digest": "version"}]}
        if route == "embed":
            return {"embeddings": [[1, 0]]}
        assert route == "generate"
        return {"response": '{"risk_score": 0.6, "rationale": "ok", "evidence_ids": []}'}

    monkeypatch.setattr(Ollama, "call", local)
    monkeypatch.setattr(subprocess, "check_output", lambda *a, **kw: "1123\n2345")
    assert main(["evaluate", "--config", "configs/full.yaml"]) == 0
    (run,) = (tmp_path / "runs").iterdir()
    report = (run / "report.md").read_text(encoding="utf-8")
    assert digest(raw / "manifest.json") in report and "4df45fc0" in report
    assert "baseline_llm" in report and "rag_multi_agent" in report
    assert "4 - 1 = 3" in report
    assert "(a)-(d) 1" in report and "PR #1 <- " in report
    assert chr(0xFFFD) not in report and html.unescape(report) == report
    assert read_json(run / "metrics.json")["baseline_llm"]["peak_vram_mb"] == 2345
    assert main(["evaluate", "--config", "configs/full.yaml", "--system", "baseline_llm"]) == 0
    assert len(called) == 5


@pytest.mark.parametrize("status", [403, 429])
def test_cursor_resume_after_rate_limit(monkeypatch, tmp_path, status):
    first = "https://api.github.com/repos/pandas-dev/pandas/issues?state=all&per_page=100"
    second = "https://api.github.com/repositories/858127/issues?after=A%2BB%3D&per_page=100"
    third = "https://api.github.com/repositories/858127/issues?after=cursor2&state=all"
    calls = []
    monkeypatch.setattr(time, "sleep", lambda _: pytest.fail("Rate limits must stop immediately"))

    def api(req, timeout):
        calls.append(req.full_url)
        if req.full_url == first:
            return github_response([1], f'<{third}>; rel="last", <{second}>; rel="next"')
        if req.full_url == second:
            return github_response([2], f'<{third}>; rel="next", <{first}>; rel="prev"')
        assert req.full_url == third
        if calls.count(third) == 1:
            headers = {"X-RateLimit-Reset": "1797848654"}
            raise error.HTTPError(third, status, "rate limited", headers, None)
        # A full page with no next link is the final page.
        return github_response(list(range(3, 103)), f'<{second}>; rel="prev"')

    monkeypatch.setattr(request, "urlopen", api)
    route = "issues?state=all"
    with pytest.raises(RuntimeError, match=rf"HTTP {status}.*1797848654.*resume"):
        list(GitHub(tmp_path).pages(route))
    assert calls == [first, second, third]
    assert len(list(tmp_path.iterdir())) == 2
    assert {read_json(path)["next_url"] for path in tmp_path.iterdir()} == {second, third}
    assert list(GitHub(tmp_path).pages(route)) == list(range(1, 103))
    assert list(GitHub(tmp_path).pages(route)) == list(range(1, 103))
    assert calls == [first, second, third, third]
    assert not list(tmp_path.glob("*.part"))


def test_legacy_page_cache(monkeypatch, tmp_path):
    key = "issues?per_page=100&page=1"
    path = tmp_path / (hashlib.sha256(key.encode()).hexdigest() + ".json")
    calls = []

    def api(req, timeout):
        calls.append(req.full_url)
        return github_response(list(range(100)))

    monkeypatch.setattr(request, "urlopen", api)
    write_json(path, [1])
    assert list(GitHub(tmp_path).pages("issues")) == [1]
    assert not calls
    write_json(path, list(range(100)))
    assert list(GitHub(tmp_path).pages("issues")) == list(range(100))
    assert read_json(path)["next_url"] is None
    assert len(calls) == 1


def test_retry_transient_errors(monkeypatch, tmp_path):
    delays = []
    failures = [
        RemoteDisconnected(),
        error.URLError("temporary"),
        TimeoutError(),
        error.HTTPError("url", 502, "gateway", {}, None),
    ]

    def api(req, timeout):
        assert not list(tmp_path.iterdir())
        if failures:
            raise failures.pop(0)
        return github_response({"number": 1})

    monkeypatch.setattr(time, "sleep", delays.append)
    monkeypatch.setattr(request, "urlopen", api)
    assert GitHub(tmp_path).get("pulls/1") == {"number": 1}
    assert GitHub(tmp_path).get("pulls/1") == {"number": 1}
    assert delays == [1, 2, 4, 8]


@pytest.mark.parametrize("status, attempts", [(503, 5), (504, 5), (422, 1)])
def test_retry_limit_preserves_cache(monkeypatch, tmp_path, status, attempts):
    calls = []

    def api(req, timeout):
        calls.append(req.full_url)
        raise error.HTTPError(req.full_url, status, "failed", {}, None)

    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(request, "urlopen", api)
    with pytest.raises(RuntimeError, match=f"HTTP {status}"):
        list(GitHub(tmp_path).pages("issues"))
    assert len(calls) == attempts
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org",
        "http://127.0.0.1.example.org",
        "http://user@localhost",
        "http://localhost@outside.org",
    ],
)
def test_endpoint_guard(url):
    with pytest.raises(ValueError, match="loopback"):
        Ollama({"endpoint": url, "model": "local"}, 1)


def test_metrics_ties_and_vram_fallback(monkeypatch):
    def unavailable(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "check_output", unavailable)
    with Vram() as sampler:
        pass
    labels = {n: Label(n, "positive" if n % 2 else "negative", [], None, []) for n in range(4)}
    preds = [
        {"event_id": str(n), "pr_number": n, "risk_score": s, "latency_ms": n}
        for n, s in enumerate([0.9, 0.9, 0.1, 0.4])
    ]
    result = metrics(preds, labels, 0.5, set(), sampler)
    assert result["peak_vram_mb"] is None and result["vram_source"] == "unavailable"
    assert result["precision"] == result["recall"] == result["f1"] == 0.5
    assert result["pr_auc"] == pytest.approx(0.25 + 1 / 3)
    assert result["latency_ms_p50"] == 1.5
    assert result["latency_ms_p95"] == pytest.approx(2.85)


def test_local_ollama_protocol(monkeypatch):
    calls = []

    class Local:
        def open(self, req, timeout):
            calls.append((req.full_url, json.loads(req.data) if req.data else None))
            body = {
                "tags": {"models": [{"name": "local:latest", "digest": "version"}]},
                "embed": {"embeddings": [[1, 2]]},
                "generate": {"response": '{"risk_score":0.3}'},
            }[req.full_url.split("/")[-1]]
            return io.BytesIO(json.dumps(body).encode())

    monkeypatch.setattr(request, "build_opener", lambda *args: Local())
    client = Ollama({"endpoint": "http://localhost:11434/", "model": "local"}, 123)
    assert client.version == "version"
    assert client.embed("a") == [1, 2]
    assert client.generate("assess", {}) == {"risk_score": 0.3}
    assert [url for url, _ in calls] == [
        f"http://localhost:11434/api/{route}" for route in ["tags", "embed", "generate"]
    ]
    assert calls[-1][1]["options"]["seed"] == 123
