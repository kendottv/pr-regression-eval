import shutil
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from prre import demo
from prre.__main__ import main, parser
from prre.config import load
from prre.core.review import BASELINE, RAG
from prre.io import digest, instant, read_json, rows, write_json, write_rows
from prre.models import MockEmbedder, MockModel


@pytest.fixture
def smoke(tmp_path, monkeypatch):
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path))
    path = Path("configs/smoke.yaml")
    assert main(["smoke", "--config", str(path)]) == 0
    run = next((tmp_path / "runs").iterdir())
    config = load(path)
    return TestClient(demo.create_app(config, mode="mock")), run, config


def snapshot(root):
    return {
        p: (digest(p), p.stat().st_mtime_ns) for p in root.rglob("*") if p.is_file()
    }


def test_pages_and_runs(smoke, tmp_path):
    client, run, config = smoke
    before = snapshot(tmp_path)
    args = parser().parse_args(["demo"])
    assert (args.host, args.port, args.mode) == ("127.0.0.1", 8000, "ollama")
    for path in ("/", "/sandbox", "/static/style.css", "/static/app.js"):
        assert client.get(path).status_code == 200
    assert "innerHTML" not in client.get("/static/app.js").text
    assert client.get("/api/runs").json() == [
        {"name": run.name, "systems": [RAG, BASELINE], "smoke": True}
    ]
    other = TestClient(demo.create_app(config, tmp_path / "missing"))
    assert other.get("/api/runs").json() == []
    url = "/api/runs/custom/summary"
    for path in (tmp_path, tmp_path / "absent", "relative"):
        assert 400 <= other.get(url, params={"run_path": str(path)}).status_code < 500
    data = other.get(url, params={"run_path": str(run)}).json()
    assert data["leakage"] == {"passed": True, "count": 4}
    assert data["report"] == (run / "report.md").read_text()
    assert data["run"] == read_json(run / "run.json")
    assert data["metrics"] == read_json(run / "metrics.json")
    for system, metrics in data["metrics"].items():
        url = f"/api/runs/{run.name}/predictions"
        result = client.get(
            url, params={"system": system, "threshold": metrics["threshold"]}
        ).json()
        assert len(result["events"]) == 4
        for key in ("precision", "recall", "f1"):
            assert result["metrics"][key] == pytest.approx(metrics[key], abs=1e-9)
        for item in result["events"]:
            assert item["flagged"] == (item["risk_score"] >= metrics["threshold"])
        assert (
            client.get(url, params={"system": system, "threshold": 1.1}).status_code
            == 422
        )
    assert snapshot(tmp_path) == before


def test_invalid_and_single(smoke):
    client, run, _ = smoke
    meta = read_json(run / "run.json")
    meta["systems"] = [RAG]
    write_json(run / "run.json", meta)
    events = list(rows(run / "events.jsonl"))
    labels = {r["pr_number"]: r["label"] for r in rows(run / "labels.jsonl")}
    invalid = {labels[e["pr_number"]]: e["event_id"] for e in events}
    write_rows(
        run / "invalid.jsonl",
        [{"system": RAG, "event_id": i} for i in invalid.values()],
    )
    url = f"/api/runs/{run.name}/predictions?threshold=0&system="
    assert client.get(url + BASELINE).status_code == 400
    result = client.get(url + RAG).json()
    assert all(e["flagged"] != e["invalid"] for e in result["events"])
    assert result["metrics"] == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "tn": 0,
        "flagged": 2,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }


def test_detail_and_missing_files(smoke, tmp_path):
    client, run, _ = smoke
    before = snapshot(tmp_path)
    prefix = f"/api/runs/{run.name}/"
    event = next(rows(run / "events.jsonl"))
    url = prefix + "events/" + quote(event["event_id"], safe="")
    data = client.get(url).json()
    assert data["event"] == event
    assert data["label"]["pr_number"] == event["pr_number"]
    for s in (RAG, BASELINE):
        assert data["predictions"][s] == next(rows(run / f"predictions_{s}.jsonl"))
    assert data["documents"] and all(d["text"] for d in data["documents"])
    assert snapshot(tmp_path) == before
    processed = tmp_path / "processed"
    write_rows(
        processed / "documents.jsonl", [dict(data["documents"][0], text="first")]
    )
    assert client.get(url).json()["documents"][0]["text"] == "first"
    (processed / "smoke/documents.jsonl").unlink()
    assert client.get(url).json()["documents"][1]["text"] is None
    for name in (
        "report.md",
        "invalid.jsonl",
        "retrievals.jsonl",
        f"predictions_{RAG}.jsonl",
    ):
        (run / name).unlink()
    summary = client.get(prefix + "summary").json()
    assert summary["report"] is None and not summary["invalid_available"]
    assert not summary["leakage"]["passed"] and summary["leakage"]["reason"]
    data = client.get(url).json()
    assert data["documents"] is None and data["predictions"][RAG] is None
    assert data["predictions"][BASELINE]
    result = client.get(prefix + f"predictions?system={RAG}&threshold=0").json()
    assert result["metrics"] is None and len(result["events"]) == 4


def test_review_read_only_and_cutoff(smoke, tmp_path):
    client, _, config = smoke
    (tmp_path / "index/vectors.sqlite").unlink()
    before = snapshot(tmp_path)
    samples = client.get("/api/samples").json()
    assert len(samples) >= 2
    sample = samples[0]
    event = demo.Change(**sample).event(10)
    assert event.files == ["pandas/core/indexes/base.py"]
    assert (event.additions, event.deletions, len(event.diff_excerpt)) == (1, 2, 10)
    for bad in ({"title": "  "}, {"event_time": "bad"}):
        assert client.post("/api/review", json=sample | bad).status_code == 422
    result = client.post("/api/review", json=sample).json()
    assert result["dataset"] == "smoke" and result["model"] == "mock-review"
    assert len(result["documents"]) == config["retrieval"]["top_k"]
    assert result["risk_label"] == (
        "high" if result["risk_score"] >= result["threshold"] else "low"
    )
    cutoff = "2022-03-01T01:00:00+01:00"
    docs = client.post("/api/review", json=dict(sample, event_time=cutoff)).json()[
        "documents"
    ]
    assert docs and all(instant(d["available_at"]) < instant(cutoff) for d in docs)
    assert snapshot(tmp_path) == before


def test_checksum_even_after_warmup(smoke, tmp_path, monkeypatch):
    client, _, _ = smoke
    folder = tmp_path / "processed"
    for name in ("dataset.json", "documents.jsonl"):
        shutil.copy(folder / "smoke" / name, folder / name)

    def send():
        return client.post("/api/review", json={"title": "test", "diff": "+pass"})

    assert send().json()["dataset"] == "full"
    monkeypatch.setattr(
        demo.Index, "search", lambda *args: pytest.fail("retrieval before validation")
    )
    path = folder / "documents.jsonl"
    path.write_bytes(path.read_bytes() + b" ")
    assert "SHA256" in send().json()["message"]
    (folder / "dataset.json").unlink()
    assert send().status_code == 404
    path.unlink()
    (folder / "smoke/documents.jsonl").unlink()
    assert send().status_code == 404


def test_model_errors_and_recovery(smoke, tmp_path, monkeypatch):
    _, _, config = smoke
    client = TestClient(demo.create_app(config))

    def send():
        return client.post("/api/review", json={"title": "test", "diff": "-pass"})

    assert send().status_code == 404
    folder = tmp_path / "processed"
    for name in ("dataset.json", "documents.jsonl"):
        shutil.copy(folder / "smoke" / name, folder / name)
    for failure in (
        TimeoutError("timeout"),
        ConnectionError("offline"),
        ValueError("missing model"),
    ):

        def fail(*args, failure=failure):
            raise failure

        monkeypatch.setattr(demo, "Ollama", fail)
        response = send()
        assert (
            response.status_code >= 400
            and response.json()["error"] == type(failure).__name__
        )
    monkeypatch.setattr(
        demo,
        "Ollama",
        lambda section, seed: (
            MockModel(seed) if section == config["llm"] else MockEmbedder()
        ),
    )
    with monkeypatch.context() as patch:
        patch.setattr(MockModel, "generate", lambda *args: {})
        assert send().status_code == 502
    assert send().status_code == 200


def test_run_search_root_precedence(tmp_path, monkeypatch):
    config_path = tmp_path / "demo.yaml"
    config_path.write_text("data_root: configured\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for name in ("configured", "environment", "explicit"):
        run = tmp_path / name / "runs" / name
        run.mkdir(parents=True)
        write_json(run / "run.json", {"systems": [RAG]})

    def listed(*options):
        args = parser().parse_args(["demo", "--config", str(config_path), *options])
        client = TestClient(demo.create_app(load(args.config), args.runs_dir))
        response = client.get("/api/runs")
        assert response.status_code == 200
        return [item["name"] for item in response.json()]

    monkeypatch.delenv("PRRE_DATA_ROOT", raising=False)
    assert listed() == ["configured"]
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path / "environment"))
    assert listed() == ["environment"]
    assert listed("--runs-dir", str(tmp_path / "explicit")) == ["explicit"]
