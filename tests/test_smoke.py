import ast
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import prre.core
from prre.__main__ import main
from prre.config import DEFAULT_ROOT, load
from prre.core.audit import check_leakage
from prre.core.contracts import Document, Label, ReviewEvent
from prre.core.pipeline import replay
from prre.core.review import AGGREGATE, BASELINE, RAG, ROLES, SINGLE
from prre.io import digest, encode, instant, read_json, rows, write_json, write_rows
from prre.models import MockEmbedder, MockModel

SMOKE = ["smoke", "--config", "configs/smoke.yaml"]


@pytest.fixture
def smoke(tmp_path, monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("Smoke must not access a network or external process")

    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path))
    with monkeypatch.context() as offline:
        offline.setattr(socket.socket, "connect", reject)
        offline.setattr(socket, "getaddrinfo", reject)
        offline.setattr(subprocess, "Popen", reject)
        assert main(SMOKE) == 0
    return next((tmp_path / "runs").iterdir())


def test_config_root(tmp_path, monkeypatch):
    monkeypatch.delenv("PRRE_DATA_ROOT", raising=False)
    assert load()["data_root"] == DEFAULT_ROOT == r"D:\pr-regression-eval"
    assert load(Path("configs/smoke.yaml"))["data_root"] == ".prre-smoke"
    monkeypatch.setenv("PRRE_DATA_ROOT", str(tmp_path))
    assert load(Path("configs/full.yaml"))["data_root"] == str(tmp_path)


def test_smoke_contract_and_reproducibility(smoke, tmp_path):
    assert main(SMOKE) == 0
    (other,) = [d for d in smoke.parent.iterdir() if d != smoke]
    assert check_leakage(smoke) == check_leakage(other) == 4
    assert {d.name for d in tmp_path.iterdir()} == {
        "raw",
        "processed",
        "index",
        "models",
        "runs",
    }
    assert not (tmp_path / "raw/manifest.json").exists()
    meta = read_json(smoke / "run.json")
    assert meta["manifest_sha256"] == digest(tmp_path / "raw/smoke/manifest.json")
    assert meta["llm"]["version"] and meta["embedding"]["version"]
    config = yaml.safe_load((smoke / "config.snapshot.yaml").read_text(encoding="utf-8"))
    assert config["data_root"] == str(tmp_path)
    events = {e["event_id"]: e for e in rows(smoke / "events.jsonl")}
    assert {e["pr_number"] for e in events.values()} == {2, 3, 4, 8}
    for e in events.values():
        assert set(e) == {
            "event_id",
            "source",
            "repo",
            "pr_number",
            "event_time",
            "title",
            "body",
            "files",
            "additions",
            "deletions",
            "diff_excerpt",
        }
    hits = {}
    for record in rows(smoke / "retrievals.jsonl"):
        e = events[record["event_id"]]
        assert record["documents"]
        for d in record["documents"]:
            assert instant(d["available_at"]) < instant(e["event_time"])
            assert d["metadata"].get("pr_number") != e["pr_number"]
        hits[e["event_id"]] = {d["doc_id"] for d in record["documents"]}
    for system in [RAG, BASELINE]:

        def normalized(run, system=system):
            data = list(rows(run / f"predictions_{system}.jsonl"))
            assert [p["event_id"] for p in data] == list(events)
            for p in data:
                assert p["system"] == system
                assert 0 <= p["risk_score"] <= 1
                assert p["risk_label"] == (
                    "high" if p["risk_score"] >= config["threshold"] else "low"
                )
                assert set(p["evidence_ids"]) <= (hits[p["event_id"]] if system == RAG else set())
                assert p.pop("latency_ms") >= 0
            return encode(data).encode()

        assert normalized(smoke) == normalized(other)

    def metrics(run):
        result = read_json(run / "metrics.json")
        for stats in result.values():
            assert stats["n_positive"] == stats["n_negative"] == 2
            assert stats["n_invalid"] == 0
            assert stats.pop("peak_vram_mb") is None
            assert stats.pop("latency_ms_p50") <= stats.pop("latency_ms_p95")
        return result

    assert metrics(smoke) == metrics(other)


@pytest.mark.parametrize("attack", ["future", "missing", "citation"])
def test_standalone_audit_rejects_corruption(smoke, attack):
    path = smoke / (
        "predictions_baseline_llm.jsonl" if attack == "citation" else "retrievals.jsonl"
    )
    data = list(rows(path))
    if attack == "missing":
        data.pop()
    elif attack == "future":
        data[0]["documents"][0]["available_at"] = "2099-01-01"
    else:
        data[0]["evidence_ids"] = ["pr:1"]
    write_rows(path, data)
    result = subprocess.run(
        [sys.executable, "-m", "prre", "check-leakage", "--run", str(smoke)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 1 and "prre:" in result.stderr


def test_core_import_boundary():
    for file in Path(prre.core.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [getattr(node, "module", "") or ""] + [n.name for n in node.names]
                assert not any(
                    word in name.lower()
                    for name in modules
                    for word in ("adapters", "github", "pandas")
                ), (file, modules)


class FakeAdapter:
    def event_source(self):
        yield ReviewEvent(
            "test", "fake", "test", 9, "2023-01-01T00:00:00Z", "Example", "Text", [], 1, 2, ""
        )

    def document_extractor(self):
        past = "2022-01-01"
        yield Document("before", "note", past, "Example", {})
        yield Document("self", "note", past, "Example", {"pr_number": 9})
        yield Document("cause", "note", past, "Example", {})
        yield Document("alias", "note", past, "Example", {"source_ids": ["cause"]})
        yield Document("same", "note", "2023-01-01T08:00:00+08:00", "Example", {})
        yield Document("later", "note", "2023-01-02", "Example", {})

    def label_builder(self):
        yield Label(9, "positive", ["test"], "2023-02-01", ["cause"])


@pytest.mark.parametrize("blocked", ["self", "cause", "alias", "same", "later"])
def test_fake_adapter_smoke_and_audit(tmp_path, blocked):
    calls = []

    class Recorder(MockModel):
        def generate(self, role, payload):
            calls.append(role)
            if role == SINGLE:
                assert set(payload) == {"event"}
            return super().generate(role, payload)

    write_json(tmp_path / "manifest.json", {})
    replay(
        FakeAdapter(), Recorder(1), MockEmbedder(), load(), tmp_path, tmp_path / "db", smoke=True
    )
    assert calls == [*ROLES, AGGREGATE, SINGLE]
    assert check_leakage(tmp_path) == 1
    path = tmp_path / "retrievals.jsonl"
    (record,) = rows(path)
    assert [r["doc_id"] for r in record["documents"]] == ["before"]
    record["documents"].append(
        next(r for r in rows(tmp_path / "catalog.jsonl") if r["doc_id"] == blocked)
    )
    write_rows(path, [record])
    with pytest.raises(ValueError, match="Leaked"):
        check_leakage(tmp_path)


def test_hallucinated_citation_counted(tmp_path):
    class Invalid(MockModel):
        def generate(self, role, payload):
            return dict(super().generate(role, payload), evidence_ids=["invented"])

    write_json(tmp_path / "manifest.json", {})
    results = replay(
        FakeAdapter(), Invalid(1), MockEmbedder(), load(), tmp_path, tmp_path / "db", smoke=True
    )
    assert all(result["n_invalid"] == 1 for result in results.values())
    assert len(list(rows(tmp_path / "invalid.jsonl"))) == 2
