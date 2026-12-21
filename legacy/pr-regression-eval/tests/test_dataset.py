import pytest

from prre.adapters.pandas_github import PandasGitHub, references, regression_dates
from prre.config import load
from prre.dataset import build
from prre.fixture import smoke_snapshot
from prre.io import rows, write_rows


@pytest.mark.parametrize(
    "phrase",
    [
        "Regression from",
        "caused by",
        "INTRODUCED BY",
        "since",
        "since PR",
        "git bisect points to",
        "bisected to PR",
        "bisect result:",
    ],
)
def test_attribution(phrase):
    assert references(f"{phrase} #23; fixed by #45, related to PR #67") == ({23}, {45, 67})
    assert references("since https://github.com/pandas-dev/pandas/pull/98") == ({98}, set())
    assert references("another/project#12") == (set(), set())


def test_label_timeline():
    events = [
        {"label": "Regression", "issue_number": 1, "created_at": f"2023-01-0{n}", "event": kind}
        for n, kind in [(4, "labeled"), (1, "unlabeled"), (2, "labeled")]
    ]
    assert regression_dates(events) == {1: "2023-01-02"}


def test_dataset(tmp_path):
    smoke_snapshot(tmp_path)
    cfg = load()
    cfg["diff_max_chars"] = 8
    adapter = PandasGitHub(tmp_path, cfg)
    info = build(adapter, tmp_path, tmp_path / "processed", cfg)
    assert info["counts"] == {"positive": 2, "negative": 2, "excluded_ambiguous": 3}
    labels = {r.pr_number: r for r in adapter.label_builder()}
    assert labels[2].positive_reason == ["reverted"]
    assert labels[2].known_at == "2023-01-05T14:00:00Z"
    assert labels[4].positive_reason == ["regression_issue"]
    assert labels[4].known_at == "2023-01-06T12:00:00Z"
    assert all(labels[n].label == "excluded_ambiguous" for n in [5, 6, 7])
    docs = {r.doc_id: r for r in adapter.document_extractor()}
    assert docs["pr:2"].available_at == "2023-01-02T14:00:00Z"
    assert docs["issue:11"].available_at == "2023-01-05T18:00:00Z"
    assert docs["regression:11"].available_at == labels[4].known_at
    assert docs[labels[2].evidence_ids[0]].available_at == labels[2].known_at
    assert "Regression" not in docs["issue:11"].text
    event = next(adapter.event_source())
    assert event.event_time == "2023-01-02T12:00:00Z" and len(event.diff_excerpt) == 8
    write_rows(tmp_path / "label_events.jsonl", [])
    assert list(PandasGitHub(tmp_path, cfg).label_builder())[2].label == "negative"
    with pytest.raises(ValueError, match="checksum"):
        build(adapter, tmp_path, tmp_path / "processed", cfg)


def test_multiple_sources_and_edited_text(tmp_path):
    smoke_snapshot(tmp_path)
    prs = list(rows(tmp_path / "prs.jsonl"))
    prs[1].update(updated_at="2024-01-01", body="Edited after merge", title="Reverted")
    write_rows(tmp_path / "prs.jsonl", prs)
    issues = list(rows(tmp_path / "issues.jsonl"))
    issues[1]["body"] = "Since #2"
    write_rows(tmp_path / "issues.jsonl", issues)
    adapter = PandasGitHub(tmp_path, load())
    label = next(adapter.label_builder())
    assert set(label.positive_reason) == {"reverted", "regression_issue"}
    assert len(label.evidence_ids) == 2
    assert label.known_at == "2023-01-05T14:00:00Z"
    assert next(adapter.event_source()).body == ""


def test_bisect_output():
    assert references("git bisect: abc123 first bad commit\nFix array logic (#34)") == ({34}, set())
