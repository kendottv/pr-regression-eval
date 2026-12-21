"""Recheck persisted evidence, independently of the search implementation."""

from pathlib import Path

from ..io import digest, instant, read_json, rows
from .retrieval import forbidden


def check_leakage(run: Path) -> int:
    meta = read_json(run / "run.json")
    for name in ("events.jsonl", "labels.jsonl", "catalog.jsonl"):
        if digest(run / name) != meta["checksums"][name]:
            raise ValueError(f"Audit input changed: {name}")
    events = {e["event_id"]: e for e in rows(run / "events.jsonl")}
    labels = {r["pr_number"]: set(r["evidence_ids"]) for r in rows(run / "labels.jsonl")}
    catalog = {d["doc_id"]: d for d in rows(run / "catalog.jsonl")}
    seen = {}
    for record in rows(run / "retrievals.jsonl"):
        eid = record["event_id"]
        if eid in seen or eid not in events:
            raise ValueError(f"Unexpected or duplicate retrieval: {eid}")
        event = events[eid]
        n = event["pr_number"]
        seen[eid] = set()
        for hit in record["documents"]:
            key = hit["doc_id"]
            doc = catalog.get(key)
            if (
                not doc
                or hit != doc
                or key in seen[eid]
                or instant(hit["available_at"]) >= instant(event["event_time"])
                or forbidden(key, doc["metadata"], n, labels[n])
            ):
                raise ValueError(f"Leaked or inconsistent evidence: {eid} / {key}")
            seen[eid].add(key)
    if not events or seen.keys() != events.keys():
        raise ValueError("Incomplete retrieval log")
    for system in meta["systems"]:
        completed = set()
        for row in rows(run / f"predictions_{system}.jsonl"):
            eid = row["event_id"]
            allowed = seen[eid] if system == "rag_multi_agent" else set()
            if (
                eid in completed
                or row["system"] != system
                or row["pr_number"] != events[eid]["pr_number"]
                or not allowed.issuperset(row["evidence_ids"])
            ):
                raise ValueError(f"Inconsistent prediction: {eid}")
            completed.add(eid)
        if completed != events.keys():
            raise ValueError(f"Incomplete predictions: {system}")
    return len(events)
