"""Replay both systems on one frozen evaluation cohort."""

from dataclasses import asdict
from pathlib import Path
from time import perf_counter

from ..io import digest, write_json, write_rows
from .audit import check_leakage
from .contracts import DomainAdapter, Embedder, Model
from .metrics import Vram, metrics
from .retrieval import Index
from .review import BASELINE, RAG, review


def reference(doc):
    return {
        "doc_id": doc.doc_id,
        "doc_type": doc.doc_type,
        "available_at": doc.available_at,
        "metadata": doc.metadata,
    }


def replay(
    adapter: DomainAdapter,
    model: Model,
    embedder: Embedder | None,
    config: dict,
    run: Path,
    index_path: Path,
    systems=(RAG, BASELINE),
    smoke=False,
):
    labels = {label.pr_number: label for label in adapter.label_builder()}
    events = [
        e for e in adapter.event_source() if labels[e.pr_number].label != "excluded_ambiguous"
    ]
    if not events:
        raise ValueError("No eligible events in the configured evaluation period")
    if len({e.event_id for e in events}) != len(events):
        raise ValueError("Duplicate event_id")
    write_rows(run / "events.jsonl", map(asdict, events))
    write_rows(run / "labels.jsonl", map(asdict, labels.values()))
    threshold = config["threshold"]
    results, failures = {}, []
    index = None
    if RAG in systems:
        if embedder is None:
            raise ValueError("RAG needs an embedder")
        index = Index(index_path, adapter.document_extractor(), embedder)
        if len({d.doc_id for d in index.docs}) != len(index.docs):
            raise ValueError("Duplicate doc_id")
    write_rows(run / "catalog.jsonl", map(reference, index.docs if index else []))
    retrievals = {e.event_id: [] for e in events}
    for system in systems:
        predictions, invalid = [], set()
        with Vram(enabled=not smoke) as sampler:
            for event in events:
                start = perf_counter()
                docs = []
                if system == RAG:
                    blocked = set(labels[event.pr_number].evidence_ids)
                    docs = index.search(event, blocked, config["retrieval"]["top_k"])
                    retrievals[event.event_id] = [reference(d) for d in docs]
                try:
                    output = review(model, system, event, docs)
                except (ValueError, TypeError, KeyError, OSError) as exc:
                    invalid.add(event.event_id)
                    failures.append(
                        {"event_id": event.event_id, "system": system, "error": str(exc)}
                    )
                    output = {
                        "risk_score": 0.0,
                        "rationale": "Invalid model response",
                        "evidence_ids": [],
                    }
                elapsed = (perf_counter() - start) * 1000
                high = event.event_id not in invalid and output["risk_score"] >= threshold
                predictions.append(
                    dict(
                        event_id=event.event_id,
                        pr_number=event.pr_number,
                        system=system,
                        model=model.name,
                        latency_ms=elapsed,
                        risk_label="high" if high else "low",
                        **output,
                    )
                )
        write_rows(run / f"predictions_{system}.jsonl", predictions)
        results[system] = metrics(predictions, labels, threshold, invalid, sampler)

    write_rows(
        run / "retrievals.jsonl", ({"event_id": k, "documents": v} for k, v in retrievals.items())
    )
    write_rows(run / "invalid.jsonl", failures)
    checksums = {
        name: digest(run / name) for name in ("events.jsonl", "labels.jsonl", "catalog.jsonl")
    }
    write_json(
        run / "run.json",
        {
            "systems": systems,
            "checksums": checksums,
            "manifest_sha256": digest(run / "manifest.json"),
            "llm": {"model": model.name, "version": model.version},
            "embedding": {"model": embedder.name, "version": embedder.version}
            if embedder
            else None,
        },
    )
    check_leakage(run)
    write_json(run / "metrics.json", results)
    return results
