"""Read-only joins over a saved evaluation."""

from .core.audit import check_leakage
from .core.review import BASELINE, RAG
from .io import read_json, rows

SYSTEMS = (RAG, BASELINE)


def report(run):
    path = run / "report.md"
    return path.read_text(encoding="utf-8") if path.is_file() else None


def summary(run, meta):
    try:
        audit = {"passed": True, "count": check_leakage(run)}
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        audit = {"passed": False, "reason": str(exc)}
    return {
        "run": meta,
        "metrics": read_json(run / "metrics.json"),
        "report": report(run),
        "leakage": audit,
        "invalid_available": (run / "invalid.jsonl").is_file(),
    }


def optional(path):
    return rows(path) if path.is_file() else ()


def predictions(run, system, threshold):
    labels = {r["pr_number"]: r["label"] for r in rows(run / "labels.jsonl")}
    invalid = {
        r["event_id"] for r in optional(run / "invalid.jsonl") if r["system"] == system
    }
    scores = {r["event_id"]: r for r in optional(run / f"predictions_{system}.jsonl")}
    tp = fp = tn = fn = 0
    events = []
    for event in rows(run / "events.jsonl"):
        row = {k: event[k] for k in ("event_id", "pr_number", "title", "event_time")}
        events.append(row)
        row["label"] = labels[row["pr_number"]]
        prediction = scores.get(row["event_id"])
        if not prediction:
            continue
        bad = (
            row["event_id"] in invalid
            or prediction["rationale"] == "Invalid model response"
        )
        high = not bad and prediction["risk_score"] >= threshold
        row.update(
            risk_score=prediction["risk_score"],
            risk_label=prediction["risk_label"],
            invalid=bad,
            flagged=high,
        )
        if row["label"] == "positive":
            tp += high
            fn += not high
        elif not bad:
            fp += high
            tn += not high
    flagged = tp + fp
    positives = tp + fn
    metrics = {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "flagged": flagged,
        "precision": tp / (flagged or 1),
        "recall": tp / (positives or 1),
        "f1": 2 * tp / (flagged + positives or 1),
    }
    return {
        "events": events,
        "metrics": metrics if scores else None,
        "threshold": threshold,
    }


def find(path, key, value):
    return next((r for r in optional(path) if r[key] == value), None)


def detail(run, systems, eid):
    event = find(run / "events.jsonl", "event_id", eid)
    if not event:
        return None
    label = find(run / "labels.jsonl", "pr_number", event["pr_number"])
    predictions = {
        s: find(run / f"predictions_{s}.jsonl", "event_id", eid) for s in systems
    }
    result = find(run / "retrievals.jsonl", "event_id", eid)
    docs = result["documents"] if result else None
    missing = {d["doc_id"] for d in docs or []}
    texts = {}
    processed = run.parent.parent / "processed"
    for folder in (processed, processed / "smoke"):
        if not missing:
            break
        for doc in optional(folder / "documents.jsonl"):
            key = doc["doc_id"]
            if key in missing:
                texts[key] = doc["text"]
                missing.remove(key)
                if not missing:
                    break
    for doc in docs or []:
        doc["text"] = texts.get(doc["doc_id"])
    return {
        "event": event,
        "label": label,
        "predictions": predictions,
        "documents": docs,
    }
