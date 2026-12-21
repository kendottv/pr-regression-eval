"""Freeze adapter outputs and bind them to a verified raw snapshot."""

from collections import Counter
from dataclasses import asdict
from pathlib import Path

from .core.contracts import Document, DomainAdapter, Label, ReviewEvent
from .io import digest, read_json, rows, write_json, write_rows


def selection(config):
    return {key: config[key] for key in ("adapter", "eval", "diff_max_chars")}


def build(adapter: DomainAdapter, raw: Path, processed: Path, config: dict):
    manifest = raw / "manifest.json"
    for name, meta in read_json(manifest)["files"].items():
        if digest(raw / name) != meta["sha256"]:
            raise ValueError(f"Snapshot checksum mismatch: {name}")
    processed.mkdir(parents=True, exist_ok=True)
    labels = {label.pr_number: label for label in adapter.label_builder()}
    counts = Counter(label.label for label in labels.values())
    tables = {
        "labels": labels.values(),
        "events": (
            e for e in adapter.event_source() if labels[e.pr_number].label != "excluded_ambiguous"
        ),
        "documents": adapter.document_extractor(),
    }
    files = {}
    for name, records in tables.items():
        path = processed / f"{name}.jsonl"
        write_rows(path, (asdict(r) for r in records))
        files[path.name] = digest(path)
    info = {
        "selection": selection(config),
        "manifest_sha256": digest(manifest),
        "files": files,
        "counts": {k: counts[k] for k in ("positive", "negative", "excluded_ambiguous")},
    }
    write_json(processed / "dataset.json", info)
    return info


class Dataset:
    def __init__(self, processed: Path, manifest: Path, config: dict):
        self.path = processed
        self.info = read_json(processed / "dataset.json")
        if self.info["manifest_sha256"] != digest(manifest) or self.info["selection"] != selection(
            config
        ):
            raise ValueError("Snapshot or selection changed. Run build-dataset again.")
        for name, sha in self.info["files"].items():
            if digest(processed / name) != sha:
                raise ValueError(f"Processed checksum mismatch: {name}")

    def event_source(self):
        return (ReviewEvent(**r) for r in rows(self.path / "events.jsonl"))

    def document_extractor(self):
        return (Document(**r) for r in rows(self.path / "documents.jsonl"))

    def label_builder(self):
        return (Label(**r) for r in rows(self.path / "labels.jsonl"))
