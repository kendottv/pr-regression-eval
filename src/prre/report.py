from .adapters.history import comparison
from .core.review import BASELINE, RAG
from .io import read_json, rows


def report(run, config, results, counts, smoke):
    manifest = read_json(run / "manifest.json")
    meta = read_json(run / "run.json")
    stats = manifest["revert_counts"]
    p, n = counts["positive"], counts["negative"]
    period = config["eval"]
    lines = [
        "# PR regression evaluation" + (" (synthetic smoke)" if smoke else ""),
        "",
        f"- {manifest['repo']} at {manifest['git_head']}, fetched {manifest['fetched_at']}",
        f"- Manifest SHA-256 {meta['manifest_sha256']}",
        f"- Created in [{period['start']}, {period['end'] or 'snapshot'}), UTC",
        f"- LLM {meta['llm']['model']} ({meta['llm']['version']})",
    ]
    if emb := meta["embedding"]:
        lines.append(f"- Embedding {emb['model']} ({emb['version']})")
    lines.extend(
        [
            (
                f"- {p} positive, {n} negative, {counts['excluded_ambiguous']} excluded. "
                f"Positive fraction {p / (n + p):.2%}."
            ),
            f"- AC-3 (a) {stats['a']}, (a)(b) {stats['ab']}, (a)-(d) {stats['abcd']}",
            "Synthetic data only." if smoke else comparison(manifest["git_head"], stats),
            "",
            "## Results",
            "",
            "| Metric | " + " | ".join(results) + " |",
            "|---|" + "---:|" * len(results),
        ]
    )
    for key in next(iter(results.values())):
        values = [r[key] for r in results.values()]
        lines.append(
            f"| {key} | "
            + " | ".join(
                f"{v:.5f}" if isinstance(v, float) else str(v) if v is not None else "N/A"
                for v in values
            )
            + " |"
        )
    if RAG in results and BASELINE in results:
        lines.extend(["", "RAG minus baseline", ""])
        for key in ("precision", "recall", "f1", "pr_auc", "latency_ms_p50", "latency_ms_p95"):
            lines.append(f"- {key} {results[RAG][key] - results[BASELINE][key]:+.5f}")
    lines.extend(
        [
            "",
            (
                "PR-AUC uses average precision. Invalid responses cannot earn credit. "
                "Positive cases with invalid responses remain in the recall denominator."
            ),
            "Small positive counts can make comparisons unstable.",
            "Replay uses merged file changes and available REST text. Opening diffs may differ.",
            "",
            "## Regression attribution sample for manual review",
            "",
        ]
    )
    sample = [r for r in rows(run / "labels.jsonl") if "regression_issue" in r["positive_reason"]]
    for label in sample[:10]:
        references = ", ".join(label["evidence_ids"])
        if not smoke:
            base = f"https://github.com/{manifest['repo']}/issues/"
            references = ", ".join(
                f"[{key}]({base}{key.split(':')[1]})" if key.startswith("issue:") else key
                for key in label["evidence_ids"]
            )
        lines.append(f"- PR #{label['pr_number']} <- {references}")
    if not sample:
        lines.append("No attributed cases.")
    (run / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
