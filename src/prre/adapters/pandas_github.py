"""pandas-specific evidence, labeling and replay projections."""

import re
from collections import defaultdict
from pathlib import Path

from ..core.contracts import Document, Label, ReviewEvent
from ..io import instant, rows

REPO = "pandas-dev/pandas"
REFERENCE = re.compile(r"(?<![\w/])#(\d+)\b")
CAUSE = re.compile(
    r"\b(?:regression\s+from|caused\s+by|introduced\s+by|since)"
    r"\s*:?\s*(?:PR\s*)?#(\d+)\b",
    re.IGNORECASE,
)
BISECT = re.compile(
    r"\b(?:git\s+)?bisect(?:ed|ing|ion)?\b"
    r"(?:\s+(?:points?\s+to|to|result|shows?|found|identified|PR|is))*\s*[:=-]?\s*"
    r"(?:PR\s*)?#(\d+)\b",
    re.IGNORECASE,
)


BAD_COMMIT = re.compile(
    r"\b(?:git\s+)?bisect(?:ed|ing|ion)?\b[^#\n]{0,120}\bfirst bad commit\b"
    r"[^#]{0,200}\(#(\d+)\)",
    re.IGNORECASE,
)


def references(body: str):
    body = re.sub(r"https?://github\.com/pandas-dev/pandas/(?:pull|issues)/(\d+)", r"#\1", body)
    causes = {int(n) for pattern in (CAUSE, BISECT, BAD_COMMIT) for n in pattern.findall(body)}
    return causes, {int(n) for n in REFERENCE.findall(body)} - causes


def regression_dates(events):
    dates = {}
    for row in events:
        if row["event"] == "labeled" and row["label"].casefold() == "regression":
            n, time = row["issue_number"], row["created_at"]
            if n not in dates or instant(time) < instant(dates[n]):
                dates[n] = time
    return dates


def safe_text(row, cutoff):
    # REST exposes the current revision. Suppress mutable text if it may be newer.
    if row.get("updated_at") and instant(row["updated_at"]) > instant(cutoff):
        return "", ""
    return row["title"], row["body"] or ""


class PandasGitHub:
    def __init__(self, raw: Path, config: dict):
        self.raw = raw
        self.start = instant(config["eval"]["start"])
        end = config["eval"]["end"]
        self.end = instant(end) if end else None
        self.limit = config["diff_max_chars"]
        self.regressions = regression_dates(self.table("label_events"))

    def table(self, name):
        return rows(self.raw / f"{name}.jsonl")

    def candidates(self):
        for pr in self.table("prs"):
            t = instant(pr["created_at"])
            if pr["merged_at"] and self.start <= t and (not self.end or t < self.end):
                yield pr

    def label_builder(self):
        positive = defaultdict(list)
        ambiguous = defaultdict(set)
        revert_prs = set()
        revert_numbers = set()
        reverted = defaultdict(list)
        uncertain = defaultdict(set)
        for link in self.table("revert_links"):
            sha = link["revert_sha"]
            revert_prs.add(sha)
            revert_numbers.add(link["revert_pr_number"])
            reverted[link["reverted_sha"]].append(
                (link["revert_time"], "reverted", f"revert:{sha}")
            )
        for link in self.table("revert_links_excluded"):
            ref = "excluded:" + link["revert_sha"]
            uncertain[link["reverted_sha"]].add(ref)
            if link["reverted_pr_number"] is not None:
                ambiguous[link["reverted_pr_number"]].add(ref)
        for issue in self.table("issues"):
            number = issue["issue_number"]
            date = self.regressions.get(number)
            if not date:
                continue
            causes, others = references(issue["body"] or "")
            for n in causes:
                positive[n].append((date, "regression_issue", f"issue:{number}"))
            for n in others:
                ambiguous[n].add(f"issue:{number}")

        for pr in self.candidates():
            n, sha = pr["pr_number"], pr["merge_commit_sha"]
            evidence = positive[n] + reverted[sha]
            exclusions = ambiguous[n] | uncertain[sha]
            if (
                sha in revert_prs
                or n in revert_numbers
                or re.match(r"Revert\b", pr["title"], re.IGNORECASE)
            ):
                exclusions.add(f"pr:{n}")
            if evidence:
                evidence.sort(key=lambda x: instant(x[0]))
                yield Label(
                    n,
                    "positive",
                    sorted({e[1] for e in evidence}),
                    evidence[0][0],
                    [e[2] for e in evidence],
                )
            elif exclusions:
                yield Label(n, "excluded_ambiguous", [], None, sorted(exclusions))
            else:
                yield Label(n, "negative", [], None, [])

    def event_source(self):
        for pr in self.candidates():
            n = pr["pr_number"]
            title, body = safe_text(pr, pr["merged_at"])
            yield ReviewEvent(
                f"{REPO}#{n}",
                "github",
                REPO,
                n,
                pr["created_at"],
                title,
                body,
                pr["files"],
                pr["additions"],
                pr["deletions"],
                pr.get("diff", "")[: self.limit],
            )

    def document_extractor(self):
        origins = {r["revert_sha"]: "revert:" + r["revert_sha"] for r in self.table("revert_links")}
        for pr in self.table("prs"):
            if pr["merged_at"]:
                n = pr["pr_number"]
                title, body = safe_text(pr, pr["merged_at"])
                text = "\n".join([title, body, *pr["files"]])
                metadata = {"pr_number": n}
                if origin := origins.get(pr["merge_commit_sha"]):
                    metadata["source_ids"] = [origin]
                yield Document(f"pr:{n}", "pr", pr["merged_at"], text, metadata)
        for issue in self.table("issues"):
            n = issue["issue_number"]
            title, body = safe_text(issue, issue["created_at"])
            yield Document(
                f"issue:{n}",
                "issue",
                issue["created_at"],
                f"Issue #{n} {title}\n{body}",
                {"issue_number": n},
            )
            if n in self.regressions:
                yield Document(
                    f"regression:{n}",
                    "label",
                    self.regressions[n],
                    f"Regression label on issue #{n}",
                    {"issue_number": n, "source_ids": [f"issue:{n}"]},
                )
        for link in self.table("revert_links"):
            source, target = link["revert_pr_number"], link["reverted_pr_number"]
            yield Document(
                "revert:" + link["revert_sha"],
                "revert",
                link["revert_time"],
                f"PR #{source} reverted PR #{target} ({link['reverted_sha']})",
                {"pr_number": source, "target_pr_number": target},
            )
