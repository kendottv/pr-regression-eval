"""Classify revert commits from the full graph, using main's first parent chain."""

import re
import subprocess
from collections import Counter
from pathlib import Path

REVERT = re.compile(r"\bThis reverts commit ([a-fA-F0-9]{7,40})\b")
PR_SUFFIX = re.compile(r"\(#(\d+)\)\s*$")
PIN = "4df45fc08a4dc25364f0c97fdf080666e8060836"
REFERENCE = {"a": 229, "reachable": 146, "abcd": 114}
COUNT_KEYS = ("a", "ab", "abcd", "target_reachable_not_first_parent")


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args], encoding="utf-8", errors="replace"
    )


def classify(repo: Path, head: str, merges: dict[str, dict]):
    first = set(git(repo, "rev-list", "--first-parent", head).splitlines())
    log = git(repo, "log", "-z", "--format=%H%x00%cI%x00%s%x00%b", head)
    fields = iter(log.split("\0")[:-1])
    commits = {
        sha: (date, title, body) for sha, date, title, body in zip(*[fields] * 4, strict=True)
    }

    def number(sha):
        if sha in merges:
            return merges[sha]["pr_number"]
        match = PR_SUFFIX.search(commits.get(sha, ("", "", ""))[1])
        return int(match[1]) if match else None

    included, excluded = [], []
    ab = 0
    reachable_off_chain = 0
    for sha, (date, title, body) in commits.items():
        match = REVERT.search(body)
        if not match:
            continue
        target = match[1].lower()
        if len(target) < 40:
            matches = [s for s in commits if s.startswith(target)]
            if len(matches) == 1:
                target = matches[0]
        link = {
            "revert_sha": sha,
            "revert_pr_number": number(sha),
            "revert_time": merges.get(sha, {}).get("merged_at") or date,
            "reverted_sha": target,
            "reverted_pr_number": number(target),
        }
        ab += target in first
        if target not in first:
            # The full log also includes commits reached through a merge's other parents.
            reachable_off_chain += target in commits
            reason = "target_not_first_parent"
        elif not title.startswith("Revert"):
            reason = "title_not_revert"
        elif sha not in first:
            reason = "revert_not_first_parent"
        else:
            included.append(link)
            continue
        excluded.append(dict(link, exclude_reason=reason))
    stats = {
        "a": len(included) + len(excluded),
        "ab": ab,
        "target_reachable_not_first_parent": reachable_off_chain,
        "abcd": len(included),
        "excluded": dict(Counter(row["exclude_reason"] for row in excluded)),
    }
    return included, excluded, stats


def reference_counts(repo: Path, head: str, counts: dict):
    """Separate graph changes from classification differences when the pin is reachable."""
    if head == PIN:
        return {key: counts[key] for key in COUNT_KEYS}
    # Query reachable SHAs only. An unknown object in a partial clone can trigger a lazy fetch.
    if PIN not in git(repo, "rev-list", head).splitlines():
        return None
    _, _, pinned = classify(repo, PIN, {})
    return {key: pinned[key] for key in COUNT_KEYS}


def comparison(head: str, counts: dict) -> str:
    """Compare the reference's reachable targets separately from the strict (b) test."""
    at_pin = head.startswith(PIN[:8])
    pinned = counts if at_pin else counts.get("reference_recomputed")
    lines = []
    if not pinned:
        lines.append("Reference 4df45fc0 is unavailable in this history. Cannot isolate revision drift.")
    elif not at_pin:
        delta = {k: counts[k] - pinned[k] for k in ("a", "ab", "abcd")}
        lines.append(f"Delta due to history since 4df45fc0 {delta}.")

    sample = pinned or counts
    revision = PIN[:8] if pinned else head[:8]
    off_chain = sample.get("target_reachable_not_first_parent")
    if off_chain is None and pinned and sample["a"] == REFERENCE["a"]:
        # Older manifests at the pin stored only the strict count. Attribute the
        # broader number to the reference instead of reporting it as a new measurement.
        off_chain = REFERENCE["reachable"] - sample["ab"]
        lines.append("Reachability for this older snapshot comes from the reference.")
    if off_chain is None or off_chain < 0:
        lines.append("This snapshot predates the reachability breakdown. Rerun fetch to recompute it.")
    else:
        reachable = sample["ab"] + off_chain
        lines.append(
            f"At {revision}, {reachable} rows have targets reachable from main. "
            f"Of these, {off_chain} rows have targets outside main's first-parent chain. "
            f"AC-3 (b) excludes those rows, leaving {reachable} - {off_chain} = {sample['ab']}. "
            f"The reference count of {REFERENCE['reachable']} uses reachability across all parents."
        )
        comparable = {"a": sample["a"], "reachable": reachable, "abcd": sample["abcd"]}
        delta = {k: comparable[k] - v for k, v in REFERENCE.items() if comparable[k] != v}
        if delta:
            lines.append(f"Delta vs 229/146/114 using the same reachability rule {delta}.")
    lines.append(f"Exclusions by reason {counts['excluded']}.")
    return " ".join(lines)
