"""The only network ingestion path. Cache complete API pages atomically."""

import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib import error, request

from ..io import digest, read_json, rows, write_json, write_rows
from .history import classify, git, reference_counts
from .pandas_github import REPO


class GitHub:
    def __init__(self, cache: Path):
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)

    def get(self, route):
        path = self.cache / (hashlib.sha256(route.encode()).hexdigest() + ".json")
        if path.exists():
            return read_json(path)
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "prre-v1"}
        if token := os.getenv("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
        req = request.Request(f"https://api.github.com/repos/{REPO}/{route}", headers=headers)
        try:
            with request.urlopen(req, timeout=90) as response:
                data = json.load(response)
        except error.HTTPError as exc:
            reset = exc.headers.get("X-RateLimit-Reset", "unknown")
            raise RuntimeError(
                f"{route}: HTTP {exc.code}, rate reset (epoch) {reset}. Rerun fetch to resume."
            ) from exc
        write_json(path, data)
        return data

    def pages(self, route):
        sep = "&" if "?" in route else "?"
        page = 1
        while True:
            batch = self.get(f"{route}{sep}per_page=100&page={page}")
            yield from batch
            if len(batch) < 100:
                break
            page += 1


def details(item):
    return {
        "title": item["title"],
        "body": item["body"] or "",
        "created_at": item["created_at"],
        "updated_at": item.get("updated_at"),
        "labels": [x["name"] for x in item["labels"]],
    }


def pulls(api, items, cutoff):
    for item in items:
        marker = item.get("pull_request")
        if marker is None or marker.get("merged_at", True) is None:
            continue
        n = item["number"]
        pr = api.get(f"pulls/{n}")
        if not pr["merged_at"] or pr["merged_at"] > cutoff:
            continue
        files = list(api.pages(f"pulls/{n}/files"))
        if len(files) != pr["changed_files"]:
            raise ValueError(f"Incomplete files for PR {n} ({len(files)}/{pr['changed_files']})")
        # GitHub returns unified patch hunks for text files, no patch for binary files.
        diff = "\n".join(f"+++ {f['filename']}\n{f.get('patch', '')}" for f in files)
        yield dict(
            details(pr),
            pr_number=n,
            merged_at=pr["merged_at"],
            merge_commit_sha=pr["merge_commit_sha"],
            additions=pr["additions"],
            deletions=pr["deletions"],
            files=[f["filename"] for f in files],
            diff=diff,
        )


def events(api, issues, cutoff):
    for issue in issues:
        n = issue["issue_number"]
        for e in api.pages(f"issues/{n}/events"):
            if e["event"] in ("labeled", "unlabeled") and e["created_at"] <= cutoff:
                yield {
                    "issue_number": n,
                    "label": e["label"]["name"],
                    "event": e["event"],
                    "created_at": e["created_at"],
                }


def snapshot(raw: Path, head: str, when: str, tables: dict, stats: dict) -> dict:
    files = {}
    for name, records in tables.items():
        path = raw / (name + ".jsonl")
        count = write_rows(path, records)
        files[path.name] = {"sha256": digest(path), "count": count}
    manifest = {
        "repo": REPO,
        "git_head": head,
        "fetched_at": when,
        "files": files,
        "revert_counts": stats,
    }
    write_json(raw / "manifest.json", manifest)
    return manifest


def fetch(raw: Path):
    repo = raw / "pandas-dev_pandas"
    progress = raw / "fetch_in_progress.json"
    if progress.exists():
        state = read_json(progress)
    else:
        if repo.exists():
            git(repo, "fetch", "origin", "+refs/heads/main:refs/heads/main")
        else:
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--bare",
                    "--single-branch",
                    "--branch",
                    "main",
                    "--filter=blob:none",
                    f"https://github.com/{REPO}.git",
                    str(repo),
                ],
                check=True,
            )
        state = {
            "head": git(repo, "rev-parse", "refs/heads/main").strip(),
            "when": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        write_json(progress, state)
    head, when = state["head"], state["when"]
    api = GitHub(raw / "cache" / when.replace(":", ""))

    # Ascending creation order keeps older pages stable during long downloads.
    def items():
        for item in api.pages("issues?state=all&sort=created&direction=asc"):
            if item["created_at"] > when:
                break
            yield item

    cache = api.cache / "prs.jsonl"
    if not cache.exists():
        write_rows(cache, pulls(api, items(), when))
    merges = {
        p["merge_commit_sha"]: {"pr_number": p["pr_number"], "merged_at": p["merged_at"]}
        for p in rows(cache)
    }
    accepted, excluded, stats = classify(repo, head, merges)
    stats["reference_recomputed"] = reference_counts(repo, head, stats)
    issues = [
        dict(details(i), issue_number=i["number"], closed_at=i["closed_at"])
        for i in items()
        if "pull_request" not in i
    ]
    # A rate limit on the final event page must not invalidate the previous snapshot.
    event_cache = api.cache / "label_events.jsonl"
    write_rows(event_cache, events(api, issues, when))
    manifest = snapshot(
        raw,
        head,
        when,
        {
            "prs": rows(cache),
            "issues": issues,
            "label_events": rows(event_cache),
            "revert_links": accepted,
            "revert_links_excluded": excluded,
        },
        stats,
    )
    progress.unlink()
    return manifest
