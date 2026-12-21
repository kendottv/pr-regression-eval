"""The only network ingestion path. Cache complete API pages atomically."""

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from http.client import RemoteDisconnected
from pathlib import Path
from urllib import error, request
from urllib.parse import urljoin

from ..io import digest, read_json, rows, write_json, write_rows
from .history import classify, git, reference_counts
from .pandas_github import REPO

API_ROOT = f"https://api.github.com/repos/{REPO}/"
NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel\s*=\s*"next"', re.IGNORECASE)
MAX_RETRIES = 4


class GitHub:
    def __init__(self, cache: Path):
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)

    def _cache_path(self, key):
        return self.cache / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def _download(self, url):
        # Only send the token to GitHub, including when following cached links.
        if not url.startswith("https://api.github.com/"):
            raise ValueError("Unexpected GitHub API URL")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "prre-v1"}
        if token := os.getenv("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
        req = request.Request(url, headers=headers)
        for attempt in range(MAX_RETRIES + 1):
            try:
                with request.urlopen(req, timeout=90) as response:
                    data = json.load(response)
                    match = NEXT_LINK.search(response.headers.get("Link", ""))
                    return data, urljoin(url, match[1]) if match else None
            except error.HTTPError as exc:
                exc.close()
                if exc.code in (403, 429):
                    reset = exc.headers.get("X-RateLimit-Reset", "unknown")
                    raise RuntimeError(
                        f"{url}: HTTP {exc.code}, rate reset (epoch) {reset}. Rerun fetch to resume."
                    ) from exc
                if exc.code not in (502, 503, 504) or attempt == MAX_RETRIES:
                    raise RuntimeError(f"{url}: HTTP {exc.code}. Rerun fetch to resume.") from exc
            except (RemoteDisconnected, error.URLError, TimeoutError):
                if attempt == MAX_RETRIES:
                    raise
            time.sleep(2**attempt)

    def get(self, route):
        path = self._cache_path(route)
        if path.exists():
            return read_json(path)
        data, _ = self._download(urljoin(API_ROOT, route))
        write_json(path, data)
        return data

    def pages(self, route):
        sep = "&" if "?" in route else "?"
        first = f"{route}{sep}per_page=100"
        url = urljoin(API_ROOT, first)
        # Keep the old first-page cache key. Full legacy lists have no cursor
        # and must be refreshed once to avoid silently truncating the snapshot.
        path = self._cache_path(first + "&page=1")
        seen = set()
        while url:
            if url in seen:
                raise RuntimeError(f"Repeated GitHub pagination link: {url}")
            seen.add(url)
            entry = read_json(path) if path.exists() else None
            if isinstance(entry, list) and len(entry) < 100:
                yield from entry
                return
            if not isinstance(entry, dict):
                data, next_url = self._download(url)
                entry = {"body": data, "next_url": next_url}
                write_json(path, entry)
            yield from entry["body"]
            url = entry["next_url"]
            if url:
                path = self._cache_path(url)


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
        unique_files = list(dict.fromkeys(f["filename"] for f in files))
        expected = min(pr["changed_files"], 3000)  # GitHub caps the PR files endpoint.
        if len(unique_files) < expected:
            raise ValueError(f"Incomplete files for PR {n} ({len(unique_files)}/{expected})")
        # Repeated filenames can carry distinct patch hunks.
        diff = "\n".join(f"+++ {f['filename']}\n{f.get('patch', '')}" for f in files)
        yield dict(
            details(pr),
            pr_number=n,
            merged_at=pr["merged_at"],
            merge_commit_sha=pr["merge_commit_sha"],
            additions=pr["additions"],
            deletions=pr["deletions"],
            files=unique_files,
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
