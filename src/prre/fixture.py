"""Small fixed snapshot. Keep smoke artifacts separate from a real fetch."""

from .adapters.fetch import snapshot


def smoke_snapshot(raw):
    raw.mkdir(parents=True, exist_ok=True)

    def pr(n, title, deleted, year=2023):
        return {
            "pr_number": n,
            "title": title,
            "body": "Adjust handling of missing values.",
            "created_at": f"{year}-01-{n:02}T12:00:00Z",
            "merged_at": f"{year}-01-{n:02}T14:00:00Z",
            "merge_commit_sha": f"{n:040x}",
            "files": ["arrays.py"],
            "additions": 10,
            "deletions": deleted,
            "labels": ["Changes"],
            "diff": "@@ -1 +1 @@\n-return a\n+return a.copy()",
        }

    def issue(n, body, date):
        return {
            "issue_number": n,
            "title": "Missing values in arrays",
            "body": body,
            "created_at": date,
            "closed_at": None,
            "labels": ["Regression"],
        }

    prs = [
        pr(1, "Array copies", 2, 2022),
        pr(2, "Change array indexing", 50),
        pr(3, "Document arrays", 1),
        pr(4, "Alter missing value semantics", 27),
        pr(5, "Revert array indexing", 12),
        pr(6, "Fix missing values", 4),
        pr(7, "Test copies", 3),
        pr(8, "Preserve array metadata", 4),
    ]
    issues = [
        issue(10, "Array regression", "2022-03-01T00:00:00Z"),
        issue(11, "Introduced by #4. See also #6.", "2023-01-05T18:00:00Z"),
    ]
    events = [
        {"issue_number": n, "label": "Regression", "event": "labeled", "created_at": t}
        for n, t in [(10, "2022-04-01T00:00:00Z"), (11, "2023-01-06T12:00:00Z")]
    ]
    link = {
        "revert_sha": prs[4]["merge_commit_sha"],
        "revert_pr_number": 5,
        "reverted_sha": prs[1]["merge_commit_sha"],
        "reverted_pr_number": 2,
        "revert_time": prs[4]["merged_at"],
    }
    excluded = {
        "revert_sha": "e" * 40,
        "reverted_sha": prs[6]["merge_commit_sha"],
        "revert_pr_number": None,
        "reverted_pr_number": 7,
        "revert_time": "2023-02-01T00:00:00Z",
        "exclude_reason": "title_not_revert",
    }
    return snapshot(
        raw,
        "0" * 40,
        "2024-01-01T00:00:00Z",
        {
            "prs": prs,
            "issues": issues,
            "label_events": events,
            "revert_links": [link],
            "revert_links_excluded": [excluded],
        },
        {
            "a": 2,
            "ab": 2,
            "target_reachable_not_first_parent": 0,
            "abcd": 1,
            "excluded": {"title_not_revert": 1},
        },
    )
