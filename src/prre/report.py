import re, html
from collections import defaultdict
import httpx
from .source import ROLES

LEVELS = "critical high medium low info".split()
MODEL_CATEGORIES = ("security", "dependency_config", "quality")
CATEGORIES = (*MODEL_CATEGORIES, "git_hotspot")
SECRET = re.compile(
    r"""(?ix)
    (?:bearer|basic)[ \t]+[a-z0-9._~+/=-]+
    | sk-[a-z0-9_-]{12,}
    | eyJ[\w-]+\.[\w-]+\.[\w-]+
    | (?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[\w-]+|github_pat_[\w-]+|-----BEGIN[ ][^-]*PRIVATE[ ]KEY-----[\s\S]*?(?:-----END[ ][^-]*PRIVATE[ ]KEY-----|\Z)|(?:password|passwd|api[_-]?key|secret|token|access[_-]?key)["']?[ \t]*[:=][ \t]*(?:(?:bearer|basic)[ \t]+)?(?:"[^"\r\n]*"|'[^'\r\n]*'|\S+)"""
)


def clean(s):
    return (
        SECRET.sub(lambda m: "[REDACTED]" + "\n" * m.group().count("\n"), s)
        .encode("utf-8", "replace")
        .decode()
    )


def model_info(client, c):
    try:
        tags = client.get("/api/tags").raise_for_status().json()["models"]
        installed = {tag["name"]: tag for tag in tags}
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        raise ValueError("無法連線至本機 Ollama")
    judge = c.agent_models["adjudicator"]
    if judge not in installed and judge + ":latest" not in installed:
        raise ValueError(
            f"adjudicator 本機模型未安裝：{judge}，"
            "請用 --agent-model adjudicator=<已安裝模型> 覆寫"
        )
    for name in (c.model, c.model + ":latest"):
        if name in installed:
            return dict(name=c.model, version=installed[name].get("digest") or name)
    raise ValueError("本機模型未安裝")


def deduplicate(rows, c):
    def rank(row):
        return (
            LEVELS.index(row["severity"]),
            ROLES.index(row["specialist_agent"]),
            row["start_line"],
            row["end_line"],
            row["title"],
            row["evidence"],
            row.get("chunk", 0),
            row.get("remediation", ""),
        )

    groups = []
    group = []
    end = 0
    for row in sorted(
        rows, key=lambda r: (r["file"], r["start_line"], r["end_line"], rank(r))
    ):
        if (
            not c.dedup_enabled
            or not group
            or row["file"] != group[0]["file"]
            or row["start_line"] > end + c.dedup_line_tolerance
        ):
            group = []
            groups.append(group)
            end = row["end_line"]
        group.append(row)
        end = max(end, row["end_line"])

    before = len(rows)
    rows.clear()
    for group in groups:
        primary = min(group, key=rank).copy()
        primary.update(
            start_line=group[0]["start_line"],
            end_line=max(r["end_line"] for r in group),
            source_agents=sorted(
                {r["specialist_agent"] for r in group}, key=ROLES.index
            ),
            merged_count=len(group),
        )
        if len(group) > 1:
            primary["merged_titles"] = sorted(
                {clean(r["title"]) for r in group} - {clean(primary["title"])}
            )
        rows.append(primary)
    return dict(
        enabled=c.dedup_enabled,
        line_tolerance=c.dedup_line_tolerance,
        pre_dedup_findings=before,
        post_dedup_findings=len(rows),
        deduplicated_count=before - len(rows),
    )


def order_findings(rows):
    rows.sort(
        key=lambda r: (
            LEVELS.index(r["severity"]),
            r["file"],
            r["start_line"],
            r["chunk"] or 0,
            ROLES.index(r["specialist_agent"]) if r["specialist_agent"] else len(ROLES),
            r["title"],
            r["evidence"],
        )
    )
    for i, r in enumerate(rows, 1):
        r["id"] = str(i)


def summarize(report):
    rows = report["findings"]
    for item in report["git_hotspots"]["files"]:
        rows.append(
            dict(
                file=item["file"],
                start_line=1,
                end_line=1,
                category="git_hotspot",
                severity="info",
                title="Git 修改熱點",
                evidence=f"{item['commits']} 次提交",
                remediation="複核近期變更與測試覆蓋",
                chunk=None,
                specialist_agent=None,
                specialist_severity=None,
                adjudication=None,
            )
        )
    order_findings(rows)
    for key, values in [("severity", LEVELS), ("category", CATEGORIES)]:
        report[key + "_counts"] = {v: sum(r[key] == v for r in rows) for v in values}


def escape(v):
    return (
        html.escape(str(v))
        .replace("\\", "&#92;")
        .replace("|", "&#124;")
        .replace("\r", "")
        .replace("\n", "<br>")
        .replace("[", "&#91;")
        .replace("]", "&#93;")
        .replace("&#91;REDACTED&#93;", "[REDACTED]")
    )


def markdown(r):
    t = r["target"]
    m = r["model"]
    out = ["# 專案風險報告", "資安防禦、相依與設定、程式品質審查結果，請人工複核。"]

    def table(title, labels, rows):
        out.extend(
            [
                "",
                "## " + escape(title),
                "",
                "| " + " | ".join(labels.split()) + " |",
                "|" + "---|" * len(labels.split()),
            ]
        )
        for row in rows:
            out.append("| " + " | ".join(map(escape, row)) + " |")

    table(
        "掃描資訊",
        "目標 位置 版本 模式 模型 模型版本 開始 結束",
        [
            [
                t["display_name"],
                t.get("url") or t.get("path"),
                t["commit"],
                r["mode"],
                m["name"],
                m["version"],
                r["started_at"],
                r["finished_at"],
            ]
        ],
    )
    stats = r["file_stats"]
    reasons = stats["skipped_by_reason"]
    table(
        "檔案",
        "走訪 分析 略過",
        [[stats["walked"], stats["analyzed"], sum(reasons.values())]],
    )
    if reasons:
        table("略過統計", "原因 數量", sorted(reasons.items()))
    for key, label in [
        ("chunk_stats", "分塊"),
        ("severity_counts", "嚴重度"),
        ("category_counts", "類別"),
    ]:
        table(label, "項目 統計", r[key].items())
    table(
        "多代理人統計",
        "角色 模型 呼叫 成功 失敗 候選數",
        (
            [
                role,
                r["agent_models"][role],
                stats["calls"],
                stats["succeeded"],
                stats["failed"],
                stats["candidates"],
            ]
            for role, stats in r["agent_stats"].items()
        ),
    )
    if "dedup_stats" in r:
        table("去重統計 dedup_stats", "項目 數值", r["dedup_stats"].items())
    table("裁決摘要", "項目 數量", r["adjudication_summary"].items())

    def findings(title, items):
        def row(f):
            decision = f["adjudication"] or {}
            return [
                f[k]
                for k in "file start_line end_line severity category title evidence remediation specialist_agent specialist_severity".split()
            ] + [
                decision.get("verdict") or decision.get("status", ""),
                decision.get("rationale", ""),
                ", ".join(f.get("source_agents", [])),
            ]

        table(
            title,
            "檔案 起行 迄行 嚴重度 類別 標題 證據 修正建議 專家 專家原嚴重度 裁決 裁決理由 來源代理",
            map(row, items),
        )

    groups = defaultdict(list)
    for f in r["findings"]:
        groups[f["file"]].append(f)
    for name, items in groups.items():
        findings(name, items)
    findings("已判定誤報", r["rejected_findings"])
    h = r["git_hotspots"]
    table(
        h["note"], "檔案 提交 最近修改 新增 刪除 回復", [x.values() for x in h["files"]]
    )
    table("略過清單", "路徑 原因", [x.values() for x in r["skipped"]])
    table("錯誤清單", "檔案 起行 迄行 原因 角色", [x.values() for x in r["errors"]])
    if "acceleration" in r:
        sections = [
            ("concurrency_stats", "並發"),
            ("prefilter_stats", "靜態初篩"),
            ("errors_by_role", "角色錯誤"),
            ("acceleration", "加速設定"),
            ("timing", "耗時與推論呼叫"),
            ("triage_stats", "粗篩"),
            ("cache_stats", "快取"),
            ("inference_stats", "推論"),
            ("finding_counts", "發現數量"),
        ]
        rows = [("掃描模式", "scan_profile", r["scan_profile"])]
        rows.extend(
            ("範圍", key, r[key]) for key in ("scan_scope", "diff_base", "diff_files")
        )
        rows.append(
            (
                "排除",
                "file_stats.excluded_by_reason",
                dict(r["file_stats"]["excluded_by_reason"]),
            )
        )
        for field, label in sections:
            for key, value in r[field].items():
                if (field, key) in (
                    ("triage_stats", "skipped_chunks"),
                    ("prefilter_stats", "skipped"),
                ):
                    continue
                if isinstance(value, dict):
                    value = ", ".join(f"{k}={v}" for k, v in value.items()) or "無"
                rows.append((label, field + "." + key, value))
        table("加速與效能統計", "分類 欄位 數值", rows)
        if r["prefilter_stats"]["skipped"]:
            table(
                "靜態初篩跳過明細（prefilter_stats.skipped）",
                "檔案 分塊 理由",
                [
                    (x["file"], x["chunk"], x["reason"])
                    for x in r["prefilter_stats"]["skipped"]
                ],
            )
        skipped = r["triage_stats"]["skipped_chunks"]
        if skipped:
            table(
                "粗篩跳過明細",
                "檔案 分塊 理由",
                [(x["file"], x["chunk"], x["reason"]) for x in skipped],
            )
    return "\n".join(out) + "\n"
