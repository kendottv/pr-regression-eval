"""Deterministic chunk planning and per-scan performance counters."""

import ast
import re
from pathlib import Path
from collections import Counter
from .report import clean
from .source import chunks
from .agents import dispatch

PRIORITIES = ("high", "normal", "low", "skip")
SIGNALS = (
    "eval(",
    "exec(",
    "pickle",
    "yaml.load",
    "subprocess",
    "os.system",
    "shell=true",
    "innerhtml",
    "document.write",
    "verify=false",
    "md5",
    "sha1",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "[redacted]",
    "debug: true",
    "0.0.0.0",
    "chmod 777",
)
PATTERN = re.compile(
    r"select [^\n]*\+|curl [^\n]*\|\s*(?:sudo\s+)?(?:[\w./-]*/)?(?:ba|z|k|da)?sh\b"
)
COMMENT = re.compile(r"\s+|(?:#|//|--)[^\n]*|/\*.*?\*/|<!--.*?-->", re.S)


def has_signal(text):
    lower = text.lower()
    return any(x in lower for x in SIGNALS) or PATTERN.search(lower)


def classify(name, text, hot):
    path = Path(name.lower())
    if not text.strip():
        return "skip", "empty"
    trivial = False
    if path.suffix in (".py", ".pyi"):
        try:
            nodes = ast.parse(text.strip()).body
            trivial = not nodes or (
                len(nodes) == 1
                and isinstance(nodes[0], ast.Expr)
                and isinstance(nodes[0].value, ast.Constant)
                and isinstance(nodes[0].value.value, str)
            )
        except (SyntaxError, ValueError, RecursionError):
            pass
    offset = 0
    while match := COMMENT.match(text, offset):
        offset = match.end()
    if trivial or offset == len(text):
        return "skip", "trivial_init" if path.name == "__init__.py" else "comments_only"
    if has_signal(text):
        return "high", "risk_signal"
    if hot:
        return "high", "git_hotspot"
    if path.suffix in (".md", ".rst", ".txt"):
        return "low", "docs"
    return "normal", "default"


def prefilter(body, minimum):
    if re.search(
        r"@generated|do not edit|auto-generated", "\n".join(body.splitlines()[:5]), re.I
    ):
        return "generated"
    code = re.sub(r"/\*.*?\*/|<!--.*?-->", "", body, flags=re.S)
    lines = [
        line.strip()
        for line in code.splitlines()
        if line.strip() and not re.match(r"\s*(?://|--|#(?!\s*include\b))", line)
    ]
    if lines and all(
        re.match(r"(?:from\s+\S+\s+import|import|#?\s*include|use)\b", line)
        and not re.search(r";\s*(?!//|#)\w", line)
        for line in lines
    ):
        return "imports_only"
    if not lines or len(lines) < minimum:
        return "too_few_code_lines"


def plan(job, files, counts, hot):
    c = job.c
    work = []
    enabled = (
        c.scan_profile == "fast" if c.static_prefilter == "auto" else c.static_prefilter
    )
    filters = job.metrics["prefilter_stats"] = dict(
        enabled=enabled, skipped_chunks=0, skip_reasons=Counter(), skipped=[]
    )
    stats = dict(
        chunks_total=0,
        by_priority=dict.fromkeys(PRIORITIES, 0),
        chunks_skipped=0,
        skip_reasons=Counter(),
        specialist_calls_saved=0,
        skipped_chunks=[],
    )
    job.metrics["triage_stats"] = stats
    triage = job.metrics["triage"] = {}
    for name, text in files.items():
        roles = dispatch(name)
        parts = chunks(text, c.chunk_max_chars, c.chunk_overlap_lines)
        if not text and c.scan_profile == "fast":
            # Only fast triage records an empty file as an explicit skip.
            parts = [(1, 1, "")]
        for i, (a, b, body) in enumerate(parts, 1):
            job.check()
            priority, reason = classify(name, body, name in hot)
            triage[f"{clean(name)}#{i}"] = dict(priority=priority, reason=reason)
            stats["by_priority"][priority] += 1
            selected = roles
            if c.scan_profile == "fast":
                if priority == "skip":
                    selected = []
                    stats["chunks_skipped"] += 1
                    stats["skip_reasons"][reason] += 1
                    stats["skipped_chunks"].append(
                        dict(file=clean(name), chunk=i, reason=reason)
                    )
                elif priority == "low":
                    selected = (
                        roles
                        if roles == ["security", "dependency_config"]
                        else ["security"]
                    )
            if (
                enabled
                and priority != "high"
                # Coarse triage classifies comments before checking risk and heat.
                and not (priority == "skip" and (name in hot or has_signal(body)))
                and (selected or re.search(r"(?m)^\s*#\s*include\b", body))
                and roles != ["security", "dependency_config"]
            ):
                why = prefilter(body, c.prefilter_min_code_lines)
                # Keep fast triage counts and ordering, but identify include-only
                # headers even when coarse triage already skipped them as comments.
                if why and (selected or why == "imports_only"):
                    selected = []
                    filters["skipped_chunks"] += 1
                    filters["skip_reasons"][why] += 1
                    filters["skipped"].append(
                        dict(file=clean(name), chunk=i, reason=why)
                    )
            stats["specialist_calls_saved"] += len(roles) - len(selected)
            work.append((priority, name, i, a, b, body, selected))
    stats["chunks_total"] = len(work)
    return sorted(
        work, key=lambda w: (PRIORITIES.index(w[0]), -counts.get(w[1], 0), w[1], w[2])
    )


def metrics(c):
    return dict(
        scan_profile=c.scan_profile,
        concurrency_stats=dict(
            peak_active_steps=0,
            peak_inflight_llm_requests=0,
            max_concurrent_llm_requests=c.max_concurrent_llm_requests,
        ),
        acceleration=dict(
            quality_num_predict=c.quality_num_predict,
            max_findings_per_chunk=c.max_findings_per_chunk,
            exclude_noncore=c.exclude_noncore,
            exclude_tests=c.exclude_tests,
            static_prefilter=c.static_prefilter,
            cache_enabled=c.cache_enabled,
            max_workers=c.max_workers,
            specialist_workers=c.specialist_workers,
            max_concurrent_llm_requests=c.max_concurrent_llm_requests,
            retry_multiplier=c.retry_multiplier,
            max_retry_num_predict=c.max_retry_num_predict,
            retry_num_predict_ctx_ratio=c.retry_num_predict_ctx_ratio,
            truncation_retries=c.truncation_retries,
            adjudication_mode=c.adjudication_mode,
            adjudicator_workers=c.adjudicator_workers,
            adjudicator_timeout_seconds=c.adjudicator_timeout_seconds,
            adjudicator_keep_alive=(
                clean(c.adjudicator_keep_alive) if c.adjudicator_keep_alive else None
            ),
            adjudicator_num_ctx=c.adjudicator_num_ctx,
            adjudicator_num_predict=c.adjudicator_num_predict,
            unload_specialists_before_adjudication=c.unload_specialists_before_adjudication,
            dedup_enabled=c.dedup_enabled,
            dedup_line_tolerance=c.dedup_line_tolerance,
            adjudication_mode_effective=c.adjudication_mode_effective,
            model_tiering=dict(enabled=c.model_tiering, light_model=c.light_model),
            dynamic_num_ctx=c.dynamic_num_ctx,
            num_predict=c.num_predict,
        ),
        cache_stats=dict(
            enabled=c.cache_enabled,
            hits=0,
            misses=0,
            writes=0,
            specialist_hits=0,
            adjudicator_hits=0,
        ),
        inference_stats=dict(
            num_ctx_distribution=Counter(),
            truncated_retries=0,
            truncated_after_retry=0,
            models_used=Counter(),
        ),
        timing=dict(llm_calls=0, llm_total_ms=0),
    )
