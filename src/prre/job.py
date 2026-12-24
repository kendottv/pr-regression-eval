from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from .acceleration import metrics, plan
from .cache import database, digest
import os, stat, sys
import json, time, shutil, threading, uuid, subprocess
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter, deque
import httpx
from .inference import gate
from .source import (
    effective_mode,
    ROLES,
    changed_files,
    validate,
    clone,
    inventory,
    history,
    reason,
)
from .agents import Review
from .report import deduplicate, clean, model_info, summarize, markdown, order_findings


def _retry_readonly(function, path, error):
    if not isinstance(error, PermissionError) or function not in (
        os.remove,
        os.unlink,
        os.rmdir,
    ):
        raise error
    if os.path.islink(path):
        raise error
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    function(path)


def remove_tree(path):
    """Retry deletion of read-only Git objects on Windows."""
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_retry_readonly)
    else:

        def onerror(function, name, exc_info):
            _retry_readonly(function, name, exc_info[1])

        shutil.rmtree(path, onerror=onerror)


def now():
    return datetime.now(timezone.utc).isoformat()


class Cancelled(Exception):
    pass


class Job:
    def __init__(self, c, source_type, target, mode):
        self.c = c
        c.adjudication_mode_effective = effective_mode(c)
        self.used_specialists = set()
        self.metrics = metrics(c)
        self.partial = []
        self.kind = source_type
        self.target = validate(source_type, target, c)
        self.base = self.changed = None
        if c.scan_scope == "diff":
            if source_type != "local":
                raise ValueError("diff 僅支援本機資料夾")
            self.base, self.changed = changed_files(self.target, c.diff_base)
        self.inflight = 0
        self.mode = mode
        self.id = uuid.uuid4().hex
        self.folder = c.data_root / "scans" / self.id
        self.lock = threading.RLock()
        self.start = time.monotonic()
        self.end = None
        self.status = "queued"
        self.error = self.cleanup_error = None
        self.active = {}
        self.p = dict(
            active_agents=[],
            active_files=[],
            active_workers=0,
            max_concurrent_llm_requests=c.max_concurrent_llm_requests,
            stage="queued",
            adjudication_mode_effective=c.adjudication_mode_effective,
            specialists_steps_done=0,
            specialists_steps_total=0,
            adjudication_steps_done=0,
            adjudication_steps_total=0,
            triage_skipped=0,
            current_agent=None,
            agent_steps_total=0,
            agent_steps_done=0,
            failed_agents=[],
            files_total=0,
            files_done=0,
            chunks_total=0,
            chunks_done=0,
            current_file=None,
            errors=0,
        )

    @contextmanager
    def activity(self, role, path):
        token = object()
        with self.lock:
            self.check()
            self.active[token] = (role, path)
            self.refresh_agents()
            self.p["current_file"] = path
        try:
            yield
        finally:
            with self.lock:
                self.active.pop(token, None)
                self.refresh_agents()

    def refresh_agents(self):
        # Called with the job lock held. Each call has a distinct token,
        # including repeated roles on different chunks of the same file.
        pairs = sorted(
            self.active.values(), key=lambda pair: (ROLES.index(pair[0]), pair[1])
        )
        self.p.update(
            active_workers=len(pairs),
            active_agents=[role for role, path in pairs],
            active_files=[path for role, path in pairs],
            current_agent=pairs[0][0] if pairs else None,
        )
        peaks = self.metrics["concurrency_stats"]
        peaks["peak_active_steps"] = max(peaks["peak_active_steps"], len(pairs))
        if pairs and self.c.adjudication_mode_effective == "interleaved":
            self.p["stage"] = (
                "adjudication" if pairs[0][0] == "adjudicator" else "specialists"
            )

    def state(self):
        with self.lock:
            elapsed = round(((self.end or time.monotonic()) - self.start) * 1000)
            done = self.p["chunks_done"]
            cache = self.metrics["cache_stats"].copy()
            rows = [r.copy() for r in self.partial]
            order_findings(rows)
            return dict(
                scan_profile=self.c.scan_profile,
                partial_findings=rows,
                job_id=self.id,
                status=self.status,
                source_type=self.kind,
                target=clean(self.target),
                mode=self.mode,
                error=self.error,
                cleanup_error=self.cleanup_error,
                progress=dict(
                    self.p,
                    cache_stats=cache,
                    cache_hits=cache["hits"],
                    cache_misses=cache["misses"],
                    elapsed_ms=elapsed,
                    eta_ms=(
                        round(elapsed * (self.p["chunks_total"] - done) / done)
                        if done
                        else None
                    ),
                    chunks_per_minute=(
                        round(done * 60000 / elapsed, 2) if elapsed else 0
                    ),
                    elapsed_seconds=round(
                        (self.end or time.monotonic()) - self.start, 2
                    ),
                ),
            )

    def cancel(self):
        with self.lock:
            if not self.end:
                self.status = "cancelled"
                self.active.clear()
                self.refresh_agents()
                self.p.update(stage="cancelled")
                self.end = time.monotonic()
            return self.state()

    def check(self, status=None):
        with self.lock:
            if self.status == "cancelled":
                raise Cancelled()
            if status:
                self.status = status
                self.p["stage"] = status

    def scan(self, work, review, notify):
        remaining = Counter(w[1] for w in work)
        # Files with no chunks are already complete after planning.
        with self.lock:
            self.p["files_done"] = self.p["files_total"] - len(remaining)

        results = [None] * len(work)
        two_phase = self.c.adjudication_mode_effective == "two_phase"
        # A resumed generator yields its candidates only after all specialists
        # in that chunk finish. Hold these batches until the entire plan drains.
        deferred = {}
        ready = deque()
        with self.lock:
            self.p["stage"] = "specialists"
        pending = {}
        planned = iter(enumerate(work))

        def advance(index, part, steps, values=None):
            try:
                batch = steps.send(values) if steps else None
            except StopIteration:
                batch = None
            if batch:
                slots = [None] * len(batch)
                calls = [
                    (call, index, part, steps, slots, slot)
                    for slot, call in enumerate(batch)
                ]
                if two_phase and values is not None:
                    deferred[index] = calls
                else:
                    ready.extendleft(reversed(calls))
                return
            name, roles = work[index][1], work[index][-1]
            with self.lock:
                self.check()
                remaining[name] -= 1
                self.p["files_done"] += int(not remaining[name])
                self.p["chunks_done"] += 1
                self.p["triage_skipped"] += int(not roles)
                self.partial.extend(part.findings)
                self.p["current_file"] = clean(name)
                snapshot = self.p.copy()
            notify(snapshot)
            results[index] = part.findings, part.rejected, part.errors
            review.failed_chunks += part.failed_chunks
            for role, stats in part.stats.items():
                for k, v in stats.items():
                    review.stats[role][k] += v
            for k, v in part.summary.items():
                review.summary[k] += v

        # Bound submitted work so ready adjudications can run before the backlog.
        workers = min(
            self.c.max_workers * self.c.specialist_workers,
            self.c.max_concurrent_llm_requests,
        )
        judge_workers = min(
            self.c.adjudicator_workers, self.c.max_concurrent_llm_requests
        )
        with ThreadPoolExecutor(max(workers, judge_workers)) as pool:
            while True:
                self.check()
                while len(pending) < workers:
                    self.check()
                    if not ready:
                        entry = next(planned, None)
                        if entry is None:
                            break
                        index, (priority, name, i, a, b, body, roles) = entry
                        part = Review(self, review.client, ())
                        steps = (
                            part.chunk(name, body, a, b, i, priority, roles)
                            if roles
                            else None
                        )
                        advance(index, part, steps)
                        continue
                    call, *state = ready.popleft()
                    pending[pool.submit(call)] = state
                if not pending:
                    if not two_phase or self.p["stage"] == "adjudication":
                        break
                    self.unload_specialists(review.client)
                    with self.lock:
                        self.check()
                        self.p["stage"] = "adjudication"
                    workers = judge_workers
                    for index in sorted(deferred):
                        ready.extend(deferred[index])
                    deferred.clear()
                    continue
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    index, part, steps, slots, slot = pending.pop(future)
                    slots[slot] = future.result()
                    if None not in slots:
                        advance(index, part, steps, slots)
        # Use planned order for stable ties, error lists and rejection IDs.
        for findings, rejected, errors in results:
            review.findings.extend(findings)
            review.rejected.extend(rejected)
            review.errors.extend(errors)
        for i, row in enumerate(review.rejected, 1):
            row["id"] = f"R{i}"

    def unload_specialists(self, client):
        c = self.c
        if client is None or not c.unload_specialists_before_adjudication:
            return
        for model in sorted(self.used_specialists - {c.agent_models["adjudicator"]}):
            with gate.using(model, 1):
                self.check()
                try:
                    client.post(
                        "/api/generate",
                        json=dict(model=model, prompt="", stream=False, keep_alive=0),
                        timeout=5,
                    ).raise_for_status()
                except Exception:
                    # Releasing VRAM is best effort.
                    pass

    def run(self, notify=lambda p: None):
        c = self.c
        remote = self.kind == "github"
        root = c.data_root / "tmp" / self.id if remote else Path(self.target)
        started = now()
        try:
            self.check()
            excluded = {}
            if remote:
                self.check("cloning")
                for path, mode in clone(self.target, root, c, self.check):
                    parts = path.split("/")
                    for i in range(len(parts)):
                        why = reason(
                            "/".join(parts[: i + 1]),
                            c,
                            i < len(parts) - 1,
                            mode == "120000" and i == len(parts) - 1,
                        )
                        if why:
                            excluded["/".join(parts[: i + 1])] = why
                            break
                    else:
                        excluded[path] = "ignored_dir"
            self.check("filtering")
            files, skipped = inventory(root, c, self.check, self.changed)
            files = {name: clean(text) for name, text in files.items()}
            skipped.extend(dict(path=k, reason=v) for k, v in excluded.items())
            skipped.sort(key=lambda x: x["path"])

            counts = {}
            commit, hot = history(root, files, c, self.check, remote, counts)
            work = plan(self, files, counts, {x["file"] for x in hot["files"]})
            self.hashes = (
                {name: digest(text) for name, text in files.items()}
                if c.cache_enabled
                else {}
            )
            p = self.p
            specialist_steps = sum(len(w[-1]) for w in work)
            p.update(
                files_total=len(files),
                chunks_total=len(work),
                specialists_steps_total=specialist_steps,
                agent_steps_total=specialist_steps,
            )
            scan_start = time.monotonic()
            self.check("scanning")
            with (
                database(c) as self.cache,
                httpx.Client(
                    base_url=c.endpoint,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=getattr(
                        c, "agent_timeout_seconds", c.chunk_timeout_seconds
                    ),
                ) as session,
            ):
                client = session if self.mode == "ollama" else None
                if client and self.changed == set():
                    model = dict(name=c.model, version=None)
                elif client:
                    with gate.using(c.model, c.max_concurrent_llm_requests):
                        self.check()
                        model = model_info(client, c)
                else:
                    model = dict(name="mock", version="mock")
                review = Review(self, client, files)
                self.scan(work, review, notify)
            self.check("summarizing")
            # Counter insertion order reflects request scheduling. Stabilize both exports.
            inference = self.metrics["inference_stats"]
            for key in ("models_used", "num_ctx_distribution"):
                inference[key] = dict(sorted(inference[key].items()))
            p["current_file"] = None
            timing = self.metrics["timing"]
            timing["scan_ms"] = round((time.monotonic() - scan_start) * 1000)
            timing["llm_total_ms"] = round(timing["llm_total_ms"])
            timing["avg_ms_per_chunk"] = (
                round(timing["scan_ms"] / len(work), 2) if work else 0
            )
            target = dict(
                source_type=self.kind,
                display_name=self.target.split("/")[-1] if remote else root.name,
                commit=commit,
            )
            target["url" if remote else "path"] = self.target
            total = p["chunks_total"]
            reasons = Counter(x["reason"] for x in skipped)
            report = dict(
                schema_version=7,
                dedup_stats=deduplicate(review.findings, c),
                scan_scope=c.scan_scope,
                diff_base=self.base,
                diff_files=len(self.changed) if self.changed is not None else None,
                errors_by_role={
                    role: Counter(
                        e["reason"] for e in review.errors if e["agent"] == role
                    )
                    for role in ROLES
                },
                **self.metrics,
                job_id=self.id,
                target=target,
                mode=self.mode,
                model=model,
                started_at=started,
                finished_at=now(),
                file_stats=dict(
                    walked=len(files) + len(skipped),
                    analyzed=len(files),
                    skipped_by_reason=reasons,
                    excluded_by_reason=reasons.copy(),
                    excluded_data_log_files=reasons["data_log"],
                ),
                chunk_stats=dict(
                    total=total,
                    succeeded=total - review.failed_chunks,
                    failed=review.failed_chunks,
                ),
                findings=review.findings,
                rejected_findings=review.rejected,
                agent_stats=review.stats,
                agent_models=review.models,
                dispatch={clean(k): v for k, v in review.dispatch.items()},
                adjudication_summary=review.summary,
                git_hotspots=hot,
                skipped=skipped,
                errors=review.errors,
            )
            for item in skipped:
                item["path"] = clean(item["path"])
            for item in hot["files"]:
                item["file"] = clean(item["file"])
            for key, value in target.items():
                if isinstance(value, str):
                    target[key] = clean(value)
            summarize(report)
            timing["total_ms"] = round((time.monotonic() - self.start) * 1000)
            report["finding_counts"] = dict(
                findings=len(review.findings),
                rejected_findings=len(review.rejected),
                by_category=report["category_counts"],
                by_severity=report["severity_counts"],
            )
            tmp = self.folder.with_suffix(".pending")
            self.check()
            tmp.mkdir(parents=True)
            try:
                (tmp / "report.json").write_text(
                    json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                (tmp / "report.md").write_text(markdown(report), encoding="utf-8")
                with self.lock:
                    self.check()
                    tmp.rename(self.folder)
                    self.partial = report["findings"]
                    self.end = time.monotonic()
            finally:
                if tmp.exists():
                    remove_tree(tmp)
        except Cancelled:
            return
        except (TimeoutError, subprocess.TimeoutExpired):
            self.error = "clone 逾時"
        except subprocess.CalledProcessError:
            self.error = "無法複製公開倉庫或取得檔案"
        except FileNotFoundError:
            self.error = "找不到 Git 或來源路徑"
        except (ValueError, RuntimeError) as e:
            self.error = clean(str(e))
        except Exception:
            self.error = "無法讀取專案或寫入報告"
        finally:
            if remote and root.exists():
                try:
                    remove_tree(root)
                except OSError:
                    self.cleanup_error = "暫存目錄刪除失敗"
            with self.lock:
                self.end = time.monotonic()
                if self.status != "cancelled":
                    self.status = "failed" if self.error else "completed"
                self.p.update(stage=self.status, current_agent=None)
