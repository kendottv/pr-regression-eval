from concurrent.futures import ThreadPoolExecutor
from .acceleration import metrics, plan
from .cache import database, digest
import os, stat, sys
import json, time, shutil, threading, uuid, subprocess
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter
import httpx
from .inference import gate
from .source import ROLES, validate, clone, inventory, history, reason
from .agents import Review
from .report import clean, model_info, summarize, markdown, order_findings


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
        self.metrics = metrics(c)
        self.partial = []
        self.kind = source_type
        self.target = validate(source_type, target, c)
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
            stage="queued",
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

    def refresh_agents(self):
        # Called with the job lock held. Each call has a distinct token,
        # including repeated roles on different chunks of the same file.
        pairs = sorted(
            self.active.values(), key=lambda pair: (ROLES.index(pair[0]), pair[1])
        )
        self.p.update(
            active_agents=[role for role, path in pairs],
            active_files=[path for role, path in pairs],
            current_agent=pairs[0][0] if pairs else None,
        )
        if pairs:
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

        def process(item):
            priority, name, i, a, b, body, roles = item
            with self.lock:
                self.check()
                self.p["current_file"] = clean(name)
            part = Review(self, review.client, ())
            if roles:
                part.chunk(name, body, a, b, i, priority, roles)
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
            return part

        # A fixed number of consumers avoids queuing a future for every chunk.
        pending = iter(enumerate(work))
        results = [None] * len(work)

        def consume():
            while True:
                with self.lock:
                    self.check()
                    next_item = next(pending, None)
                if next_item is None:
                    return
                index, item = next_item
                part = process(item)
                results[index] = part.findings, part.rejected, part.errors
                with self.lock:
                    review.failed_chunks += part.failed_chunks
                    for role, stats in part.stats.items():
                        for k, v in stats.items():
                            review.stats[role][k] += v
                    for k, v in part.summary.items():
                        review.summary[k] += v

        with ThreadPoolExecutor(self.c.max_workers) as pool:
            futures = [
                pool.submit(consume) for _ in range(min(self.c.max_workers, len(work)))
            ]
            for future in futures:
                future.result()
        # Use planned order for stable ties, error lists and rejection IDs.
        for findings, rejected, errors in results:
            review.findings.extend(findings)
            review.rejected.extend(rejected)
            review.errors.extend(errors)
        for i, row in enumerate(review.rejected, 1):
            row["id"] = f"R{i}"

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
            files, skipped = inventory(root, c, self.check)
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
            p.update(
                files_total=len(files),
                chunks_total=len(work),
                agent_steps_total=sum(len(w[-1]) for w in work),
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
                if client:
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
                schema_version=5,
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
