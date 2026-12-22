import os, stat, sys
import json, time, shutil, threading, uuid, subprocess
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter
import httpx
from .source import validate, clone, inventory, chunks, history, reason
from .agents import Review
from .report import clean, model_info, summarize, markdown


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
        self.p = dict(
            stage="queued",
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

    def state(self):
        with self.lock:
            return dict(
                job_id=self.id,
                status=self.status,
                source_type=self.kind,
                target=clean(self.target),
                mode=self.mode,
                error=self.error,
                cleanup_error=self.cleanup_error,
                progress=dict(
                    self.p,
                    elapsed_seconds=round(
                        (self.end or time.monotonic()) - self.start, 2
                    ),
                ),
            )

    def cancel(self):
        with self.lock:
            if not self.end:
                self.status = "cancelled"
                self.p.update(stage="cancelled", current_agent=None)
                self.end = time.monotonic()
            return self.state()

    def check(self, status=None):
        with self.lock:
            if self.status == "cancelled":
                raise Cancelled()
            if status:
                self.status = status
                self.p["stage"] = status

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
                    for i, n in enumerate(parts):
                        why = reason(
                            n,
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

            def split(text):
                return chunks(text, c.chunk_max_chars, c.chunk_overlap_lines)

            p = self.p
            p.update(
                files_total=len(files),
                chunks_total=sum(1 for text in files.values() for _ in split(text)),
            )

            self.check("scanning")
            with httpx.Client(
                base_url=c.endpoint,
                trust_env=False,
                follow_redirects=False,
                timeout=getattr(c, "agent_timeout_seconds", c.chunk_timeout_seconds),
            ) as session:
                client = session if self.mode == "ollama" else None
                model = (
                    model_info(client, c)
                    if client
                    else dict(name="mock", version="mock")
                )
                review = Review(self, client, files)
                p["agent_steps_total"] = sum(
                    len(review.dispatch[name])
                    for name, text in files.items()
                    for _ in split(text)
                )
                for name, text in files.items():
                    self.check()
                    p["current_file"] = clean(name)
                    for i, (a, b, body) in enumerate(split(text), 1):
                        self.check()
                        review.chunk(name, body, a, b, i)
                        p["chunks_done"] += 1
                    p["files_done"] += 1
                    notify(p)
            self.check("summarizing")
            p["current_file"] = None
            commit, hot = history(root, files, c, self.check, remote)
            target = dict(
                source_type=self.kind,
                display_name=self.target.split("/")[-1] if remote else root.name,
                commit=commit,
            )
            target["url" if remote else "path"] = self.target
            total = p["chunks_total"]
            report = dict(
                schema_version=3,
                job_id=self.id,
                target=target,
                mode=self.mode,
                model=model,
                started_at=started,
                finished_at=now(),
                file_stats=dict(
                    walked=len(files) + len(skipped),
                    analyzed=len(files),
                    skipped_by_reason=Counter(x["reason"] for x in skipped),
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
