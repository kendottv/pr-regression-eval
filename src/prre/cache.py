"""One explicitly closed SQLite connection per scan, shared under a short lock."""

import hashlib
import json
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone

_setup = threading.Lock()


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def key(c, file_hash, index, role, model, prefix, candidate):
    version = digest(
        json.dumps([prefix, "json", c.chunk_max_chars, c.chunk_overlap_lines])
    )
    candidate_hash = digest(json.dumps(candidate, sort_keys=True)) if candidate else ""
    return file_hash, index, role, model, version, candidate_hash


@contextmanager
def database(c):
    if not c.cache_enabled:
        yield None
        return
    folder = c.data_root / "cache"
    path = folder / "chunk_cache.sqlite"
    for entry in (
        folder,
        path,
        *[folder / (path.name + s) for s in ("-wal", "-shm", "-journal")],
    ):
        if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
            raise ValueError("快取目錄或資料庫不可使用符號連結")
    folder.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30, check_same_thread=False)) as db:
        with _setup:
            db.execute("PRAGMA journal_mode=WAL").fetchone()
            db.execute(
                """CREATE TABLE IF NOT EXISTS chunk_cache(
                file_sha256 TEXT NOT NULL, chunk_index INTEGER NOT NULL,
                agent_role TEXT NOT NULL, model TEXT NOT NULL,
                prompt_version TEXT NOT NULL, candidate_sha256 TEXT NOT NULL,
                result_json TEXT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY(file_sha256,chunk_index,agent_role,model,prompt_version,candidate_sha256))"""
            )
        yield Cache(db)


class Cache:
    def __init__(self, db):
        self.db = db
        self.lock = threading.Lock()

    def lookup(self, key):
        with self.lock:
            row = self.db.execute(
                """SELECT result_json FROM chunk_cache WHERE
                file_sha256=? AND chunk_index=? AND agent_role=? AND model=?
                AND prompt_version=? AND candidate_sha256=?""",
                key,
            ).fetchone()
        return row[0] if row else None

    def save(self, key, value):
        result = json.dumps(value, ensure_ascii=False)
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO chunk_cache VALUES (?,?,?,?,?,?,?,?)",
                (*key, result, datetime.now(timezone.utc).isoformat()),
            )
