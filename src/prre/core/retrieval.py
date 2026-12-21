"""Local, time-filtered cosine search with a resumable SQLite vector cache."""

import hashlib
import heapq
import math
import operator
import sqlite3
from array import array
from bisect import bisect_left
from collections.abc import Iterable
from contextlib import closing
from itertools import islice
from pathlib import Path

from ..io import instant
from .contracts import Document, Embedder, ReviewEvent


def unit(vector):
    norm = math.hypot(*vector)
    if not norm or not math.isfinite(norm):
        raise ValueError("Expected nonzero finite embedding")
    return array("f", (x / norm for x in vector))


def forbidden(doc_id, metadata, number, evidence):
    return (
        doc_id == f"pr:{number}"
        or number in (metadata.get("pr_number"), metadata.get("target_pr_number"))
        or doc_id in evidence
        or not evidence.isdisjoint(metadata.get("source_ids", []))
    )


class Index:
    def __init__(self, path: Path, docs: Iterable[Document], embedder: Embedder):
        self.embedder = embedder
        self.docs = sorted(docs, key=lambda d: (instant(d.available_at), d.doc_id))
        self.times = [instant(d.available_at) for d in self.docs]
        self.vectors = []
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS vectors (key TEXT PRIMARY KEY, data BLOB)")
            for i, doc in enumerate(self.docs):
                key = hashlib.sha256(
                    f"{embedder.name}\0{embedder.version}\0{doc.text}".encode()
                ).hexdigest()
                entry = db.execute("SELECT data FROM vectors WHERE key=?", (key,)).fetchone()
                if entry:
                    vector = array("f", entry[0])
                else:
                    vector = unit(embedder.embed(doc.text))
                    db.execute("INSERT INTO vectors VALUES (?, ?)", (key, vector.tobytes()))
                    if i % 100 == 0:
                        db.commit()
                self.vectors.append(vector)
            db.commit()

    def search(self, event: ReviewEvent, blocked: set[str], k: int) -> list[Document]:
        end = bisect_left(self.times, instant(event.event_time))
        if not end:
            return []
        text = "\n".join([event.title, *event.files, event.body, event.diff_excerpt])
        query = unit(self.embedder.embed(text))

        def scores():
            for i, doc in enumerate(islice(self.docs, end)):
                if forbidden(doc.doc_id, doc.metadata, event.pr_number, blocked):
                    continue
                vector = self.vectors[i]
                if len(query) != len(vector):
                    raise ValueError("Embedding dimensions differ")
                yield sum(map(operator.mul, query, vector)), -i

        return [self.docs[-i] for _, i in heapq.nlargest(k, scores())]
