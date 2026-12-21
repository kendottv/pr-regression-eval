from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Literal, Protocol


@dataclass(frozen=True)
class ReviewEvent:
    event_id: str
    source: str
    repo: str
    pr_number: int
    event_time: str
    title: str
    body: str
    files: list[str]
    additions: int
    deletions: int
    diff_excerpt: str


@dataclass(frozen=True)
class Document:
    doc_id: str
    doc_type: str
    available_at: str
    text: str
    metadata: dict


@dataclass(frozen=True)
class Label:
    pr_number: int
    label: Literal["positive", "negative", "excluded_ambiguous"]
    positive_reason: list[str]
    known_at: str | None
    evidence_ids: list[str]


class EventSource(Protocol):
    def __iter__(self) -> Iterator[ReviewEvent]: ...


class DocumentExtractor(Protocol):
    def __iter__(self) -> Iterator[Document]: ...


class DomainAdapter(Protocol):
    def event_source(self) -> EventSource: ...
    def document_extractor(self) -> DocumentExtractor: ...
    def label_builder(self) -> Iterable[Label]: ...


class Model(Protocol):
    name: str
    version: str

    def generate(self, role: str, payload: dict) -> dict: ...


class Embedder(Protocol):
    name: str
    version: str

    def embed(self, text: str) -> list[float]: ...
