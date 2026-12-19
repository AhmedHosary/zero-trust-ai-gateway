"""Check 4: permission-aware retrieval.

Documents are filtered by the policy decision BEFORE they are searched, so the model never sees
text the user is not allowed to read. Retrieved text is also scanned for indirect prompt
injection (instructions hidden inside documents) and dropped if it carries any.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .guardrails import detect_injection
from .policy import LEVELS

TOKEN = re.compile(r"[a-z0-9]+")
STOP = set("a an the and or of to in on for is are be with what how who when where which do does i my our we you your it this that".split())


def tokens(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP]


@dataclass
class Chunk:
    doc_id: str
    title: str
    classification: str
    departments: list[str]
    text: str
    terms: Counter = field(default_factory=Counter)


@dataclass
class Hit:
    doc_id: str
    title: str
    classification: str
    text: str
    score: float


class DocumentStore:
    def __init__(self, docs_dir: str):
        self.chunks: list[Chunk] = []
        for path in sorted(Path(docs_dir).glob("*.md")):
            meta, body = self._split_front_matter(path.read_text(encoding="utf-8"))
            cls = meta.get("classification", "restricted")  # unlabeled data is treated as most sensitive
            if cls not in LEVELS:
                cls = "restricted"
            depts = [str(d) for d in meta.get("departments", ["all"])]
            for para in [p for p in (x.strip() for x in body.split("\n\n")) if p and not p.startswith("#")]:
                self.chunks.append(Chunk(path.stem, meta.get("title", path.stem), cls, depts, para, Counter(tokens(para))))
        self.avg_len = sum(sum(c.terms.values()) for c in self.chunks) / max(1, len(self.chunks))

    @staticmethod
    def _split_front_matter(text: str) -> tuple[dict, str]:
        if text.startswith("---"):
            _, fm, body = text.split("---", 2)
            return yaml.safe_load(fm) or {}, body
        return {}, text

    def allowed(self, chunk: Chunk, max_classification: str, departments: list[str]) -> bool:
        if LEVELS.index(chunk.classification) > LEVELS.index(max_classification):
            return False
        return "all" in chunk.departments or any(d in departments for d in chunk.departments)

    def search(self, query: str, max_classification: str, departments: list[str], k: int = 3) -> tuple[list[Hit], list[str]]:
        """BM25 over the chunks this user may read. Returns hits and the ids of chunks dropped as poisoned."""
        visible = [c for c in self.chunks if self.allowed(c, max_classification, departments)]
        q = tokens(query)
        n = len(visible) or 1
        df = Counter(t for c in visible for t in set(c.terms))
        scored: list[tuple[float, Chunk]] = []
        for c in visible:
            dl = sum(c.terms.values())
            s = 0.0
            for t in q:
                if t in c.terms:
                    idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                    tf = c.terms[t]
                    s += idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * dl / self.avg_len))
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: x[0], reverse=True)
        hits, poisoned = [], []
        for s, c in scored:
            if detect_injection(c.text).blocked:
                poisoned.append(c.doc_id)
                continue
            hits.append(Hit(c.doc_id, c.title, c.classification, c.text, round(s, 3)))
            if len(hits) == k:
                break
        return hits, sorted(set(poisoned))
