"""Retrieval over short, paraphrased security guidance (knowledge.json), ranked with BM25.

The corpus is small and full of exact terms, so BM25 works without an embedding service and
keeps retrieval offline and repeatable.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from importlib.resources import files

from pydantic import BaseModel

from .models import Citation, Finding

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = set("a an and are as at be by for from in is it its not of on or so that the to with".split())
K1, B = 1.5, 0.75


class Entry(BaseModel):
    id: str
    title: str
    url: str
    text: str

    def cite(self) -> Citation:
        return Citation(id=self.id, title=self.title, url=self.url)


def tokens(text: str) -> list[str]:
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)  # split camelCase keys
    return [t for t in _TOKEN.findall(spaced.lower()) if t not in _STOP]


class KnowledgeBase:
    def __init__(self, entries: list[Entry]) -> None:
        self.entries = {e.id: e for e in entries}
        self._docs = {e.id: Counter(tokens(f"{e.title} {e.text}")) for e in entries}
        self._len = {k: sum(c.values()) for k, c in self._docs.items()}
        self._avg = sum(self._len.values()) / max(len(entries), 1)
        self._df = Counter(t for c in self._docs.values() for t in c)

    def search(self, query: str, k: int = 5) -> list[Entry]:
        n, scores = len(self._docs), Counter()
        for term in set(tokens(query)):
            df = self._df.get(term, 0)
            idf = math.log(1 + (n - df + 0.5) / (df + 0.5))
            for key, doc in self._docs.items():
                if tf := doc.get(term, 0):
                    norm = K1 * (1 - B + B * self._len[key] / self._avg)
                    scores[key] += idf * tf * (K1 + 1) / (tf + norm)
        return [self.entries[key] for key, _ in scores.most_common(k)]

    def for_finding(self, finding: Finding, k: int = 5) -> list[Entry]:
        """The standards mapped to the rule first, then the best search results."""
        mapped = [self.entries[s] for s in finding.standards]
        found = self.search(f"{finding.title} {finding.message} {finding.remediation}", k)
        return list({e.id: e for e in [*mapped, *found]}.values())[:k]


@lru_cache
def default() -> KnowledgeBase:
    raw = json.loads(files(__package__).joinpath("knowledge.json").read_text("utf-8"))
    return KnowledgeBase([Entry(**e) for e in raw])
