# SPDX-License-Identifier: Apache-2.0
"""Okapi BM25 keyword retrieval over an already-authorized candidate set (no index widening, RA §5.5)."""
from __future__ import annotations

import math
import re
from collections import Counter

_TOKEN = re.compile(r"[\w\-]+", re.UNICODE)
_STOP = {"the", "a", "an", "of", "and", "or", "is", "are", "what", "which", "who", "to", "in", "on", "for",
         "does", "do", "how", "our", "we", "it", "its", "be", "with", "by", "at", "as", "that", "this"}


def tokens(text: str) -> list[str]:
    return [t for t in (m.group(0).lower() for m in _TOKEN.finditer(text)) if t not in _STOP]


def bm25(query: str, docs: dict[str, str], k1: float = 1.5, b: float = 0.75, limit: int = 10) -> list[tuple[str, float]]:
    q = set(tokens(query))
    if not q or not docs:
        return []
    toks = {d: tokens(t) for d, t in docs.items()}
    n = len(docs)
    avg = sum(len(t) for t in toks.values()) / n or 1.0
    df = Counter(term for t in toks.values() for term in set(t) & q)
    scores = []
    for d, t in toks.items():
        tf = Counter(x for x in t if x in q)
        s = 0.0
        for term, f in tf.items():
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            s += idf * f * (k1 + 1) / (f + k1 * (1 - b + b * len(t) / avg))
        if s > 0:
            scores.append((d, s))
    scores.sort(key=lambda x: (-x[1], x[0]))
    return scores[:limit]


def excerpt(text: str, query: str, width: int = 240) -> str:
    q = set(tokens(query))
    low = text.lower()
    pos = min((low.find(t) for t in q if low.find(t) >= 0), default=0)
    start = max(0, pos - width // 3)
    snippet = text[start:start + width].replace("\n", " ").strip()
    return ("…" if start else "") + snippet + ("…" if start + width < len(text) else "")
