"""Hashed n-gram features, identical at training time (numpy/scipy) and inference time (pure Python).

Character 3-5-grams catch morphology and survive typos and foreign words; word unigrams and
bigrams carry the phrasing ("ignore previous", "send to"). Hashing (CRC32) keeps the model small
and vocabulary-free, so the inference side needs only a dict of weights.
"""

from __future__ import annotations

import itertools
import math
import re
import zlib
from collections import Counter
from functools import lru_cache

DIM_BITS = 18
DIM = 1 << DIM_BITS
_MASK = DIM - 1
_WORD = re.compile(r"[^\W_]+(?:'[^\W_]+)?", re.U)
MAX_FEATURE_CHARS = 4000


def _h(s: str) -> int:
    return zlib.crc32(s.encode("utf-8")) & _MASK


@lru_cache(maxsize=1 << 16)
def _word_hashes(w: str) -> tuple[int, ...]:
    """A word's own feature plus its character 3-5-grams. Words repeat (Zipf), so this is cached:
    most of a scan's hashing is a dictionary hit."""
    p = f" {w} "
    out = [_h("w:" + w)]
    for n in (3, 4, 5):
        out.extend(_h("c:" + p[i : i + n]) for i in range(len(p) - n + 1))
    return tuple(out)


def featurize(text: str) -> dict[int, float]:
    """L2-normalized sublinear TF of hashed features. ``text`` should already be normalized."""
    words = _WORD.findall(text[:MAX_FEATURE_CHARS])
    counts: Counter[int] = Counter()
    for w in words:
        counts.update(_word_hashes(w))
    counts.update(_h("b:" + a + " " + b) for a, b in itertools.pairwise(words))
    if not counts:
        return {}
    feats = {k: 1.0 + math.log(v) for k, v in counts.items()}
    norm = math.sqrt(sum(v * v for v in feats.values()))
    return {k: v / norm for k, v in feats.items()}
