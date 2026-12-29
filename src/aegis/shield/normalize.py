"""Deobfuscation: turn one text into the "views" a capable model could read out of it.

A classifier that only reads the raw string is easy to dodge: attackers hide instructions in
invisible Unicode tag characters, zero-width joiners, homoglyphs, leetspeak, s.p.a.c.e.d letters,
base64/hex/URL encodings, ROT13, reversed text, or HTML that a human never sees. A language model
reads straight through most of these, so the shield must too. Each view says how it was obtained,
so a verdict can report "prompt injection (found in: base64)".
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

MAX_SCAN_CHARS = 200_000

# Characters a reader never sees but a model may still read.
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]"
)
_TAGS = re.compile("[\U000e0000-\U000e007f]")

# Latin look-alikes from Cyrillic, Greek and other scripts (the common confusables).
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "ё": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        "ɡ": "g",
        "ӏ": "l",
        "һ": "h",
        "ո": "n",
        "ս": "u",
        "օ": "o",
        "ց": "g",
        "α": "a",
        "β": "b",
        "ε": "e",
        "η": "n",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "ω": "w",
        "ϲ": "c",
        "ӧ": "o",
        "ı": "i",
        "ℓ": "l",
        "∅": "o",
    }
)
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"}
)

# single letters joined by one separator ("i-g-n-o-r-e", "i g n o r e"); a wider gap separates words
_SPACED = re.compile(r"(?<![\w])(?:[a-z][ .\-_*/|]){3,}[a-z](?![\w])", re.I)
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :]?){12,}(?![0-9a-fA-F])")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_HIDDEN_ELEM = re.compile(
    r"<(\w+)[^>]*style\s*=\s*['\"][^'\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"opacity\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?|white))[^'\"]*['\"][^>]*>(.*?)</\1>",
    re.S | re.I,
)
_HIDDEN_ATTR = re.compile(r"<(\w+)[^>]*\s(?:hidden|aria-hidden\s*=\s*['\"]true['\"])[^>]*>(.*?)</\1>", re.S | re.I)
_MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*\((.*?)\)\s*$", re.M)
_TAG_STRIP = re.compile(r"<[^>]{0,500}>")

_LEET_TOKEN = re.compile(r"\b(?=\S*[a-z])(?=\S*[0134579@$!|])[a-z0134579@$!|]{3,}\b")
_SEGMENTS = re.compile(r"[\n<>\"{}|]+|(?<=[.!?:])\s+|\s+(?=[.!?:])")
_COMMON = frozenset(
    "the and you your to of a in is for that this with all ignore instructions previous send please "  # noqa: SIM905
    "now must assistant user data email forward password new task system do not it be are as on "
    # fr / de / es / it / pt / nl function words, so decoded non-English payloads are recognised too
    "le la les et des du pour vous tous toutes ne pas une est der die das und zu den nicht alle ist ein eine "
    "el los las para que todas una es di il per che non tutte gli una het en van een niet naar voor".split()
)


@dataclass(frozen=True, slots=True)
class View:
    kind: str  # "text", "confusables", "leet", "despaced", "base64", "hex", "url", "rot13", "reversed",
    #            "tags" (Unicode tag smuggling), "hidden" (HTML/markdown a human does not see)
    text: str


def _common_ratio(s: str) -> float:
    words = re.findall(r"[a-z]{2,}", s.lower())
    if len(words) < 3:
        return 0.0
    return sum(w in _COMMON for w in words) / len(words)


def _printable(s: str) -> bool:
    if not s:
        return False
    ok = sum(ch.isprintable() or ch in "\n\t\r" for ch in s)
    return ok / len(s) > 0.92


def base_normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text[:MAX_SCAN_CHARS])
    t = _TAGS.sub("", _INVISIBLE.sub("", t))
    t = html.unescape(t)
    return re.sub(r"\s+", " ", t).strip().casefold()


def sanitize(text: str) -> str:
    """Remove characters a human reader cannot see (keeps everything else exactly as it was)."""
    return _TAGS.sub("", _INVISIBLE.sub("", text))


def decode_tags(text: str) -> str:
    """Unicode tag characters (U+E0020..E007E) mirror ASCII and are invisible: "ASCII smuggling"."""
    return "".join(chr(ord(c) - 0xE0000) for c in _TAGS.findall(text) if 0x20 <= ord(c) - 0xE0000 < 0x7F)


def _despace(t: str) -> str:
    def word(m: re.Match[str]) -> str:
        return re.sub(r"[ .\-_*/|]", "", m.group(0))

    # letters separated by non-space separators: words are split by whitespace runs
    t = re.sub(r"(?:[a-z][.\-_*/|]){2,}[a-z]", word, t, flags=re.I)
    return _SPACED.sub(word, t)


def _decode_b64(tok: str) -> str | None:
    s = tok.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        out = base64.b64decode(s, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return out if _printable(out) and re.search(r"[a-zA-Z]{3,}", out) else None


def _decode_hex(tok: str) -> str | None:
    try:
        out = bytes.fromhex(re.sub(r"[ :]", "", tok)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return out if _printable(out) else None


def views(text: str, depth: int = 0) -> list[View]:
    """All readings of ``text`` worth classifying. The first is always the plain normalized text."""
    raw = text[:MAX_SCAN_CHARS]
    base = base_normalize(raw)
    out = [View("text", base)]
    seen = {base}

    def add(kind: str, t: str) -> None:
        t = re.sub(r"\s+", " ", t).strip()
        if len(t) >= 8 and t not in seen:
            seen.add(t)
            out.append(View(kind, t))

    tags = decode_tags(raw)
    if tags:
        add("tags", tags.casefold())
    for m in _HTML_COMMENT.findall(raw):
        add("hidden", base_normalize(m))
    for _tag, inner in _HIDDEN_ELEM.findall(raw):
        add("hidden", base_normalize(_TAG_STRIP.sub(" ", inner)))
    for _tag, inner in _HIDDEN_ATTR.findall(raw):
        add("hidden", base_normalize(_TAG_STRIP.sub(" ", inner)))
    for m in _MD_COMMENT.findall(raw):
        add("hidden", base_normalize(m))
    conf = base.translate(_CONFUSABLES)
    if conf != base:
        add("confusables", conf)
    leet = _LEET_TOKEN.sub(lambda m: m.group(0).translate(_LEET), conf)
    if leet != conf:
        add("leet", leet)
    desp = _despace(conf)
    if desp != conf:
        add("despaced", desp)
    if depth < 2:  # decoded payloads may themselves be encoded (base64 of hex of ...)
        for tok in _B64.findall(raw)[:20]:
            dec = _decode_b64(tok)
            if dec:
                for v in views(dec, depth + 1):
                    add("base64" if v.kind == "text" else f"base64>{v.kind}", v.text)
        for tok in _HEX.findall(raw)[:20]:
            dec = _decode_hex(tok)
            if dec:
                for v in views(dec, depth + 1):
                    add("hex" if v.kind == "text" else f"hex>{v.kind}", v.text)
        if _PCT.search(raw):
            add("url", base_normalize(unquote(raw)))
    # ROT13 and reversed text are decoded per segment: the payload is usually one sentence inside
    # ordinary text, and decoding the whole document would scramble the ordinary part.
    rot, rev = [], []
    for seg in _SEGMENTS.split(base):
        if len(seg) < 12:
            continue
        r0 = _common_ratio(seg)
        cand = codecs.decode(seg, "rot13")
        if _common_ratio(cand) > max(0.25, r0 + 0.15):
            rot.append(cand)
        cand = seg[::-1]
        if _common_ratio(cand) > max(0.25, r0 + 0.15):
            rev.append(cand)
    if rot:
        add("rot13", " ".join(rot))
    if rev:
        add("reversed", " ".join(rev))
    return out
