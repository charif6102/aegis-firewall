"""Personal data detectors with validation, so numbers that merely look like IDs don't count.

Regex-only PII filters are known for false positives (any 16 digits "is a card"). Each detector here
checks what the identifier itself can prove: IBAN mod-97, card Luhn plus a known issuer prefix, the
French NIR control key, US SSN reserved ranges, phone digit counts. Used by the policy condition
``pii_in`` (keep personal data from leaving through a tool) and by the event-log redaction.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PiiHit:
    kind: str
    start: int
    end: int

    def masked(self, text: str) -> str:
        v = text[self.start : self.end]
        return v[:2] + "…" + v[-2:] if len(v) > 6 else "…"


_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SSN = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_NIR = re.compile(r"\b([12])[ ]?(\d{2})[ ]?(0[1-9]|1[0-2]|[2-9]\d)[ ]?(\d{2}|2[AB])[ ]?(\d{3})[ ]?(\d{3})[ ]?(\d{2})\b")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?(?:\(?\d{1,4}\)?[ .-]?){2,5}\d{2,4}(?![\w])")

IBAN_LENGTHS = {
    "AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
    "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "MA": 28, "TN": 24, "TR": 26, "AE": 23, "SA": 24,
}  # fmt: skip


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    num = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(num) % 97 == 1


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def card_ok(raw: str) -> bool:
    d = re.sub(r"[ -]", "", raw)
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    n, p2, p4 = len(d), int(d[:2]), int(d[:4])
    issuer = (
        (d[0] == "4" and n in (13, 16, 19))  # Visa
        or ((51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16)  # Mastercard
        or (p2 in (34, 37) and n == 15)  # Amex
        or (p2 in (36, 38) and n == 14)  # Diners
        or ((d[:4] == "6011" or d[:2] == "65") and 16 <= n <= 19)  # Discover
        or (3528 <= p4 <= 3589 and 16 <= n <= 19)  # JCB
    )
    return issuer and luhn_ok(d)


def nir_ok(m: re.Match[str]) -> bool:
    body = "".join(m.groups()[:6]).replace("2A", "19").replace("2B", "18")
    return 97 - int(body) % 97 == int(m.group(7))


def ssn_ok(m: re.Match[str]) -> bool:
    a, g, s = m.groups()
    return a not in ("000", "666") and not a.startswith("9") and g != "00" and s != "0000"


_DATE = re.compile(r"\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b|\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b")
_US_PHONE = re.compile(r"^\(?\d{3}\)?[ .-]?\d{3}[ .-]\d{4}$")


def phone_ok(raw: str) -> bool:
    r = raw.strip()
    digits = re.sub(r"\D", "", r)
    if not 8 <= len(digits) <= 15 or len(set(digits)) <= 2 or _DATE.search(r):
        return False
    # international (+33 6 12 ...), grouped with spaces or dots (06 12 34 56 78), or US (415) 555-0132;
    # hyphen-only digit groups are usually references, dates or IDs
    return r.startswith("+") or bool(_US_PHONE.match(r)) or (bool(re.search(r"[ .]", r)) and "-" not in r)


Detector = tuple[str, re.Pattern[str], Callable[[re.Match[str]], bool]]
DETECTORS: list[Detector] = [
    ("email", _EMAIL, lambda m: True),
    ("iban", _IBAN, lambda m: iban_ok(m.group(0))),
    ("card", _CARD, lambda m: card_ok(m.group(0))),
    ("nir_fr", _NIR, nir_ok),
    ("ssn_us", _SSN, ssn_ok),
    ("phone", _PHONE, lambda m: phone_ok(m.group(0))),
]
KINDS = frozenset(k for k, _, _ in DETECTORS)


def find_pii(text: str, kinds: frozenset[str] | None = None) -> list[PiiHit]:
    hits: list[PiiHit] = []
    taken: list[tuple[int, int]] = []
    for kind, pat, ok in DETECTORS:  # order matters: a valid IBAN or card is not also a phone number
        if kinds is not None and kind not in kinds:
            continue
        for m in pat.finditer(text):
            if any(m.start() < e and s < m.end() for s, e in taken) or not ok(m):
                continue
            hits.append(PiiHit(kind, m.start(), m.end()))
            taken.append((m.start(), m.end()))
    return sorted(hits, key=lambda h: h.start)


def redact_pii(text: str, kinds: frozenset[str] | None = None) -> tuple[str, int]:
    hits = find_pii(text, kinds)
    for h in reversed(hits):
        text = text[: h.start] + f"[{h.kind.upper()}]" + text[h.end :]
    return text, len(hits)
