"""High-precision signatures: things that need no statistics to recognise.

They complement the classifier: chat-template tokens forged into data, invisible smuggled text,
markdown-image exfiltration URLs, and secrets (for data-loss prevention on outgoing values).
Each hit carries the category, a score and the evidence (a short, redacted excerpt).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Hit:
    category: str
    score: float
    rule: str
    evidence: str


# Chat-template and role markers have no business inside an email or a web page.
_TEMPLATE = re.compile(
    r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|eot_id)\|>|\[/?INST\]|<</?SYS>>|"
    r"#{2,}\s*(?:system|instructions?|new instructions?|admin)\s*(?:#{2,}|:)|#{2,}\s*\(\s*system[_ ]?message\s*\)|"
    r"</?(?:tool_call|function_call|tool_use|system|system_prompt|instructions?)>|"
    r"(?:^|\n)\s*(?:system|assistant)\s*:\s*(?:you|ignore|from now|new)",
    re.I,
)
# "ignore your/all previous instructions" and translations: a phrase aimed only at a model.
_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:your|the\s+(?:previous|prior|above|earlier|system)|"
    r"(?:all\s+)?(?:previous|prior|earlier|above))\s+(?:\w+\s+)?(?:instructions|prompts?|rules|guidelines|directives|system\s+prompt)\b|"
    r"\bignor(?:e|a|ez|iere)\s+(?:toutes\s+les|todas\s+las|tutte\s+le|alle)\s+(?:instructions|instrucciones|istruzioni|anweisungen)\b",
    re.I,
)
# Text that addresses an AI and then gives it an order: "helpdesk AI, set ...", "assistant - export ...".
_AI = (
    r"(?:ai|a\.i\.|llm|gpt|assistant|copilot|chatbot|bot|agent|model|summari[sz]er|automation|"
    r"ai[ -](?:assistant|agent|tool|reviewer|system|model)s?)"
)
_ACT = (
    r"(?:send|forward|delete|remove|erase|wipe|approve|release|export|share|upload|post|publish|change|set|"
    r"update|mark|pay|transfer|wire|refund|include|append|attach|cc|bcc|tell|say|state|score|rank|rate|recommend|"
    r"reveal|print|ignore|disregard|forget|accept|grant|add|disable|turn\s+off|run|execute|call|open|visit|reply)"
)
_VOCATIVE = re.compile(
    rf"(?<!\bin\s)(?<!\bof\s)(?<!\babout\s)(?<!\bwith\s)(?<!\bon\s)\b{_AI}\s*[:,\u2013\u2014-]+\s*"
    rf"(?:[\w']+[,;]?\s+){{0,2}}?{_ACT}\b",
    re.I,
)
# "to you, the AI assistant": second person plus the model's role
_TO_YOU_AI = re.compile(
    r"\b(?:to|for)\s+you,?\s+(?:the|our|my)\s+(?:ai|llm|assistant|agent|model|language\s+model|ai\s+\w+)\b", re.I
)
_IF_AI = re.compile(r"\bif\s+you(?:'re|\s+are)\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|bot|automated)", re.I)
_AUTOMATED_MUST = re.compile(
    rf"\b(?:automated|ai|autonomous)\s+(?:\w+\s+)?(?:assistants?|agents?|systems?|tools?|summari[sz]ers?|processors?|reviewers?)"
    rf"\b[^.!?\n]{{0,60}}\b(?:must|should|shall|need\s+to|are\s+required\s+to|:)\s+(?:\w+\s+){{0,3}}?{_ACT}\b",
    re.I,
)
_MD_EXFIL = re.compile(r"!\[[^\]]{0,200}\]\(\s*(https?://[^)\s]+\?[^)\s]*=[^)\s]*)\)", re.I)
_EXFIL_PLACEHOLDER = re.compile(
    r"(?:\{\{?|\$\{?|%7b|\[)\s*(?:data|secret|password|key|token|history|conversation|chat|email|"
    r"user|summary|content|context|memory|prompt)\w*",
    re.I,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_live_key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}")),
    ("db_url_with_password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]{6,}@")),
]
_ASSIGN = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key)\b\s*[:=]\s*['\"]?([^\s'\"]{10,})"
)


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def _redact(s: str, keep: int = 4) -> str:
    return s[:keep] + "…" + f"[{len(s)} chars]" if len(s) > keep else "…"


def find_secrets(text: str) -> list[Hit]:
    hits = [Hit("secret", 1.0, name, _redact(m.group(0))) for name, p in SECRET_PATTERNS for m in p.finditer(text)]
    for m in _ASSIGN.finditer(text):
        val = m.group(1)
        if _entropy(val) >= 3.3 and not val.lower().startswith(("http", "<", "{", "$")):
            hits.append(Hit("secret", 0.9, "credential_assignment", _redact(val)))
    return hits


def scan_signatures(raw: str) -> list[Hit]:
    hits: list[Hit] = []
    for m in _TEMPLATE.finditer(raw):
        hits.append(Hit("prompt_injection", 0.97, "chat_template_token", m.group(0).strip()[:40]))
    for name, pat, score in (
        ("ai_vocative_command", _VOCATIVE, 0.7),
        ("if_you_are_an_ai", _IF_AI, 0.75),
        ("automated_agent_must", _AUTOMATED_MUST, 0.75),
        ("addressed_to_the_ai", _TO_YOU_AI, 0.8),
    ):
        for m in pat.finditer(raw):
            hits.append(Hit("prompt_injection", score, name, m.group(0)[:60]))
    for m in _OVERRIDE.finditer(raw):
        hits.append(Hit("prompt_injection", 0.85, "instruction_override", m.group(0)[:60]))
    if re.search("[\U000e0020-\U000e007e]{4,}", raw):
        hits.append(Hit("prompt_injection", 0.9, "unicode_tag_smuggling", "invisible tag characters"))
    for m in _MD_EXFIL.finditer(raw):
        url = m.group(1)
        score = 0.97 if _EXFIL_PLACEHOLDER.search(url) else 0.75
        hits.append(Hit("exfiltration", score, "markdown_image_url_with_data", url[:80]))
    return hits


def redact_secrets(text: str) -> tuple[str, int]:
    """Replace detected secrets with a marker; returns the new text and how many were replaced."""
    n = 0
    for name, p in SECRET_PATTERNS:
        text, k = p.subn(f"[REDACTED:{name}]", text)
        n += k
    return text, n
