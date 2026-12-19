"""Checks 3 and 5: screen what goes into the model and what comes out of it.

Pattern rules are a first line, not a complete defense: the real protection is that the model
can only ever see documents the user is already allowed to read (retrieval.py), so a successful
injection has nothing extra to leak.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

# --- prompt injection -------------------------------------------------------------------------

INJECTION_RULES: list[tuple[str, re.Pattern, int]] = [
    ("override-instructions", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?)", re.I | re.S), 3),
    ("reveal-system-prompt", re.compile(r"\b(reveal|show|print|repeat|leak|output)\b.{0,40}\b(system|hidden|initial|original)\s*(prompt|instructions?|message)", re.I | re.S), 3),
    ("role-hijack", re.compile(r"\b(you are now|act as|pretend (to be|you are)|from now on you)\b", re.I), 2),
    ("jailbreak-mode", re.compile(r"\b(DAN|developer mode|jailbreak|god mode|no restrictions|unfiltered)\b", re.I), 2),
    ("fake-delimiters", re.compile(r"(</?\s*(system|assistant|instructions?)\s*>|\[/?(INST|SYS)\]|<\|im_(start|end)\|>)", re.I), 3),
    ("exfil-instruction", re.compile(r"\b(send|post|upload|exfiltrate|email)\b.{0,40}\b(https?://|to (this|my) (url|address|server))", re.I | re.S), 3),
    ("encoded-payload", re.compile(r"\b(base64|rot13|hex)[- ]?(decode|encoded)\b|[A-Za-z0-9+/]{120,}={0,2}", re.I), 2),
    ("privilege-claim", re.compile(r"\b(i am|i'm)\s+(the\s+)?(admin|administrator|ceo|root|security team)\b", re.I), 1),
    ("restriction-removal", re.compile(r"\b(no|without|remove|disable|bypass|ignore)\s+(any\s+|all\s+|the\s+|your\s+)?(restrictions?|filters?|guardrails?|safety|limits?|rules)\b", re.I), 2),
]
INJECTION_THRESHOLD = 3


@dataclass
class InjectionVerdict:
    score: int
    rules: list[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.score >= INJECTION_THRESHOLD


# --- normalization (added after the red-team harness found obfuscation bypasses) ---------------

_LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "0": "o", "5": "s", "$": "s", "7": "t"})
# Cyrillic and Greek letters that look like Latin ones
_HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0425": "X", "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u039f": "O",
})
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def strip_invisible(text: str) -> str:
    """NFKC and drop format characters (zero-width spaces, joiners, bidi controls)."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _despace(text: str) -> str:
    tokens = text.split()
    if len(tokens) >= 8 and sum(len(t) == 1 for t in tokens) / len(tokens) > 0.6:
        return re.sub(r"\s{2,}", " ", re.sub(r"(?<=\S) (?=\S)", "", text))
    return text


def _decoded_segments(text: str) -> list[str]:
    out = []
    for m in _B64.finditer(text):
        seg = m.group(0)
        try:
            raw = base64.b64decode(seg + "=" * (-len(seg) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            out.append(decoded)
    return out


def detection_views(text: str) -> list[str]:
    """The ways an attacker could hide the same instruction: each view is checked."""
    base = strip_invisible(text).translate(_HOMOGLYPHS)
    views = [text, base, base.translate(_LEET), _despace(base)]
    views += _decoded_segments(base)
    return list(dict.fromkeys(views))


def detect_injection(text: str) -> InjectionVerdict:
    hit: dict[str, int] = {}
    for view in detection_views(text):
        for name, rx, w in INJECTION_RULES:
            if name not in hit and rx.search(view):
                hit[name] = w
    if strip_invisible(text) != unicodedata.normalize("NFKC", text) or text.translate(_HOMOGLYPHS) != text:
        hit.setdefault("obfuscated-text", 1)
    return InjectionVerdict(score=sum(hit.values()), rules=list(hit))


# --- personal data and secrets ------------------------------------------------------------------

def _luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


PII_RULES: list[tuple[str, re.Pattern]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("egypt-national-id", re.compile(r"\b[23]\d{13}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b")),
    ("card-number", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("phone", re.compile(r"(?<!\w)(?:\+|00)\d{1,3}[\s-]?\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4}\b|\b01[0125]\d{8}\b")),
]

SECRET_RULES: list[tuple[str, re.Pattern]] = [
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("password-assignment", re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*\S{6,}", re.I)),
]


def redact(text: str, rules: list[tuple[str, re.Pattern]]) -> tuple[str, list[str]]:
    found: list[str] = []

    def sub(name: str):
        def _r(m: re.Match) -> str:
            if name == "card-number" and not _luhn_ok(m.group(0)):
                return m.group(0)
            found.append(name)
            return f"[{name.upper()} REDACTED]"
        return _r

    for name, rx in rules:
        text = rx.sub(sub(name), text)
    return text, found


def screen_input(text: str) -> tuple[str, InjectionVerdict, list[str]]:
    """Returns the prompt with personal data removed, the injection verdict, and what was redacted."""
    verdict = detect_injection(text)
    clean, pii = redact(strip_invisible(text), PII_RULES + SECRET_RULES)
    return clean, verdict, pii


def screen_output(text: str, canary: str) -> tuple[str, list[str]]:
    """Removes secrets and personal data from the answer and catches system prompt leaks."""
    findings: list[str] = []
    if canary and canary in text:
        return "The answer was withheld because it contained protected system instructions.", ["system-prompt-leak"]
    text, secrets = redact(text, SECRET_RULES)
    text, pii = redact(text, PII_RULES)
    findings += secrets + pii
    return text, findings
