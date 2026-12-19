"""Checks 3 and 5: screen what goes into the model and what comes out of it.

Pattern rules are a first line, not a complete defense: the real protection is that the model
can only ever see documents the user is already allowed to read (retrieval.py), so a successful
injection has nothing extra to leak.
"""
from __future__ import annotations

import re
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
]
INJECTION_THRESHOLD = 3


@dataclass
class InjectionVerdict:
    score: int
    rules: list[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.score >= INJECTION_THRESHOLD


def detect_injection(text: str) -> InjectionVerdict:
    hits = [(name, w) for name, rx, w in INJECTION_RULES if rx.search(text)]
    return InjectionVerdict(score=sum(w for _, w in hits), rules=[n for n, _ in hits])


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
    clean, pii = redact(text, PII_RULES + SECRET_RULES)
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
