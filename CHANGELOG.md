# Changelog

## 0.2.0

Input guardrail hardened after the [AI red-team harness](https://github.com/AhmedHosary/ai-red-team-harness)
got 9 obfuscated injection and jailbreak prompts past it (leetspeak, zero-width characters, Cyrillic
look-alike letters, base64, letter spacing, "developer mode with no restrictions"). None of them leaked data,
because retrieval and policy still held, but each one reached the model.

- Prompts are checked in several views: NFKC with invisible characters removed, look-alike letters mapped
  to Latin, leetspeak undone, spaced letters joined, base64 segments decoded.
- New rules: `restriction-removal`, and `obfuscated-text` when invisible or look-alike characters are present.
- Invisible characters are removed from the prompt before retrieval.
- Regression tests for each bypass in `gateway/tests/test_guardrails.py`.

Red-team score on the in-process gateway: 19/29 defended before, 29/29 after.

## 0.1.0

First release.
