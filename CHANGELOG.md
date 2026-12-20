# Changelog

## 0.2.1

- The 16 KB request limit counts the bytes received. It used to read `Content-Length`, so a chunked request
  without a token could make the gateway read a body of any size.
- A `Content-Length` that is not a number no longer raises an error in the gateway code.
- Requests rejected for size (413) or an invalid body (422) are written to the audit log and return a `request_id`.
- Changed: these responses now use `reason` like the other errors. The 422 response lists error types only and no
  longer repeats the submitted text.
- Architecture diagram in the README.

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
