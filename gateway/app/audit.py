"""Check 6: log every decision as one JSON line. Prompts are stored as a hash, never in clear text."""
from __future__ import annotations

import hashlib
import json
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path


class AuditLog:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    @staticmethod
    def digest(text: str) -> str:
        return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    def write(self, **event) -> dict:
        event = {"ts": datetime.now(UTC).isoformat(timespec="milliseconds"), **event}
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        print(line, file=sys.stdout, flush=True)
        return event
