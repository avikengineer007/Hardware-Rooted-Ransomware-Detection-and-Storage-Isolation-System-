"""
Hash-chained, tamper-evident audit log.
Each entry includes the SHA-256 hash of (prev_hash + canonical JSON of entry).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from typing import Any, Dict, List, Tuple


GENESIS_HASH = "0" * 64


class TamperEvidentLog:
    """Append-only hash-chained JSONL audit log."""

    def __init__(self, log_path: str) -> None:
        self.log_path = log_path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not os.path.exists(self.log_path):
            return GENESIS_HASH
        last = GENESIS_HASH
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                last = rec["hash"]
        return last

    def append(self, event_type: str, details: Dict[str, Any]) -> str:
        with self._lock:
            entry = {
                "ts": time.time(),
                "event": event_type,
                "details": details,
                "prev_hash": self._last_hash,
            }
            payload = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(payload).hexdigest()
            entry["hash"] = entry_hash

            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
                f.flush()

            self._last_hash = entry_hash
            return entry_hash

    def verify_chain(self) -> Tuple[bool, int, str]:
        """Verify the entire hash chain. Returns (valid, count, message)."""
        if not os.path.exists(self.log_path):
            return True, 0, "Empty log"

        prev = GENESIS_HASH
        count = 0
        with open(self.log_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("prev_hash") != prev:
                    return False, count, f"Broken prev_hash at line {idx}"
                recorded_hash = rec.pop("hash", None)
                payload = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
                expected_hash = hashlib.sha256(payload).hexdigest()
                if recorded_hash != expected_hash:
                    return False, count, f"Tampered hash at line {idx}"
                prev = recorded_hash
                count += 1
        return True, count, "OK"
