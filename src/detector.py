"""
Deterministic Block-Level Ransomware Detection Engine.

Signals:
1. Shannon entropy & entropy delta (low-to-high transitions)
2. Read-then-overwrite correlation
3. Damaged file headers (magic-byte corruption)
4. Decoy / canary block modifications
5. Mass deletes / TRIM bursts
6. Sustained write rate
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Set, Tuple

from src.block_layer import BlockIOEvent


KNOWN_HEADERS: Tuple[bytes, ...] = (
    b"%PDF",
    b"PK\x03\x04",
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"SQLite format 3",
    b"<!DOCTY",
    b"{\n",
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte [0.0, 8.0]."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def has_known_header(data: bytes) -> Optional[bytes]:
    for hdr in KNOWN_HEADERS:
        if data.startswith(hdr):
            return hdr
    return None


@dataclass
class DetectorConfig:
    suspicious_threshold: float = 35.0
    isolated_threshold: float = 75.0
    score_decay_per_sec: float = 0.5
    read_window_sec: float = 30.0
    rate_window_sec: float = 5.0
    high_entropy_threshold: float = 7.2
    entropy_delta_threshold: float = 2.0


class RansomwareDetector:
    """Deterministic sliding-window & cumulative block-level detector."""

    def __init__(
        self,
        config: Optional[DetectorConfig] = None,
        canary_offsets: Optional[Set[int]] = None,
    ) -> None:
        self.config = config or DetectorConfig()
        self.canary_offsets: Set[int] = canary_offsets or set()
        self._lock = threading.Lock()
        self._score: float = 0.0
        self._last_update: float = time.time()
        self._recent_reads: Dict[int, float] = {}
        self._recent_writes: Deque[Tuple[float, int]] = deque()
        self._recent_trims: Deque[float] = deque()
        self.metrics: Dict[str, int] = {
            "entropy_spikes": 0,
            "read_then_overwrite": 0,
            "header_damage": 0,
            "canary_hits": 0,
            "trim_bursts": 0,
        }

    @property
    def score(self) -> float:
        with self._lock:
            self._apply_decay(time.time())
            return self._score

    def reset(self) -> None:
        with self._lock:
            self._score = 0.0
            self._recent_reads.clear()
            self._recent_writes.clear()
            self._recent_trims.clear()
            for k in self.metrics:
                self.metrics[k] = 0

    def _apply_decay(self, now: float) -> None:
        dt = max(0.0, now - self._last_update)
        self._score = max(0.0, self._score - dt * self.config.score_decay_per_sec)
        self._last_update = now

    def process_event(self, event: BlockIOEvent) -> float:
        """Process a BlockIOEvent and return the updated risk score."""
        with self._lock:
            now = event.timestamp
            self._apply_decay(now)

            if event.op == "READ":
                self._recent_reads[event.offset] = now
                # Prune old reads
                cutoff = now - self.config.read_window_sec
                self._recent_reads = {k: v for k, v in self._recent_reads.items() if v >= cutoff}
                return self._score

            if event.op == "TRIM":
                if event.offset in self.canary_offsets:
                    self._score += 80.0
                    self.metrics["canary_hits"] += 1
                self._recent_trims.append(now)
                cutoff = now - self.config.rate_window_sec
                while self._recent_trims and self._recent_trims[0] < cutoff:
                    self._recent_trims.popleft()
                if len(self._recent_trims) >= 8:
                    self._score += 15.0
                    self.metrics["trim_bursts"] += 1
                return self._score

            if event.op == "WRITE" and event.new_data is not None:
                # 1. Canary / decoy block check
                if event.offset in self.canary_offsets:
                    self._score += 80.0
                    self.metrics["canary_hits"] += 1

                # 2. Read-then-overwrite correlation
                was_read = event.offset in self._recent_reads
                if was_read:
                    self._score += 8.0
                    self.metrics["read_then_overwrite"] += 1

                # 3. Entropy delta (avoids false positives on already-compressed files)
                h_new = shannon_entropy(event.new_data)
                h_old = shannon_entropy(event.old_data) if event.old_data else 0.0
                delta_h = h_new - h_old
                if h_new >= self.config.high_entropy_threshold and delta_h >= self.config.entropy_delta_threshold:
                    # Stronger signal if paired with read-then-overwrite
                    self._score += 18.0 if was_read else 6.0
                    self.metrics["entropy_spikes"] += 1

                # 4. Damaged file header check
                if event.old_data:
                    old_hdr = has_known_header(event.old_data)
                    if old_hdr is not None and not event.new_data.startswith(old_hdr):
                        self._score += 25.0
                        self.metrics["header_damage"] += 1

                # 5. Write rate tracking
                self._recent_writes.append((now, event.length))
                cutoff = now - self.config.rate_window_sec
                while self._recent_writes and self._recent_writes[0][0] < cutoff:
                    self._recent_writes.popleft()

            return self._score
