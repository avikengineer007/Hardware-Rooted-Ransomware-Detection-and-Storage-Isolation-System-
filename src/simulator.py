"""
Harmless Ransomware & Normal Workload Simulator.

Safety guarantees:
1. Checks for a mandatory marker file before running.
2. Operates ONLY on generated test blocks/files on the emulated drive.
3. Keeps the XOR key so all simulated encryption is 100% reversible.
"""

from __future__ import annotations

import os
import time
import zlib
from typing import Dict, List

from src.block_layer import BLOCK_SIZE, CoWBlockDevice


MARKER_FILENAME = ".ransomware_sim_safe_marker"


def verify_marker(marker_dir: str) -> None:
    marker_path = os.path.join(marker_dir, MARKER_FILENAME)
    if not os.path.exists(marker_path):
        raise RuntimeError(
            f"Safety check failed: marker file {marker_path} not found. Refusing to run."
        )


def xor_transform(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


class WorkloadSimulator:
    """Runs harmless ransomware-like and normal workloads against CoWBlockDevice."""

    def __init__(self, device: CoWBlockDevice, marker_dir: str) -> None:
        verify_marker(marker_dir)
        self.device = device
        self.key = os.urandom(32)
        self.test_offsets: List[int] = []

    def seed_test_files(self, num_files: int = 10) -> List[int]:
        """Seed low-entropy test files with known headers (PDF, PNG, JSON)."""
        headers = [b"%PDF-1.7\n", b"\x89PNG\r\n\x1a\n", b"{\n  \"doc\": "]
        self.test_offsets = []
        for i in range(num_files):
            off = i * BLOCK_SIZE
            hdr = headers[i % len(headers)]
            body = (f"Test document {i} safe content. " * 150).encode("utf-8")
            block = (hdr + body)[:BLOCK_SIZE].ljust(BLOCK_SIZE, b"\x00")
            self.device.write(off, block)
            self.test_offsets.append(off)
        return self.test_offsets

    def run_fast_ransomware(self) -> Dict[str, float]:
        """Simulate fast read-then-overwrite encryption until isolated or finished."""
        t0 = time.time()
        changed = 0
        isolated = False
        for off in self.test_offsets:
            try:
                plain = self.device.read(off, BLOCK_SIZE)
                cipher = xor_transform(plain, self.key)
                self.device.write(off, cipher)
                changed += 1
            except PermissionError:
                isolated = True
                break
        return {
            "elapsed_sec": time.time() - t0,
            "blocks_changed": changed,
            "isolated": float(isolated),
        }

    def run_partial_encryption(self, header_bytes: int = 512) -> Dict[str, float]:
        """Simulate partial-file encryption (encrypting only file headers)."""
        t0 = time.time()
        changed = 0
        isolated = False
        for off in self.test_offsets:
            try:
                plain = self.device.read(off, BLOCK_SIZE)
                cipher_hdr = xor_transform(plain[:header_bytes], self.key)
                self.device.write(off, cipher_hdr + plain[header_bytes:])
                changed += 1
            except PermissionError:
                isolated = True
                break
        return {
            "elapsed_sec": time.time() - t0,
            "blocks_changed": changed,
            "isolated": float(isolated),
        }

    def run_normal_zip(self, start_block: int = 20, count: int = 10) -> Dict[str, float]:
        """Simulate normal zipping (writing compressed high-entropy data to new blocks)."""
        t0 = time.time()
        written = 0
        isolated = False
        raw = b"Normal compressible application data " * 200
        comp = zlib.compress(raw, level=9)
        block = (b"PK\x03\x04" + comp)[:BLOCK_SIZE].ljust(BLOCK_SIZE, b"\x00")
        for i in range(count):
            try:
                self.device.write((start_block + i) * BLOCK_SIZE, block)
                written += 1
            except PermissionError:
                isolated = True
                break
        return {
            "elapsed_sec": time.time() - t0,
            "blocks_written": written,
            "isolated": float(isolated),
        }
