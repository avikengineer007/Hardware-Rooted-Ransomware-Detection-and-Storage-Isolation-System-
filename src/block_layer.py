"""
Block Interception Layer & Copy-on-Write (CoW) Snapshot Engine.

Implements:
1. Block-level storage backed by a raw image file.
2. Host-invisible Copy-on-Write (CoW) snapshots with quota enforcement.
3. NBD (Network Block Device) newstyle server for Linux VM / Pi integration.
4. Read-only isolation enforcement at the block layer.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


BLOCK_SIZE = 4096

# NBD Protocol Constants
NBD_MAGIC = b"NBDMAGIC"
IHAVEOPT = b"IHAVEOPT"
NBD_FLAG_FIXED_NEWSTYLE = 1 << 0
NBD_FLAG_NO_ZEROES = 1 << 1
NBD_FLAG_HAS_FLAGS = 1 << 0
NBD_FLAG_READ_ONLY = 1 << 1
NBD_FLAG_SEND_FLUSH = 1 << 2
NBD_FLAG_SEND_TRIM = 1 << 5

NBD_OPT_EXPORT_NAME = 1
NBD_OPT_ABORT = 2
NBD_OPT_LIST = 3
NBD_OPT_GO = 7

NBD_REP_ACK = 1
NBD_REP_SERVER = 2
NBD_REP_ERR_UNSUP = (1 << 31) | 1

NBD_REQUEST_MAGIC = 0x25609513
NBD_SIMPLE_REPLY_MAGIC = 0x67446698

NBD_CMD_READ = 0
NBD_CMD_WRITE = 1
NBD_CMD_DISC = 2
NBD_CMD_FLUSH = 3
NBD_CMD_TRIM = 4

NBD_EPERM = 1
NBD_EIO = 5
NBD_EINVAL = 22
NBD_ENOSPC = 28


@dataclass
class BlockIOEvent:
    """Telemetry event emitted for every intercepted block operation."""
    op: str  # "READ", "WRITE", "TRIM", "FLUSH"
    offset: int
    length: int
    timestamp: float
    old_data: Optional[bytes] = None
    new_data: Optional[bytes] = None


@dataclass
class Snapshot:
    """A host-invisible Copy-on-Write snapshot."""
    snap_id: str
    created_at: float
    reason: str
    # Maps block_index -> original 4KB block bytes before first modification
    cow_blocks: Dict[int, bytes] = field(default_factory=dict)
    frozen: bool = False

    @property
    def size_bytes(self) -> int:
        return len(self.cow_blocks) * BLOCK_SIZE


class CoWBlockDevice:
    """
    Block device with host-invisible Copy-on-Write snapshots and isolation lock.
    Thread-safe for concurrent NBD / simulator access.
    """

    def __init__(
        self,
        image_path: str,
        size_bytes: int = 16 * 1024 * 1024,
        max_snapshot_bytes: int = 32 * 1024 * 1024,
        max_snapshots: int = 16,
    ) -> None:
        self.image_path = image_path
        self.size_bytes = size_bytes
        self.max_snapshot_bytes = max_snapshot_bytes
        self.max_snapshots = max_snapshots
        self._lock = threading.RLock()
        self._isolated = False
        self._snapshots: List[Snapshot] = []
        self._observers: List[Callable[[BlockIOEvent], None]] = []

        os.makedirs(os.path.dirname(os.path.abspath(image_path)), exist_ok=True)
        if not os.path.exists(image_path):
            with open(image_path, "wb") as f:
                f.truncate(size_bytes)
        else:
            self.size_bytes = os.path.getsize(image_path)

        self._file = open(image_path, "r+b")

    def close(self) -> None:
        with self._lock:
            if not self._file.closed:
                self._file.flush()
                self._file.close()

    def register_observer(self, callback: Callable[[BlockIOEvent], None]) -> None:
        with self._lock:
            self._observers.append(callback)

    def _emit(self, event: BlockIOEvent) -> None:
        for cb in list(self._observers):
            cb(event)

    @property
    def is_isolated(self) -> bool:
        with self._lock:
            return self._isolated

    def set_isolated(self, isolated: bool) -> None:
        with self._lock:
            self._isolated = isolated

    def total_snapshot_bytes(self) -> int:
        with self._lock:
            return sum(s.size_bytes for s in self._snapshots)

    def create_snapshot(self, reason: str = "periodic", frozen: bool = False) -> Snapshot:
        with self._lock:
            # Enforce max_snapshots by pruning oldest non-frozen snapshot
            while len(self._snapshots) >= self.max_snapshots:
                pruned = False
                for i, s in enumerate(self._snapshots):
                    if not s.frozen:
                        self._snapshots.pop(i)
                        pruned = True
                        break
                if not pruned:
                    self._snapshots.pop(0)

            snap_id = f"snap_{int(time.time() * 1000)}_{len(self._snapshots)}"
            snap = Snapshot(snap_id=snap_id, created_at=time.time(), reason=reason, frozen=frozen)
            self._snapshots.append(snap)
            return snap

    def list_snapshots(self) -> List[Snapshot]:
        with self._lock:
            return list(self._snapshots)

    def _record_cow(self, offset: int, length: int) -> None:
        """Save original blocks into any active snapshot that hasn't recorded them yet."""
        if not self._snapshots:
            return

        start_blk = offset // BLOCK_SIZE
        end_blk = (offset + length - 1) // BLOCK_SIZE

        for blk in range(start_blk, end_blk + 1):
            blk_off = blk * BLOCK_SIZE
            if blk_off >= self.size_bytes:
                break
            # Check if any snapshot needs this block
            need_read = any(blk not in s.cow_blocks for s in self._snapshots)
            if not need_read:
                continue

            self._file.seek(blk_off)
            orig = self._file.read(BLOCK_SIZE)
            for s in self._snapshots:
                if blk not in s.cow_blocks:
                    # Enforce snapshot space quota
                    if self.total_snapshot_bytes() + BLOCK_SIZE > self.max_snapshot_bytes:
                        self._evict_oldest_non_frozen()
                    if self.total_snapshot_bytes() + BLOCK_SIZE <= self.max_snapshot_bytes:
                        s.cow_blocks[blk] = orig

    def _evict_oldest_non_frozen(self) -> None:
        for i, s in enumerate(self._snapshots):
            if not s.frozen:
                self._snapshots.pop(i)
                return

    def restore_snapshot(self, snap_id: str) -> int:
        """Restore the backing image to the exact state of `snap_id`. Returns blocks restored."""
        with self._lock:
            idx = next((i for i, s in enumerate(self._snapshots) if s.snap_id == snap_id), None)
            if idx is None:
                raise KeyError(f"Snapshot not found: {snap_id}")

            # Replay CoW blocks from newest snapshot back to target snapshot
            blocks_to_restore: Dict[int, bytes] = {}
            for s in reversed(self._snapshots[idx:]):
                blocks_to_restore.update(s.cow_blocks)

            for blk, data in blocks_to_restore.items():
                self._file.seek(blk * BLOCK_SIZE)
                self._file.write(data)
            self._file.flush()

            # Drop snapshots newer than the restored one
            self._snapshots = self._snapshots[: idx + 1]
            return len(blocks_to_restore)

    def read(self, offset: int, length: int) -> bytes:
        with self._lock:
            if offset < 0 or offset + length > self.size_bytes:
                raise ValueError("Read out of bounds")
            self._file.seek(offset)
            data = self._file.read(length)
        self._emit(BlockIOEvent(op="READ", offset=offset, length=length, timestamp=time.time(), new_data=data))
        return data

    def write(self, offset: int, data: bytes) -> None:
        length = len(data)
        with self._lock:
            if self._isolated:
                raise PermissionError("Device is ISOLATED (read-only)")
            if offset < 0 or offset + length > self.size_bytes:
                raise ValueError("Write out of bounds")

            self._file.seek(offset)
            old_data = self._file.read(length)
            self._record_cow(offset, length)

            self._file.seek(offset)
            self._file.write(data)
            self._file.flush()

        self._emit(
            BlockIOEvent(
                op="WRITE",
                offset=offset,
                length=length,
                timestamp=time.time(),
                old_data=old_data,
                new_data=data,
            )
        )

    def trim(self, offset: int, length: int) -> None:
        with self._lock:
            if self._isolated:
                raise PermissionError("Device is ISOLATED (read-only)")
            if offset < 0 or offset + length > self.size_bytes:
                raise ValueError("Trim out of bounds")

            self._file.seek(offset)
            old_data = self._file.read(length)
            self._record_cow(offset, length)

            self._file.seek(offset)
            self._file.write(b"\x00" * length)
            self._file.flush()

        self._emit(
            BlockIOEvent(
                op="TRIM",
                offset=offset,
                length=length,
                timestamp=time.time(),
                old_data=old_data,
                new_data=b"\x00" * length,
            )
        )

    def flush(self) -> None:
        with self._lock:
            self._file.flush()
        self._emit(BlockIOEvent(op="FLUSH", offset=0, length=0, timestamp=time.time()))


class NBDServer:
    """
    Minimal NBD (Network Block Device) newstyle server over TCP.
    Allows Linux VM (`nbd-client 127.0.0.1 10809 /dev/nbd0`) or Raspberry Pi
    to mount `CoWBlockDevice` as a real kernel block device.
    """

    def __init__(self, device: CoWBlockDevice, host: str = "127.0.0.1", port: int = 10809) -> None:
        self.device = device
        self.host = host
        self.port = port
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        self._sock.settimeout(0.5)
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Client disconnected")
            buf.extend(chunk)
        return bytes(buf)

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            # 1. Newstyle handshake
            flags = NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES
            conn.sendall(NBD_MAGIC + IHAVEOPT + struct.pack(">H", flags))
            client_flags = struct.unpack(">I", self._recv_exact(conn, 4))[0]
            no_zeroes = bool(client_flags & NBD_FLAG_NO_ZEROES)

            # 2. Option haggling
            while True:
                magic = self._recv_exact(conn, 8)
                if magic != IHAVEOPT:
                    return
                opt, opt_len = struct.unpack(">II", self._recv_exact(conn, 8))
                _ = self._recv_exact(conn, opt_len)

                if opt == NBD_OPT_EXPORT_NAME:
                    eflags = NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH | NBD_FLAG_SEND_TRIM
                    if self.device.is_isolated:
                        eflags |= NBD_FLAG_READ_ONLY
                    resp = struct.pack(">QH", self.device.size_bytes, eflags)
                    if not no_zeroes:
                        resp += b"\x00" * 124
                    conn.sendall(resp)
                    break
                elif opt == NBD_OPT_ABORT:
                    conn.sendall(struct.pack(">QIII", 0x3E889045565A9, opt, NBD_REP_ACK, 0))
                    return
                else:
                    conn.sendall(struct.pack(">QIII", 0x3E889045565A9, opt, NBD_REP_ERR_UNSUP, 0))

            # 3. Transmission phase
            while self._running:
                hdr = self._recv_exact(conn, 28)
                magic, _cflags, cmd_type, handle, offset, length = struct.unpack(">IHHQQI", hdr)
                if magic != NBD_REQUEST_MAGIC:
                    break

                err = 0
                payload = b""
                try:
                    if cmd_type == NBD_CMD_READ:
                        payload = self.device.read(offset, length)
                    elif cmd_type == NBD_CMD_WRITE:
                        data = self._recv_exact(conn, length)
                        self.device.write(offset, data)
                    elif cmd_type == NBD_CMD_FLUSH:
                        self.device.flush()
                    elif cmd_type == NBD_CMD_TRIM:
                        self.device.trim(offset, length)
                    elif cmd_type == NBD_CMD_DISC:
                        break
                    else:
                        err = NBD_EINVAL
                except PermissionError:
                    err = NBD_EPERM
                except ValueError:
                    err = NBD_EINVAL
                except OSError:
                    err = NBD_EIO

                conn.sendall(struct.pack(">IIQ", NBD_SIMPLE_REPLY_MAGIC, err, handle) + payload)
        except (ConnectionError, OSError):
            pass
        finally:
            conn.close()
