import socket
import struct
import tempfile
import os

from src.block_layer import (
    CoWBlockDevice,
    NBDServer,
    NBD_CMD_READ,
    NBD_CMD_WRITE,
    NBD_CMD_DISC,
    NBD_OPT_EXPORT_NAME,
    NBD_REQUEST_MAGIC,
    NBD_SIMPLE_REPLY_MAGIC,
    IHAVEOPT,
)


def test_cow_snapshot_create_and_restore():
    with tempfile.TemporaryDirectory() as tmp:
        img = os.path.join(tmp, "disk.img")
        dev = CoWBlockDevice(img, size_bytes=1024 * 1024)
        try:
            dev.write(0, b"CLEAN_HEADER_DATA" + b"\x00" * 100)
            snap = dev.create_snapshot(reason="baseline")

            # Overwrite with simulated ransomware garbage
            dev.write(0, b"ENCRYPTED_GARBAGE" + b"\xff" * 100)
            assert dev.read(0, 17) == b"ENCRYPTED_GARBAGE"

            # Restore snapshot
            restored = dev.restore_snapshot(snap.snap_id)
            assert restored >= 1
            assert dev.read(0, 17) == b"CLEAN_HEADER_DATA"
        finally:
            dev.close()


def test_isolation_blocks_writes_and_trims():
    with tempfile.TemporaryDirectory() as tmp:
        img = os.path.join(tmp, "disk.img")
        dev = CoWBlockDevice(img, size_bytes=1024 * 1024)
        try:
            dev.write(0, b"HELLO")
            dev.set_isolated(True)
            try:
                dev.write(0, b"FAIL")
                assert False, "Write should fail when isolated"
            except PermissionError:
                pass
            try:
                dev.trim(0, 4096)
                assert False, "Trim should fail when isolated"
            except PermissionError:
                pass
            assert dev.read(0, 5) == b"HELLO"
        finally:
            dev.close()


def test_nbd_server_read_write():
    with tempfile.TemporaryDirectory() as tmp:
        img = os.path.join(tmp, "disk.img")
        dev = CoWBlockDevice(img, size_bytes=1024 * 1024)
        srv = NBDServer(dev, host="127.0.0.1", port=0)
        port = srv.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                # Handshake
                _ = s.recv(18)  # NBDMAGIC + IHAVEOPT + flags
                s.sendall(struct.pack(">I", 2))  # NBD_FLAG_NO_ZEROES
                s.sendall(IHAVEOPT + struct.pack(">II", NBD_OPT_EXPORT_NAME, 7) + b"default")
                _ = s.recv(10)  # size (8) + eflags (2)

                # Write via NBD
                payload = b"NBD_BLOCK_TEST"
                s.sendall(struct.pack(">IHHQQI", NBD_REQUEST_MAGIC, 0, NBD_CMD_WRITE, 1, 0, len(payload)) + payload)
                magic, err, handle = struct.unpack(">IIQ", s.recv(16))
                assert magic == NBD_SIMPLE_REPLY_MAGIC and err == 0 and handle == 1

                # Read via NBD
                s.sendall(struct.pack(">IHHQQI", NBD_REQUEST_MAGIC, 0, NBD_CMD_READ, 2, 0, len(payload)))
                magic, err, handle = struct.unpack(">IIQ", s.recv(16))
                data = s.recv(len(payload))
                assert err == 0 and data == payload

                # Disconnect
                s.sendall(struct.pack(">IHHQQI", NBD_REQUEST_MAGIC, 0, NBD_CMD_DISC, 3, 0, 0))
        finally:
            srv.stop()
            dev.close()
