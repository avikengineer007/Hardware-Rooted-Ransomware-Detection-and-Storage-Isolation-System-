import os
import tempfile

from src.audit_log import TamperEvidentLog
from src.block_layer import BLOCK_SIZE, CoWBlockDevice
from src.detector import RansomwareDetector
from src.isolation import IsolationController, SystemState
from src.simulator import MARKER_FILENAME, WorkloadSimulator


def _setup_env(tmp: str):
    marker = os.path.join(tmp, MARKER_FILENAME)
    with open(marker, "w", encoding="utf-8") as f:
        f.write("safe")
    img = os.path.join(tmp, "disk.img")
    log_path = os.path.join(tmp, "audit.jsonl")
    state_path = os.path.join(tmp, "state.json")

    dev = CoWBlockDevice(img, size_bytes=2 * 1024 * 1024)
    det = RansomwareDetector()
    log = TamperEvidentLog(log_path)
    ctrl = IsolationController(dev, det, log, state_path, admin_secret="test-secret")
    sim = WorkloadSimulator(dev, tmp)
    return dev, det, log, ctrl, sim, state_path


def test_simulator_requires_marker():
    with tempfile.TemporaryDirectory() as tmp:
        dev = CoWBlockDevice(os.path.join(tmp, "disk.img"), size_bytes=1024 * 1024)
        try:
            try:
                WorkloadSimulator(dev, tmp)
                assert False, "Should refuse to run without marker file"
            except RuntimeError:
                pass
        finally:
            dev.close()


def test_fast_ransomware_isolated_and_recovered():
    with tempfile.TemporaryDirectory() as tmp:
        dev, det, log, ctrl, sim, state_path = _setup_env(tmp)
        try:
            sim.seed_test_files(num_files=10)
            baseline = dev.create_snapshot(reason="clean_baseline")

            res = sim.run_fast_ransomware()
            assert res["isolated"] == 1.0
            assert res["blocks_changed"] < 10
            assert ctrl.state == SystemState.ISOLATED
            assert dev.is_isolated

            # Host command cannot restore
            assert not ctrl.restore("host_command")
            assert ctrl.state == SystemState.ISOLATED

            # Wrong admin secret cannot restore
            assert not ctrl.restore("local_admin", token="wrong")
            assert ctrl.state == SystemState.ISOLATED

            # Physical button restores & rolls back to clean baseline
            assert ctrl.restore("physical_button", restore_snap_id=baseline.snap_id)
            assert ctrl.state == SystemState.NORMAL
            assert not dev.is_isolated
            assert dev.read(0, 4) == b"%PDF"

            valid, count, msg = log.verify_chain()
            assert valid and count >= 3, msg
        finally:
            dev.close()


def test_partial_encryption_detected():
    with tempfile.TemporaryDirectory() as tmp:
        dev, det, log, ctrl, sim, _ = _setup_env(tmp)
        try:
            sim.seed_test_files(num_files=10)
            res = sim.run_partial_encryption(header_bytes=512)
            assert res["isolated"] == 1.0
            assert ctrl.state == SystemState.ISOLATED
        finally:
            dev.close()


def test_normal_zip_no_false_positive():
    with tempfile.TemporaryDirectory() as tmp:
        dev, det, log, ctrl, sim, _ = _setup_env(tmp)
        try:
            res = sim.run_normal_zip(start_block=20, count=10)
            assert res["isolated"] == 0.0
            assert res["blocks_written"] == 10
            assert ctrl.state == SystemState.NORMAL
        finally:
            dev.close()


def test_reboot_persists_isolated_state():
    with tempfile.TemporaryDirectory() as tmp:
        dev, det, log, ctrl, sim, state_path = _setup_env(tmp)
        sim.seed_test_files(num_files=10)
        sim.run_fast_ransomware()
        assert ctrl.state == SystemState.ISOLATED
        dev.close()

        # Simulate reboot: new device & controller loading same state_file
        dev2 = CoWBlockDevice(os.path.join(tmp, "disk.img"), size_bytes=2 * 1024 * 1024)
        ctrl2 = IsolationController(dev2, RansomwareDetector(), log, state_path)
        try:
            assert ctrl2.state == SystemState.ISOLATED
            assert dev2.is_isolated
        finally:
            dev2.close()
