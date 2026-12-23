"""
Phase 6: Automated Evaluation Script.
Measures detection time, data changed before isolation, recovery success,
false positives, and throughput overhead.
"""

import os
import tempfile
import time

from src.audit_log import TamperEvidentLog
from src.block_layer import BLOCK_SIZE, CoWBlockDevice
from src.detector import RansomwareDetector
from src.isolation import IsolationController, SystemState
from src.simulator import MARKER_FILENAME, WorkloadSimulator


def run_evaluation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, MARKER_FILENAME), "w", encoding="utf-8") as f:
            f.write("safe")

        img = os.path.join(tmp, "eval.img")
        log = TamperEvidentLog(os.path.join(tmp, "audit.jsonl"))
        state_file = os.path.join(tmp, "state.json")

        # 1. Throughput overhead: raw CoW write vs CoW + Detector
        dev_raw = CoWBlockDevice(os.path.join(tmp, "raw.img"), size_bytes=4 * 1024 * 1024)
        payload = b"A" * BLOCK_SIZE
        t0 = time.perf_counter()
        for i in range(200):
            dev_raw.write(i * BLOCK_SIZE, payload)
        raw_time = time.perf_counter() - t0
        dev_raw.close()

        dev = CoWBlockDevice(img, size_bytes=4 * 1024 * 1024)
        det = RansomwareDetector()
        ctrl = IsolationController(dev, det, log, state_file)
        t0 = time.perf_counter()
        for i in range(200):
            dev.write(i * BLOCK_SIZE, payload)
        det_time = time.perf_counter() - t0
        overhead_pct = ((det_time - raw_time) / raw_time) * 100.0 if raw_time > 0 else 0.0

        # 2. Fast ransomware
        ctrl.restore("physical_button")
        sim = WorkloadSimulator(dev, tmp)
        sim.seed_test_files(num_files=20)
        snap = dev.create_snapshot(reason="eval_baseline")
        fast_res = sim.run_fast_ransomware()
        recovered = ctrl.restore("physical_button", restore_snap_id=snap.snap_id)

        # 3. Normal zipping (false positive check)
        zip_res = sim.run_normal_zip(start_block=50, count=20)

        print("=== EVALUATION REPORT ===")
        print(f"Fast Ransomware: isolated={bool(fast_res['isolated'])}, "
              f"time={fast_res['elapsed_sec']*1000:.2f} ms, "
              f"blocks_changed={int(fast_res['blocks_changed'])}/20 "
              f"({int(fast_res['blocks_changed'])*4} KB), "
              f"recovery_success={recovered}")
        print(f"Normal Zipping:  isolated={bool(zip_res['isolated'])}, "
              f"false_positives={int(zip_res['isolated'])}")
        print(f"Throughput:      raw={raw_time*1000:.2f} ms, "
              f"with_detector={det_time*1000:.2f} ms, "
              f"overhead={overhead_pct:.1f}%")
        dev.close()


if __name__ == "__main__":
    run_evaluation()
