# Hardware-Rooted Ransomware Detection and Storage Isolation System

A Raspberry Pi 4 / CM4 USB Mass Storage isolation appliance that intercepts block-level I/O, maintains host-invisible Copy-on-Write (CoW) snapshots, detects ransomware-like write behavior deterministically, and automatically isolates protected storage.

## Project Structure
- `docs/01-threat-model.md` — Trust boundaries, threat scenarios, and hardware root-of-trust analysis.
- `docs/02-architecture.md` — Block interception (NBD), CoW snapshots, detector, and state machine.
- `docs/03-bom-inr.md` — Bill of Materials in INR (₹9,550–₹15,550 prototype; ₹11,550–₹18,550 with SPI TPM 2.0).
- `src/block_layer.py` — `CoWBlockDevice` and `NBDServer`.
- `src/detector.py` — Deterministic block-level `RansomwareDetector`.
- `src/isolation.py` — `IsolationController` (`NORMAL` -> `SUSPICIOUS` -> `ISOLATED`) with reboot persistence.
- `src/audit_log.py` — SHA-256 hash-chained `TamperEvidentLog`.
- `src/simulator.py` — Marker-gated harmless ransomware & normal workload simulator.
- `src/pi_gpio.py` — Raspberry Pi GPIO status LEDs and physical restore button (with mock fallback).
- `vm/setup_vm_nbd.sh` — Linux VM NBD client setup script.
- `pi/setup_pi_gadget.sh` — Raspberry Pi `dwc2` + `g_mass_storage` USB gadget setup script.
- `scripts/evaluate.py` — Automated evaluation benchmark.

## Quick Start
```bash
# Run all unit & integration tests
python -m pytest -v

# Run evaluation benchmark
python -m scripts.evaluate
```
