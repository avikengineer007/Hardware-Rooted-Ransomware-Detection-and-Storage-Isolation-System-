# System Architecture

## 1. High-Level Data & Control Flow

1. **USB Gadget Layer (`configfs` / `g_mass_storage`):**
   - Presents the Raspberry Pi 4 / CM4 (via USB-C OTG port) to the Host PC as a standard USB Mass Storage device.
   - Backed by a block device exposed by the Block Interception Layer (e.g., `/dev/nbd0`).
2. **Block Interception Layer (NBD Server):**
   - Intercepts every `READ`, `WRITE`, `FLUSH`, and `TRIM/DISCARD` request at block level (e.g., 4 KB blocks).
   - Forwards I/O to the backing storage (LVM thin-provisioned volume or loop/raw image on SSD) while emitting telemetry events to the Detector.
   - Enforces **Isolation**: when in `ISOLATED` state, `WRITE` and `TRIM` requests are rejected with `EROFS` / `EPERM` (or the USB gadget is unbound).
3. **Copy-on-Write (CoW) Snapshot Engine:**
   - Manages hidden snapshots on the SSD (LVM-thin or Btrfs subvolumes) that are never exposed over USB.
   - Schedules periodic baseline snapshots in `NORMAL`, rapid snapshots in `SUSPICIOUS`, and freezes/preserves the last clean snapshot upon `ISOLATED`.
4. **Deterministic Detection Engine:**
   - Evaluates sliding-window and cumulative signals:
     - **Entropy Change ($\Delta H$):** Shannon entropy before vs. after write.
     - **Read-then-Overwrite Pattern:** Block/offset read followed shortly by write to the same offset.
     - **Write Rate & Volume:** Sustained MB/s and IOPS spikes.
     - **Damaged File Headers:** Magic-byte corruption on known file signatures.
     - **Decoy / Canary File Changes:** Unauthorized modification/deletion of hidden or seeded canary blocks.
     - **Mass Deletes / Discards:** Burst of `TRIM/DISCARD` or zero-fills.
   - Outputs a deterministic risk score and transitions the state machine.
5. **Isolation & Recovery State Machine:**
   - `NORMAL` $\rightarrow$ `SUSPICIOUS` (take extra snapshots, increase logging) $\rightarrow$ `ISOLATED` (block writes / disconnect USB).
   - State is persisted to disk.
   - **Restore:** Only triggered by physical GPIO button press (debounced) or authenticated local admin CLI/console.
6. **Tamper-Evident Audit Log:**
   - Append-only JSONL log where each entry includes `SHA256(prev_hash + entry_data)`.

---

## 2. Software Stack
- **OS:** Raspberry Pi OS Lite (64-bit) / Debian Bookworm (hardened, no network services by default).
- **Language:** Python 3.11+ for prototype NBD server, detector, state machine, and simulator (with C/Rust NBD option if throughput requires).
- **Storage Backend:** LVM2 thin-provisioning (`dm-thin`) or `btrfs` on NVMe/SATA SSD.
- **Hardware I/O:** `gpiozero` / `libgpiod` for physical button and status LEDs.
