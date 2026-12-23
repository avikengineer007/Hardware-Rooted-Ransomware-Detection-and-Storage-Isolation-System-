# Threat Model: Hardware-Rooted Ransomware Detection and Storage Isolation System

## 1. System Overview & Trust Boundaries

```
+---------------------------+          USB-C (MSC)          +------------------------------------------+
|         HOST PC           | <===========================> |      ISOLATION APPLIANCE (Pi 4 / CM4)    |
|  [UNTRUSTED / COMPROMISED]|   Block I/O (Read/Write/TRIM) |  [TRUSTED COMPUTING BASE]                |
|                           |                               |  - USB Gadget (g_mass_storage/configfs)  |
|  - OS / Kernel            |                               |  - Block Interceptor (NBD)               |
|  - User / Malware         |                               |  - CoW Snapshot Engine (LVM-thin/Btrfs)  |
|  - Admin tools on host    |                               |  - Deterministic Detector                |
+---------------------------+                               |  - Isolation State Machine               |
                                                            |  - Hash-Chained Audit Log                |
                                                            |  - Physical Button & Status LEDs         |
                                                            +------------------------------------------+
                                                                                 |
                                                                                 v
                                                            +------------------------------------------+
                                                            |         BACKING STORAGE (SSD)            |
                                                            |  - Host-visible LUN (image/LV)           |
                                                            |  - Hidden CoW Snapshots (host-invisible) |
                                                            |  - Protected System & Log Partition      |
                                                            +------------------------------------------+
```

### Trust Boundaries
1. **Host PC (Untrusted):** Assumed fully compromised (kernel/root-level malware). Can issue arbitrary USB Mass Storage (SCSI/BOT/UASP) block reads, writes, flushes, and discards/TRIMs. Cannot execute code on the appliance, cannot access the appliance's management plane, and cannot see or delete snapshots.
2. **Appliance (Trusted):** Runs hardened embedded Linux with no network services by default. Only exposes a single USB Mass Storage LUN to the host.
3. **Physical User / Local Admin (Trusted):** Holds physical access to the restore/unlock button and local console/authenticated admin interface.

---

## 2. Assets to Protect
- **User Data on Protected Storage:** Integrity and availability of files on the exposed LUN.
- **Hidden CoW Snapshots:** Point-in-time recovery states; must remain immutable to the host.
- **Detection & Isolation State:** Current state (`NORMAL`, `SUSPICIOUS`, `ISOLATED`) and policy thresholds.
- **Audit Logs:** Hash-chained tamper-evident event logs recording detections, state transitions, and recovery actions.

---

## 3. Threat Scenarios & Mitigations

| Threat | Adversary Action | Mitigation |
| :--- | :--- | :--- |
| **Fast Ransomware Encryption** | High-rate read-then-overwrite with high-entropy ciphertext across many files. | Deterministic detector triggers `SUSPICIOUS` (extra snapshots) then `ISOLATED` (read-only / USB disconnect) within seconds. |
| **Slow / Low-and-Slow Encryption** | Throttles writes (e.g., 1 file/min) to evade rate-based thresholds. | Track cumulative entropy delta, read-then-overwrite ratios, and decoy file modifications over sliding/long windows, not just instantaneous IOPS. |
| **Partial-File Encryption** | Encrypts only file headers or first/last N blocks (e.g., LockBit/BlackCat style). | Inspect block-level header/magic-byte damage on known file types and localized entropy spikes at file offsets. |
| **Already-Compressed / Encrypted Files** | Writing `.zip`, `.mp4`, `.jpg` naturally has high entropy. | Combine entropy with *entropy delta* (low-to-high), read-then-overwrite correlation, header damage, and decoy file checks to avoid false positives. |
| **Snapshot Exhaustion (Write Flooding)** | Malware floods the LUN with random writes to fill CoW snapshot space and force old snapshots to drop. | Enforce strict snapshot space quotas, rate-limit or trigger `SUSPICIOUS` -> `ISOLATED` on sustained anomalous write volume, and reserve emergency snapshot pool. |
| **Host-Side Bypass / Disable** | Malware attempts to send vendor-specific SCSI commands or network packets to disable protection. | No host-side control channel exists. USB gadget only implements standard block I/O. Only physical GPIO button or authenticated local admin can restore. |
| **Device Reboot / Power Loss** | Attacker or user power-cycles the Pi to clear `ISOLATED` state. | Persist `ISOLATED` state and hash-chained log on non-volatile storage before acknowledging state change; boot directly into `ISOLATED` if persisted. |

---

## 4. Hardware Root of Trust: What the Board Really Supports
- **Raspberry Pi 4B:**
  - **No built-in TPM 2.0 or Secure Element.**
  - **No full hardware-enforced Secure Boot** out of the box (EEPROM can verify signed bootcode on newer revisions, but without OTP key fusing and full chain-of-trust to kernel/initramfs, an attacker with physical SD card access can swap the OS).
- **Compute Module 4 (CM4):**
  - Supports **Raspberry Pi Secure Boot** (`rpi-eeprom` + OTP public key hash + signed `boot.img` ramdisk), which provides a stronger boot-time root of trust.
  - Still lacks an integrated TPM 2.0 for measured boot / sealed storage unless an **external SPI TPM 2.0** (e.g., Infineon SLB9670) is attached.
- **Prototype Gap Statement:**
  - On a standard Pi 4B prototype without an external TPM 2.0, **hardware root of trust is missing** for measured boot and key sealing. We mitigate this in software via signed update verification, read-only rootfs, and hash-chained logs, while documenting the exact hardware upgrade path (CM4 + OTP Secure Boot + SPI TPM 2.0).
