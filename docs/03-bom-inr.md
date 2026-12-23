# Bill of Materials (BOM) — India (INR)

Prices are approximate retail estimates in INR (including GST) from standard Indian electronics/embedded suppliers (e.g., Robu.in, Evelta, Silverline, Amazon.in).

| Item | Specification | Qty | Est. Cost (INR) | Notes |
| :--- | :--- | :---: | :---: | :--- |
| **Compute** | Raspberry Pi 4 Model B (4GB) *or* CM4 (4GB, eMMC) + CM4 IO Board | 1 | ₹5,500 – ₹9,500 | Pi 4B 4GB (~₹5,500) for prototype; CM4 + IO (~₹9,500) for OTP Secure Boot. |
| **Backing Storage** | 250GB–500GB SATA/NVMe SSD + USB 3.0 Enclosure | 1 | ₹2,500 – ₹3,800 | Holds host LUN + hidden CoW snapshots. |
| **Power Supply** | Official 5V 3A USB-C PSU (or 12V PSU for CM4 IO) | 1 | ₹650 – ₹900 | Stable power required for Pi + SSD. |
| **USB-C OTG Data/Power** | USB-C OTG Data/Power Splitter (or USB-A to USB-C data cable + separate power) | 1 | ₹300 – ₹500 | Pi 4 USB-C port must carry OTG data to Host PC without back-powering issues. |
| **Boot Media** | 32GB Industrial/High-Endurance microSD (for Pi 4B) | 1 | ₹450 – ₹600 | Not needed if using CM4 with onboard eMMC. |
| **Physical UI** | Tactile Push Button + 3x 5mm LEDs (Green, Yellow, Red) + 3x 330Ω Resistors + Jumper Wires | 1 set | ₹150 – ₹250 | Restore/unlock button + status indicators. |
| **Optional Root of Trust** | Infineon SLB9670 SPI TPM 2.0 Module (e.g., Let'sTrust TPM) | 1 | ₹2,000 – ₹3,000 | Optional; adds hardware-rooted measured boot & key sealing. |
| **Total (Prototype without TPM)** | | | **₹9,550 – ₹15,550** | |
| **Total (With TPM 2.0)** | | | **₹11,550 – ₹18,550** | |
