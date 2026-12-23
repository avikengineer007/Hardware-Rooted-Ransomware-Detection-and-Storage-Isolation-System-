#!/usr/bin/env bash
# Phase 5: Configure Raspberry Pi 4 / CM4 as a USB Mass Storage Gadget
# backed by /dev/nbd0 (our CoW + Detector NBD server).
set -euo pipefail

NBD_DEV="${1:-/dev/nbd0}"

# Ensure dwc2 overlay is enabled in /boot/firmware/config.txt:
#   dtoverlay=dwc2
sudo modprobe dwc2
sudo modprobe libcomposite
sudo modprobe g_mass_storage file="$NBD_DEV" removable=1 ro=0 stall=0

echo "[+] USB Mass Storage Gadget active, backed by $NBD_DEV"
