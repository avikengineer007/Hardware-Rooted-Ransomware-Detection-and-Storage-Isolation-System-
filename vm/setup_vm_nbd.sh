#!/usr/bin/env bash
# Phase 2: Attach NBD block device in a Linux VM (no hardware required)
set -euo pipefail

NBD_HOST="${1:-127.0.0.1}"
NBD_PORT="${2:-10809}"
NBD_DEV="${3:-/dev/nbd0}"
MOUNT_POINT="${4:-/mnt/protected_storage}"

sudo modprobe nbd max_part=8
sudo nbd-client "$NBD_HOST" "$NBD_PORT" "$NBD_DEV" -N default

if ! sudo blkid "$NBD_DEV" >/dev/null 2>&1; then
    echo "[*] Formatting $NBD_DEV as ext4..."
    sudo mkfs.ext4 -F "$NBD_DEV"
fi

sudo mkdir -p "$MOUNT_POINT"
sudo mount "$NBD_DEV" "$MOUNT_POINT"
echo "[+] Mounted $NBD_DEV at $MOUNT_POINT"
