"""
Isolation State Machine & Recovery Controller.

States: NORMAL -> SUSPICIOUS -> ISOLATED
Persists state across device reboots. Only physical button or authenticated
local admin action can restore write access.
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from enum import Enum
from typing import Callable, Optional

from src.audit_log import TamperEvidentLog
from src.block_layer import BlockIOEvent, CoWBlockDevice
from src.detector import RansomwareDetector


class SystemState(str, Enum):
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    ISOLATED = "ISOLATED"


class IsolationController:
    """Connects BlockLayer + Detector + CoW Snapshots + AuditLog + State Persistence."""

    def __init__(
        self,
        device: CoWBlockDevice,
        detector: RansomwareDetector,
        audit_log: TamperEvidentLog,
        state_file: str,
        admin_secret: str = "local-admin-secret-change-me",
        on_state_change: Optional[Callable[[SystemState], None]] = None,
    ) -> None:
        self.device = device
        self.detector = detector
        self.audit_log = audit_log
        self.state_file = state_file
        self._admin_secret = admin_secret.encode("utf-8")
        self.on_state_change = on_state_change
        self._lock = threading.RLock()

        self.state: SystemState = self._load_persisted_state()
        if self.state == SystemState.ISOLATED:
            self.device.set_isolated(True)

        self.device.register_observer(self._on_block_io)

    def _load_persisted_state(self) -> SystemState:
        if os.path.exists(self.state_file):
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                return SystemState(data.get("state", "NORMAL"))
        return SystemState.NORMAL

    def _persist_state(self, state: SystemState) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.state_file)), exist_ok=True)
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump({"state": state.value}, f)
            f.flush()

    def _transition(self, new_state: SystemState, reason: str) -> None:
        if self.state == new_state:
            return
        old_state = self.state
        self.state = new_state
        self._persist_state(new_state)

        if new_state == SystemState.SUSPICIOUS:
            self.device.create_snapshot(reason=f"suspicious:{reason}", frozen=False)
        elif new_state == SystemState.ISOLATED:
            self.device.set_isolated(True)
            self.device.create_snapshot(reason=f"isolated:{reason}", frozen=True)

        self.audit_log.append(
            "STATE_TRANSITION",
            {"from": old_state.value, "to": new_state.value, "reason": reason, "score": self.detector.score},
        )
        if self.on_state_change:
            self.on_state_change(new_state)

    def _on_block_io(self, event: BlockIOEvent) -> None:
        with self._lock:
            if self.state == SystemState.ISOLATED:
                return
            score = self.detector.process_event(event)
            if score >= self.detector.config.isolated_threshold:
                self._transition(SystemState.ISOLATED, f"score={score:.1f}")
            elif score >= self.detector.config.suspicious_threshold and self.state == SystemState.NORMAL:
                self._transition(SystemState.SUSPICIOUS, f"score={score:.1f}")

    def restore(self, auth_method: str, token: Optional[str] = None, restore_snap_id: Optional[str] = None) -> bool:
        """
        Restore write access.
        Only 'physical_button' or 'local_admin' (with valid secret) is accepted.
        Host commands are always rejected.
        """
        with self._lock:
            if auth_method == "physical_button":
                authorized = True
            elif auth_method == "local_admin" and token is not None:
                authorized = hmac.compare_digest(token.encode("utf-8"), self._admin_secret)
            else:
                self.audit_log.append("RESTORE_DENIED", {"auth_method": auth_method})
                return False

            if not authorized:
                self.audit_log.append("RESTORE_DENIED", {"auth_method": auth_method})
                return False

            if restore_snap_id:
                self.device.restore_snapshot(restore_snap_id)

            self.device.set_isolated(False)
            self.detector.reset()
            self._transition(SystemState.NORMAL, f"restored_via:{auth_method}")
            return True
