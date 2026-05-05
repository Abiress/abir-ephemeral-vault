"""
Phases 3 + 4 — EphemeralVault core (Python)

Phase 3: Cryptographic Core (Quantum-Ready)
  - Per-payload DEK envelope encryption
  - DEK wrap / unwrap / burn
  - KEM policy enforcement hook

Phase 4: Ephemeral Controls
  - TTL-based cryptographic decay (payload refuses decrypt after expiry)
  - "Use once" enforce — state machine: sealed → consumed → burned
  - Auto-delete + tombstone after consume / expiry
  - Scheduled expiry sweep (call run_expiry_sweep() from your scheduler)
  - Kill switch: freezes all vault operations instantly
  - Burn-retry queue: failed burns are retried on next sweep
"""

import hashlib
import secrets
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional

from .crypto_provider import QuantumReadyCryptoProvider
from .errors import VaultError, ErrorCode
from .store import VaultStore


# --------------------------------------------------------------------------- #
# Vault state machine                                                           #
#   sealed → consumed → burned                                                 #
#   sealed → revoked                                                           #
#   sealed → expired (detected on access / sweep)                             #
# --------------------------------------------------------------------------- #

TERMINAL_STATES = {"burned", "revoked", "expired"}


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class EphemeralVault:
    """
    Self-destructing financial data vault.

    Usage::

        vault = EphemeralVault()
        result = vault.create_payload("tenant-1", "account:1234:balance:9999", ttl_seconds=30)
        data   = vault.consume_payload(result["payload_id"], result["access_token"])
    """

    def __init__(
        self,
        store: Optional[VaultStore] = None,
        crypto: Optional[QuantumReadyCryptoProvider] = None,
        now: Optional[Callable[[], float]] = None,
        clock_skew_ms: int = 0,
        geofence_validator: Optional[Callable[[Optional[str]], bool]] = None,
        attack_detector: Optional[Callable[[str], bool]] = None,
        deadman_timeout_seconds: int = 60,
    ):
        self._store = store or VaultStore()
        self._crypto = crypto or QuantumReadyCryptoProvider()
        self._now = now or time.time
        self._clock_skew_ms = clock_skew_ms
        self._geofence_validator = geofence_validator
        self._attack_detector = attack_detector
        self._deadman_timeout_seconds = deadman_timeout_seconds
        self._active_consumes: set = set()
        self._kill_switch = False
        self._burn_retry_queue: Dict[str, str] = {}   # payload_id → reason
        self._last_heartbeat = self._now()
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ Phase 4: kill switch

    def activate_kill_switch(self) -> None:
        """Freeze all vault operations immediately (incident response)."""
        self._kill_switch = True
        self._audit("*", "kill_switch_activated", {})

    def deactivate_kill_switch(self) -> None:
        self._kill_switch = False
        self._audit("*", "kill_switch_deactivated", {})

    def heartbeat(self) -> None:
        """Dead-man sync heartbeat used by external control-plane keepalive."""
        self._last_heartbeat = self._now()
        self._audit("*", "heartbeat", {"ts": self._last_heartbeat})

    def check_deadman_sync(self, timeout_seconds: Optional[int] = None) -> bool:
        """
        Trigger emergency burn if heartbeat is stale for configured timeout.
        Returns True when dead-man purge was executed.
        """
        timeout = timeout_seconds if timeout_seconds is not None else self._deadman_timeout_seconds
        age = self._now() - self._last_heartbeat
        if age <= timeout:
            return False
        self.burn_all_for_incident("deadman-sync-timeout")
        self.activate_kill_switch()
        self._audit("*", "deadman_purge", {"heartbeat_age_seconds": age, "timeout_seconds": timeout})
        return True

    def _assert_not_frozen(self) -> None:
        if self._kill_switch:
            raise VaultError(ErrorCode.KILL_SWITCH_ACTIVE, "Global kill switch is active")

    # ------------------------------------------------------------------ Phase 3+4: create

    def create_payload(
        self,
        tenant_id: str,
        plaintext: str,
        ttl_seconds: int = 60,
        one_time_read: bool = True,
        geofence_tag: Optional[str] = None,
    ) -> dict:
        """
        Seal financial data into an ephemeral payload.

        Returns payload_id + access_token. The access_token is ONE-TIME
        and must be stored by the caller — it is not persisted in the vault.
        """
        self._assert_not_frozen()

        payload_id = secrets.token_hex(16)
        access_token = secrets.token_hex(32)
        created_at = self._now()
        expires_at = created_at + ttl_seconds

        # Phase 3: envelope encrypt
        dek = self._crypto.create_dek()
        wrapped_dek = self._crypto.wrap_dek(dek)
        aad = f"{tenant_id}:{payload_id}:{expires_at}"
        encrypted = self._crypto.encrypt_payload(plaintext, dek, aad)
        self._crypto.burn_dek(dek)          # Phase 3: key burn after use

        record = {
            "payload_id": payload_id,
            "tenant_id": tenant_id,
            "state": "sealed",
            "created_at": created_at,
            "expires_at": expires_at,
            "consumed_at": None,
            "burned_at": None,
            "one_time_read": one_time_read,
            "token_hash": _hash_token(access_token),
            "wrapped_dek": wrapped_dek,
            "encrypted": encrypted,
            "geofence_tag": geofence_tag,
            "tombstone": None,
        }
        self._store.create(record)
        self._audit(payload_id, "created", {"tenant_id": tenant_id, "expires_at": expires_at, "one_time_read": one_time_read})

        return {
            "payload_id": payload_id,
            "access_token": access_token,
            "expires_at": expires_at,
            "kem_metadata": self._crypto.kem_metadata(),
        }

    # ------------------------------------------------------------------ Phase 4: consume

    def consume_payload(self, payload_id: str, access_token: str, location: Optional[str] = None) -> dict:
        """
        Decrypt and return payload plaintext.
        After a successful one-time-read consume the payload is auto-burned.
        """
        self._assert_not_frozen()

        with self._lock:
            if payload_id in self._active_consumes:
                raise VaultError(ErrorCode.ALREADY_CONSUMED, "Concurrent consume detected")
            self._active_consumes.add(payload_id)

        try:
            record = self._must_get(payload_id)

            if self._attack_detector and self._attack_detector(payload_id):
                self.burn_all_for_incident("pressure-triggered-burn")
                self.activate_kill_switch()
                raise VaultError(ErrorCode.TAMPER_DETECTED, "Integrity monitor triggered pressure burn")

            if self._geofence_validator and not self._geofence_validator(location):
                self._burn_payload(payload_id, "geofence-violation")
                raise VaultError(ErrorCode.REVOKED, "Payload access denied by geofence policy")

            self._assert_readable(record, access_token)

            aad = f"{record['tenant_id']}:{record['payload_id']}:{record['expires_at']}"
            dek = self._crypto.unwrap_dek(record["wrapped_dek"])
            plaintext = self._crypto.decrypt_payload(record["encrypted"], dek, aad)
            self._crypto.burn_dek(dek)          # Phase 3: key burn after decrypt

            self._store.update(payload_id, lambda r: {
                **r,
                "state": "consumed" if r["one_time_read"] else "sealed",
                "consumed_at": self._now(),
            })
            self._audit(payload_id, "consumed", {"consumed_at": self._now()})

            if record["one_time_read"]:
                self._burn_payload(payload_id, "one-time-consume")   # Phase 4: auto-delete

            return {"payload_id": payload_id, "plaintext": plaintext}
        finally:
            with self._lock:
                self._active_consumes.discard(payload_id)

    # ------------------------------------------------------------------ Phase 4: revoke

    def revoke_payload(self, payload_id: str, reason: str = "manual-revoke") -> dict:
        """Immediately revoke a sealed payload without revealing its plaintext."""
        record = self._must_get(payload_id)
        if record["state"] in TERMINAL_STATES:
            return record
        updated = self._store.update(payload_id, lambda r: {
            **r, "state": "revoked",
            "tombstone": {"reason": reason, "revoked_at": self._now()},
        })
        self._audit(payload_id, "revoked", {"reason": reason})
        return updated

    # ------------------------------------------------------------------ Phase 4: burn

    def _burn_payload(self, payload_id: str, reason: str) -> None:
        """
        Phase 4 auto-delete: burn wrapped DEK bytes and tombstone the record.
        On failure enqueues for retry.
        """
        try:
            record = self._store.get(payload_id)
            if record is None or record["state"] in TERMINAL_STATES:
                return

            # Burn the DEK so ciphertext is permanently unrecoverable
            self._crypto.burn_wrapped_key(record["wrapped_dek"])

            self._store.update(payload_id, lambda r: {
                **r,
                "state": "burned",
                "burned_at": self._now(),
                "tombstone": {"reason": reason, "burned_at": self._now()},
            })
            self._audit(payload_id, "burned", {"reason": reason})
            # Remove from retry queue if it was there
            self._burn_retry_queue.pop(payload_id, None)
        except Exception as exc:
            self._burn_retry_queue[payload_id] = reason
            self._audit(payload_id, "burn_failed", {"reason": reason, "error": str(exc)})

    # ------------------------------------------------------------------ Phase 4: sweep

    def run_expiry_sweep(self) -> List[str]:
        """
        Phase 4: walk all sealed payloads; burn any that are past their TTL.
        Call this from your scheduler / background thread.
        """
        now = self._now()
        expired: List[str] = []

        for pid in self._store.all_ids():
            record = self._store.get(pid)
            if record is None:
                continue
            if record["state"] == "sealed" and now > record["expires_at"] + (self._clock_skew_ms / 1000):
                self._store.update(pid, lambda r: {**r, "state": "expired"})
                self._audit(pid, "expired", {"expired_at": now})
                self._burn_payload(pid, "ttl-expiry")
                expired.append(pid)

        # Retry any previously failed burns
        for pid, reason in list(self._burn_retry_queue.items()):
            self._burn_payload(pid, reason)

        return expired

    def burn_all_for_incident(self, reason: str = "incident-burn") -> List[str]:
        """Phase 4 + Phase 5: burn every active payload for incident response."""
        burned = []
        for pid in self._store.all_ids():
            record = self._store.get(pid)
            if record and record["state"] not in TERMINAL_STATES:
                self._burn_payload(pid, reason)
                burned.append(pid)
        self._audit("*", "incident_burn", {"reason": reason, "count": len(burned)})
        return burned

    def meltdown_payload(self, payload_id: str, reason: str = "cryptographic-meltdown") -> None:
        """
        Multi-stage destruction:
        1) Corrupt metadata
        2) Burn wrapped DEK
        3) Wipe ciphertext material
        """
        record = self._must_get(payload_id)
        if record["state"] in TERMINAL_STATES:
            return

        self._store.update(payload_id, lambda r: {**r, "tenant_id": "CORRUPTED", "token_hash": "CORRUPTED"})
        self._burn_payload(payload_id, reason)
        self._store.update(payload_id, lambda r: {**r, "encrypted": None})
        self._audit(payload_id, "meltdown", {"reason": reason})

    def trigger_tamper_burn(self, sensor: str, reason: str = "tamper-detected") -> List[str]:
        """Hook for HSM/proximity/tamper sensor integration paths."""
        burned = self.burn_all_for_incident(reason)
        self.activate_kill_switch()
        self._audit("*", "tamper_sensor_triggered", {"sensor": sensor, "reason": reason})
        return burned

    def secure_erase_unit_plan(self, device_path: str, execute: bool = False) -> dict:
        """
        Build a secure erase plan for NVMe crypto-erase operations.
        Execute only when explicitly requested.
        """
        command = ["nvme", "format", device_path, "--ses=1"]
        result = {
            "device": device_path,
            "command": " ".join(command),
            "executed": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
        }
        if not execute:
            return result

        proc = subprocess.run(command, capture_output=True, text=True, check=False)
        result.update(
            {
                "executed": True,
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }
        )
        self._audit("*", "secure_erase_unit", {"device": device_path, "returncode": proc.returncode})
        return result

    # ------------------------------------------------------------------ helpers

    def _must_get(self, payload_id: str) -> dict:
        record = self._store.get(payload_id)
        if record is None:
            raise VaultError(ErrorCode.NOT_FOUND, f"Payload not found: {payload_id}")
        return record

    def _assert_readable(self, record: dict, access_token: str) -> None:
        """Full state + token + TTL check."""
        if record["state"] == "burned":
            raise VaultError(ErrorCode.BURNED, "Payload has been burned")
        if record["state"] == "revoked":
            raise VaultError(ErrorCode.REVOKED, "Payload has been revoked")
        if record["state"] == "consumed":
            raise VaultError(ErrorCode.ALREADY_CONSUMED, "Payload already consumed")

        now = self._now()
        if now > record["expires_at"] + (self._clock_skew_ms / 1000):
            raise VaultError(ErrorCode.EXPIRED, "Payload TTL expired")

        if _hash_token(access_token) != record["token_hash"]:
            raise VaultError(ErrorCode.INVALID_TOKEN, "Invalid access token")

    def _audit(self, payload_id: str, event: str, data: dict) -> None:
        self._store.append_audit(payload_id, event, data)

    # ------------------------------------------------------------------ introspection

    def audit_log(self):
        return self._store.audit_log()

    def verify_audit_chain(self) -> bool:
        return self._store.verify_chain()
