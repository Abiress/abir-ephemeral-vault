"""
Phase 5 — Integration with abir-guard (Python)

Bridges abir-guard's encryption layer with abir-ephemeral-vault's
TTL + one-time-read + auto-burn controls.

Requires abir-guard Python package on PYTHONPATH.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from .vault import EphemeralVault
from .errors import VaultError, ErrorCode


class AbirGuardAdapter:
    """
    Phase 5: Wrap abir-guard-encrypted data inside an ephemeral payload.

    Flow:
        1. abir-guard encrypts the raw financial payload (quantum-safe KEM)
        2. adapter seals the abir-guard ciphertext blob into EphemeralVault
           (adds TTL, one-time-read, auto-burn on top)
        3. on consume: ephemeral vault decrypts its own envelope, returns
           the inner abir-guard ciphertext to the caller for final decrypt
    """

    def __init__(
        self,
        vault: Optional[EphemeralVault] = None,
        abir_guard_vault=None,   # abir_guard.AbirGuard instance — injected at runtime
    ):
        self._vault = vault or EphemeralVault()
        self._guard = abir_guard_vault   # optional; enables double-envelope mode
        self._fortress_version = "1.0"

    # ------------------------------------------------------------------ seal

    def seal_financial_data(
        self,
        tenant_id: str,
        data: Dict[str, Any],
        ttl_seconds: int = 300,
        one_time_read: bool = True,
        guard_key_id: Optional[str] = None,
    ) -> dict:
        """
        Seal financial data with double-envelope protection.

        If abir_guard_vault is provided: inner envelope = abir-guard AES-256-GCM
        Outer envelope = ephemeral vault TTL + one-time-read + auto-burn.

        Returns: { payload_id, access_token, expires_at, kem_metadata }
        """
        import json

        raw = json.dumps(data)

        if self._guard is not None and guard_key_id is not None:
            # Double-envelope: abir-guard inner wrap
            inner = self._guard.encrypt(guard_key_id, raw.encode())
            plaintext = json.dumps({
                "mode": "fortress-pattern",
                "fortress_version": self._fortress_version,
                "guard_key_id": guard_key_id,
                "issued_at": time.time(),
                "outer_policy": {
                    "ttl_seconds": ttl_seconds,
                    "one_time_read": one_time_read,
                },
                "inner": inner if isinstance(inner, str) else inner.model_dump() if hasattr(inner, "model_dump") else str(inner),
            })
        else:
            plaintext = json.dumps({
                "mode": "fortress-pattern",
                "fortress_version": self._fortress_version,
                "issued_at": time.time(),
                "outer_policy": {
                    "ttl_seconds": ttl_seconds,
                    "one_time_read": one_time_read,
                },
                "inner": data,
            })

        return self._vault.create_payload(
            tenant_id=tenant_id,
            plaintext=plaintext,
            ttl_seconds=ttl_seconds,
            one_time_read=one_time_read,
        )

    # ------------------------------------------------------------------ consume

    def consume_financial_payload(
        self, payload_id: str, access_token: str
    ) -> Dict[str, Any]:
        """
        Consume a sealed financial payload.

        Returns the original data dict (or inner abir-guard ciphertext dict
        if double-envelope mode was used).
        """
        import json

        result = self._vault.consume_payload(payload_id, access_token)
        payload = json.loads(result["plaintext"])
        inner = payload.get("inner", payload)
        return {
            "payload_id": payload_id,
            "data": inner,
            "fortress": self.verify_fortress_payload_structure(payload),
        }

    # ------------------------------------------------------------------ incident

    def trigger_incident_burn(self, reason: str = "security-incident") -> dict:
        """
        Phase 5: Burn ALL active ephemeral payloads for this tenant immediately.
        Mirrors abir-guard's revocation + incident-response hooks.
        """
        burned = self._vault.burn_all_for_incident(reason)
        return {"burned_count": len(burned), "reason": reason, "ts": time.time()}

    def verify_fortress_payload_structure(self, payload: Dict[str, Any]) -> bool:
        """Validate core fortress-pattern envelope markers."""
        required = ["mode", "fortress_version", "outer_policy", "inner"]
        if any(k not in payload for k in required):
            return False
        if payload["mode"] != "fortress-pattern":
            return False
        policy = payload.get("outer_policy", {})
        return "ttl_seconds" in policy and "one_time_read" in policy
