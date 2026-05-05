"""
Phase 3 — In-memory vault store with tamper-evident audit chain.

SHA-256 hash-chaining across all audit events — same approach as abir-guard.
"""

import hashlib
import json
import threading
import time
from dataclasses import dataclass, asdict, field
from typing import Any, Callable, Dict, List, Optional

from .errors import VaultError, ErrorCode


@dataclass
class AuditEntry:
    seq: int
    payload_id: str
    event: str
    ts: float
    data: dict
    hash: str = ""


class VaultStore:
    """Thread-safe in-memory store with tamper-evident audit log."""

    def __init__(self, hash_algorithm: str = "sha256", worm_mirror_path: Optional[str] = None):
        self._records: Dict[str, dict] = {}
        self._audit: List[AuditEntry] = []
        self._lock = threading.RLock()
        self._seq = 0
        self._hash_algorithm = hash_algorithm
        self._worm_mirror_path = worm_mirror_path

    def _hash(self, payload: bytes) -> str:
        if self._hash_algorithm == "sha3_256":
            return hashlib.sha3_256(payload).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    # ------------------------------------------------------------------ records

    def create(self, record: dict) -> dict:
        with self._lock:
            pid = record["payload_id"]
            if pid in self._records:
                raise VaultError(ErrorCode.TAMPER_DETECTED, f"Duplicate payload_id: {pid}")
            self._records[pid] = record
            return record

    def get(self, payload_id: str) -> Optional[dict]:
        with self._lock:
            return self._records.get(payload_id)

    def update(self, payload_id: str, mutator: Callable[[dict], dict]) -> dict:
        with self._lock:
            record = self._records.get(payload_id)
            if record is None:
                raise VaultError(ErrorCode.NOT_FOUND, f"Payload not found: {payload_id}")
            updated = mutator(dict(record))
            self._records[payload_id] = updated
            return updated

    def delete(self, payload_id: str) -> None:
        with self._lock:
            self._records.pop(payload_id, None)

    def all_ids(self) -> List[str]:
        with self._lock:
            return list(self._records.keys())

    # ------------------------------------------------------------------ audit

    def append_audit(self, payload_id: str, event: str, data: dict) -> AuditEntry:
        with self._lock:
            prev_hash = self._audit[-1].hash if self._audit else "genesis"
            self._seq += 1
            entry = AuditEntry(
                seq=self._seq,
                payload_id=payload_id,
                event=event,
                ts=time.time(),
                data=data,
            )
            raw = json.dumps(
                {"seq": entry.seq, "payload_id": entry.payload_id,
                 "event": entry.event, "ts": entry.ts,
                 "data": entry.data, "prev": prev_hash},
                sort_keys=True,
            )
            entry.hash = self._hash(raw.encode())
            self._audit.append(entry)
            if self._worm_mirror_path:
                # Append-only mirror strategy for WORM-style backends.
                line = json.dumps(
                    {
                        "seq": entry.seq,
                        "payload_id": entry.payload_id,
                        "event": entry.event,
                        "ts": entry.ts,
                        "data": entry.data,
                        "hash": entry.hash,
                    },
                    sort_keys=True,
                )
                with open(self._worm_mirror_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            return entry

    def audit_log(self) -> List[AuditEntry]:
        with self._lock:
            return list(self._audit)

    def verify_chain(self) -> bool:
        """Verify every audit hash links to its predecessor."""
        with self._lock:
            prev_hash = "genesis"
            for entry in self._audit:
                raw = json.dumps(
                    {"seq": entry.seq, "payload_id": entry.payload_id,
                     "event": entry.event, "ts": entry.ts,
                     "data": entry.data, "prev": prev_hash},
                    sort_keys=True,
                )
                expected = self._hash(raw.encode())
                if entry.hash != expected:
                    return False
                prev_hash = entry.hash
            return True
