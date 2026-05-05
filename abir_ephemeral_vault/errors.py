"""Phase 3 — Vault error types."""

from enum import Enum


class ErrorCode(str, Enum):
    NOT_FOUND = "NOT_FOUND"
    EXPIRED = "EXPIRED"
    BURNED = "BURNED"
    REVOKED = "REVOKED"
    ALREADY_CONSUMED = "ALREADY_CONSUMED"
    INVALID_TOKEN = "INVALID_TOKEN"
    KEM_POLICY_VIOLATION = "KEM_POLICY_VIOLATION"
    KILL_SWITCH_ACTIVE = "KILL_SWITCH_ACTIVE"
    TAMPER_DETECTED = "TAMPER_DETECTED"


class VaultError(Exception):
    def __init__(self, code: ErrorCode, message: str):
        super().__init__(message)
        self.code = code
        self.message = message

    def __repr__(self) -> str:
        return f"VaultError({self.code}: {self.message})"
