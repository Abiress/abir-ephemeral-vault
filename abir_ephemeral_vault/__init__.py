"""
abir-ephemeral-vault — Self-Destructing Financial Data Vault

Phases:
  3. Cryptographic Core (Quantum-Ready)
  4. Ephemeral Controls (TTL + Use-Once + Auto-Burn)
  5. abir-guard Integration
"""

from .vault import EphemeralVault
from .crypto_provider import QuantumReadyCryptoProvider
from .store import VaultStore
from .errors import VaultError, ErrorCode
from .abir_guard_adapter import AbirGuardAdapter

VERSION = "0.1.0"

__all__ = [
    "EphemeralVault",
    "QuantumReadyCryptoProvider",
    "VaultStore",
    "VaultError",
    "ErrorCode",
    "AbirGuardAdapter",
    "VERSION",
]
