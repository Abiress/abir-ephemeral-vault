"""
Abir-Ephemeral-Vault: Quantum-Ready Crypto Provider (Phase 3)

Envelope encryption with per-payload DEK.
- AES-256-GCM payload encryption
- AES-256-GCM DEK wrapping under ephemeral master key
- Pluggable KEM interface: hybrid-ready → ML-KEM-1024 drop-in
- Key burn primitives: zero out DEK bytes after use
"""

import secrets
import hashlib
import os
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import x25519


@dataclass
class EncryptedPayload:
    iv: bytes
    ciphertext: bytes
    tag: bytes


@dataclass
class WrappedDEK:
    iv: bytes
    encrypted_dek: bytes
    tag: bytes
    ephemeral_classical_pub: bytes
    pq_ciphertext: bytes
    pq_signature: bytes
    mldsa_public_key: bytes
    kem_mode: str
    active_kem: str
    pqc_provider: str
    fallback_allowed: bool
    burned: bool = False


class KEMPolicyError(Exception):
    pass


class QuantumReadyCryptoProvider:
    """
    Phase 3: Cryptographic Core.

    Provides envelope encryption, DEK wrap/unwrap, key burn, and
    a pluggable KEM layer ready for ML-KEM-1024 (FIPS 203) drop-in.
    """

    def __init__(
        self,
        kem_mode: str = "hybrid-ready",
        allow_placeholder_fallback: bool = False,
        force_disable_pqc: bool = False,
        master_wrapping_key: Optional[bytes] = None,
    ):
        self.master_wrapping_key: bytes = master_wrapping_key or secrets.token_bytes(32)
        self.kem_mode = kem_mode
        self.allow_placeholder_fallback = allow_placeholder_fallback
        self._force_disable_pqc = force_disable_pqc
        self._ml_kem_available = self._detect_ml_kem_backend()
        self._ml_dsa_available = self._detect_ml_dsa_backend()

        # Classical KEX static keypair used for hybrid wrapping material.
        self._classical_private = x25519.X25519PrivateKey.generate()
        self._classical_public = self._classical_private.public_key()

        # Optional ML-KEM keypair cached when backend exists.
        self._ml_kem_pk = None
        self._ml_kem_sk = None
        self._ml_dsa_pk = None
        self._ml_dsa_sk = None
        if self._ml_kem_available:
            self._init_ml_kem_keypair()
        if self._ml_dsa_available:
            self._init_ml_dsa_keypair()

        if not self._force_disable_pqc and (not self._ml_kem_available or not self._ml_dsa_available):
            raise KEMPolicyError(
                "Native ML-KEM and ML-DSA backends are required for production provider initialization"
            )

    def _detect_ml_kem_backend(self) -> bool:
        if self._force_disable_pqc:
            return False
        try:
            import pqcrypto.kem.ml_kem_1024  # type: ignore # noqa: F401
            return True
        except Exception:
            return False

    def _init_ml_kem_keypair(self) -> None:
        try:
            from pqcrypto.kem import ml_kem_1024  # type: ignore

            pk, sk = ml_kem_1024.generate_keypair()
            self._ml_kem_pk = pk
            self._ml_kem_sk = sk
        except Exception:
            self._ml_kem_available = False
            self._ml_kem_pk = None
            self._ml_kem_sk = None

    def _init_ml_dsa_keypair(self) -> None:
        try:
            from pqcrypto.sign import ml_dsa_87  # type: ignore

            pk, sk = ml_dsa_87.generate_keypair()
            self._ml_dsa_pk = pk
            self._ml_dsa_sk = sk
        except Exception:
            self._ml_dsa_available = False
            self._ml_dsa_pk = None
            self._ml_dsa_sk = None

    def _detect_ml_dsa_backend(self) -> bool:
        if self._force_disable_pqc:
            return False
        try:
            import pqcrypto.sign.ml_dsa_87  # type: ignore # noqa: F401
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------
    # KEM policy
    # ------------------------------------------------------------------

    def kem_metadata(self) -> dict:
        active = "ml-kem" if self._ml_kem_available else "unavailable"
        return {
            "mode": self.kem_mode,
            "active_kem": active,
            "pqc_provider": "native-ml-kem-ml-dsa" if (self._ml_kem_available and self._ml_dsa_available) else "unavailable",
            "fallback_allowed": self.allow_placeholder_fallback,
            "ml_dsa_available": self._ml_dsa_available,
        }

    def pqc_bedrock_status(self) -> dict:
        """Return capability status for quantum-native roadmap controls."""
        return {
            "ml_kem_available": self._ml_kem_available,
            "ml_dsa_available": self._ml_dsa_available,
            "quantum_native_ready": self._ml_kem_available and self._ml_dsa_available,
        }

    def set_runtime_pqc_capabilities(self, ml_kem_available: bool, ml_dsa_available: bool) -> None:
        """Runtime override used for controlled environments and tests."""
        self._ml_kem_available = ml_kem_available
        self._ml_dsa_available = ml_dsa_available
        if ml_kem_available and (self._ml_kem_pk is None or self._ml_kem_sk is None):
            self._init_ml_kem_keypair()
        if ml_dsa_available and (self._ml_dsa_pk is None or self._ml_dsa_sk is None):
            self._init_ml_dsa_keypair()

    def enforce_quantum_native_policy(self) -> None:
        """Require both ML-KEM and ML-DSA support for strict quantum-native mode."""
        status = self.pqc_bedrock_status()
        if not status["quantum_native_ready"]:
            raise KEMPolicyError(
                "Quantum-native mode requires both ML-KEM and ML-DSA backends"
            )

    def enforce_kem_policy(self) -> None:
        if not self._ml_kem_available:
            raise KEMPolicyError(
                "ML-KEM backend is mandatory but unavailable"
            )
        if not self._ml_dsa_available:
            raise KEMPolicyError("ML-DSA backend is mandatory but unavailable")
        if self.kem_mode == "quantum-native":
            self.enforce_quantum_native_policy()
        if not self.allow_placeholder_fallback and not self._ml_kem_available:
            raise KEMPolicyError(
                "Placeholder KEM fallback is disabled but ML-KEM backend is unavailable"
            )

    def derive_dual_layer_hybrid_secret(
        self,
        classical_shared_secret: bytes,
        pq_shared_secret: bytes,
        context: bytes = b"abir-ephemeral-vault-hybrid-kex",
    ) -> bytes:
        """
        Combine classical and PQ shared secrets into a single 256-bit secret.

        This models dual-layer fallback security: both layers contribute entropy.
        """
        if not classical_shared_secret or not pq_shared_secret:
            raise KEMPolicyError("Both classical and post-quantum shared secrets are required")
        h = hashlib.sha3_256()
        h.update(context)
        h.update(classical_shared_secret)
        h.update(pq_shared_secret)
        return h.digest()

    def lms_hss_boot_integrity_profile(self) -> dict:
        """
        Roadmap metadata for FIPS-208 style stateless signature integration.
        """
        return {
            "algorithm_family": "LMS/HSS",
            "fips": "FIPS-208",
            "status": "integration-track",
            "use_case": "firmware-and-boot-integrity",
        }

    # ------------------------------------------------------------------
    # Phase 3: DEK primitives
    # ------------------------------------------------------------------

    def create_dek(self) -> bytearray:
        """Generate a 256-bit Data Encryption Key as a mutable bytearray for zeroing."""
        return bytearray(secrets.token_bytes(32))

    def _derive_hybrid_wrapping_key(
        self,
        classical_shared: bytes,
        pq_shared: bytes,
        context: bytes,
    ) -> bytes:
        """Derive AES-256 wrapping key from classical + PQ shared secrets."""
        h = hashlib.sha3_256()
        h.update(b"abir-ephemeral-vault-hybrid-wrap-v1")
        h.update(context)
        h.update(classical_shared)
        if pq_shared:
            h.update(pq_shared)
        return h.digest()

    def _hybrid_kex_for_wrap(self) -> tuple[bytes, bytes, bytes, bytes]:
        """
        Returns classical_shared, pq_shared, ephemeral_classical_pub, pq_ciphertext.
        """
        eph_private = x25519.X25519PrivateKey.generate()
        eph_public = eph_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        classical_shared = eph_private.exchange(self._classical_public)

        if not self._ml_kem_available or self._ml_kem_pk is None:
            raise KEMPolicyError("ML-KEM backend must be available for DEK wrapping")
        from pqcrypto.kem import ml_kem_1024  # type: ignore

        pq_ciphertext, pq_shared = ml_kem_1024.encrypt(self._ml_kem_pk)

        return classical_shared, pq_shared, eph_public, pq_ciphertext

    def _hybrid_kex_for_unwrap(self, wrapped: WrappedDEK) -> tuple[bytes, bytes]:
        eph_public = x25519.X25519PublicKey.from_public_bytes(wrapped.ephemeral_classical_pub)
        classical_shared = self._classical_private.exchange(eph_public)

        if not wrapped.pq_ciphertext:
            raise KEMPolicyError("Wrapped payload is missing ML-KEM ciphertext")
        if not self._ml_kem_available or self._ml_kem_sk is None:
            raise KEMPolicyError("Wrapped payload requires ML-KEM decapsulation but backend unavailable")
        from pqcrypto.kem import ml_kem_1024  # type: ignore

        pq_shared = ml_kem_1024.decrypt(self._ml_kem_sk, wrapped.pq_ciphertext)

        return classical_shared, pq_shared

    def _build_wrapped_binding(self, iv: bytes, encrypted_dek: bytes, tag: bytes, eph_pub: bytes, pq_ciphertext: bytes) -> bytes:
        return b"|".join([iv, encrypted_dek, tag, eph_pub, pq_ciphertext, self.kem_mode.encode("utf-8")])

    def _sign_wrapped_binding(self, binding: bytes) -> bytes:
        if not self._ml_dsa_available or self._ml_dsa_sk is None:
            raise KEMPolicyError("ML-DSA backend must be available for wrapped-key signatures")
        from pqcrypto.sign import ml_dsa_87  # type: ignore

        return ml_dsa_87.sign(self._ml_dsa_sk, binding)

    def _verify_wrapped_binding(self, binding: bytes, signature: bytes, public_key: bytes) -> None:
        if not self._ml_dsa_available:
            raise KEMPolicyError("ML-DSA backend must be available for wrapped-key verification")
        from pqcrypto.sign import ml_dsa_87  # type: ignore

        if not ml_dsa_87.verify(public_key, binding, signature):
            raise KEMPolicyError("ML-DSA signature verification failed for wrapped DEK")

    def burn_dek(self, dek: bytearray) -> None:
        """Zero out DEK bytes in-place (key burn primitive)."""
        for i in range(len(dek)):
            dek[i] = 0

    def wrap_dek(self, dek: bytearray) -> WrappedDEK:
        """Wrap DEK under master wrapping key (AES-256-GCM)."""
        self.enforce_kem_policy()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        classical_shared, pq_shared, eph_pub, pq_ciphertext = self._hybrid_kex_for_wrap()
        if not pq_shared:
            raise KEMPolicyError("ML-KEM shared secret is required for DEK wrapping")

        context = eph_pub + pq_ciphertext
        hybrid_key = self._derive_hybrid_wrapping_key(classical_shared, pq_shared, context)

        iv = secrets.token_bytes(12)
        aesgcm = AESGCM(hybrid_key)
        ct_and_tag = aesgcm.encrypt(iv, bytes(dek), None)
        # cryptography lib returns ciphertext+tag concatenated (last 16 bytes = tag)
        ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
        binding = self._build_wrapped_binding(iv, ciphertext, tag, eph_pub, pq_ciphertext)
        signature = self._sign_wrapped_binding(binding)

        meta = self.kem_metadata()
        return WrappedDEK(
            iv=iv,
            encrypted_dek=ciphertext,
            tag=tag,
            ephemeral_classical_pub=eph_pub,
            pq_ciphertext=pq_ciphertext,
            pq_signature=signature,
            mldsa_public_key=self._ml_dsa_pk or b"",
            kem_mode=meta["mode"],
            active_kem=meta["active_kem"],
            pqc_provider=meta["pqc_provider"],
            fallback_allowed=meta["fallback_allowed"],
        )

    def unwrap_dek(self, wrapped: WrappedDEK) -> bytearray:
        """Unwrap a WrappedDEK. Returns mutable bytearray — caller must burn after use."""
        if wrapped.burned:
            raise KEMPolicyError("Attempted to unwrap a burned DEK")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        classical_shared, pq_shared = self._hybrid_kex_for_unwrap(wrapped)
        if not pq_shared:
            raise KEMPolicyError("ML-KEM shared secret is required for DEK unwrapping")

        binding = self._build_wrapped_binding(
            wrapped.iv,
            wrapped.encrypted_dek,
            wrapped.tag,
            wrapped.ephemeral_classical_pub,
            wrapped.pq_ciphertext,
        )
        self._verify_wrapped_binding(binding, wrapped.pq_signature, wrapped.mldsa_public_key)

        context = wrapped.ephemeral_classical_pub + wrapped.pq_ciphertext
        hybrid_key = self._derive_hybrid_wrapping_key(classical_shared, pq_shared, context)

        aesgcm = AESGCM(hybrid_key)
        plaintext = aesgcm.decrypt(
            wrapped.iv, wrapped.encrypted_dek + wrapped.tag, None
        )
        return bytearray(plaintext)

    def burn_wrapped_key(self, wrapped: WrappedDEK) -> WrappedDEK:
        """Destroy the wrapped key material in-place and mark burned."""
        wrapped.iv = b""
        wrapped.encrypted_dek = b""
        wrapped.tag = b""
        wrapped.ephemeral_classical_pub = b""
        wrapped.pq_ciphertext = b""
        wrapped.pq_signature = b""
        wrapped.mldsa_public_key = b""
        wrapped.burned = True
        return wrapped

    # ------------------------------------------------------------------
    # Phase 3: Payload encryption
    # ------------------------------------------------------------------

    def encrypt_payload(
        self, plaintext: str, dek: bytearray, aad: str = ""
    ) -> EncryptedPayload:
        """Encrypt plaintext with DEK under AES-256-GCM. AAD binds tenant+payload+ttl."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        iv = secrets.token_bytes(12)
        aesgcm = AESGCM(bytes(dek))
        aad_bytes = aad.encode() if aad else None
        ct_and_tag = aesgcm.encrypt(iv, plaintext.encode(), aad_bytes)
        ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]

        return EncryptedPayload(iv=iv, ciphertext=ciphertext, tag=tag)

    def decrypt_payload(
        self, encrypted: EncryptedPayload, dek: bytearray, aad: str = ""
    ) -> str:
        """Decrypt payload. Raises cryptography.exceptions.InvalidTag on tamper."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        aesgcm = AESGCM(bytes(dek))
        aad_bytes = aad.encode() if aad else None
        plaintext = aesgcm.decrypt(
            encrypted.iv, encrypted.ciphertext + encrypted.tag, aad_bytes
        )
        return plaintext.decode()
