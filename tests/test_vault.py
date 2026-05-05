"""Phase 3 + 4 + 5 — Python SDK integration tests."""

import time
import json
from pathlib import Path
import pytest
from abir_ephemeral_vault import EphemeralVault, VaultError, ErrorCode, AbirGuardAdapter


# ------------------------------------------------------------------ helpers

def make_vault(**kw):
    return EphemeralVault(**kw)


# ================================================================== Phase 3: crypto

class TestCryptoCore:
    def test_encrypt_decrypt_roundtrip(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider()
        dek = cp.create_dek()
        enc = cp.encrypt_payload("hello-financial-data", dek, aad="t:p:123")
        plaintext = cp.decrypt_payload(enc, dek, aad="t:p:123")
        assert plaintext == "hello-financial-data"

    def test_dek_burn_zeroes_bytes(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider()
        dek = cp.create_dek()
        cp.burn_dek(dek)
        assert all(b == 0 for b in dek)

    def test_wrap_unwrap_dek(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider()
        dek = cp.create_dek()
        wrapped = cp.wrap_dek(dek)
        recovered = cp.unwrap_dek(wrapped)
        assert bytes(recovered) == bytes(dek)

    def test_burned_wrapped_dek_raises(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider, KEMPolicyError
        cp = QuantumReadyCryptoProvider()
        dek = cp.create_dek()
        wrapped = cp.wrap_dek(dek)
        cp.burn_wrapped_key(wrapped)
        with pytest.raises(KEMPolicyError):
            cp.unwrap_dek(wrapped)

    def test_aad_tamper_raises(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        from cryptography.exceptions import InvalidTag
        cp = QuantumReadyCryptoProvider()
        dek = cp.create_dek()
        enc = cp.encrypt_payload("data", dek, aad="correct-aad")
        with pytest.raises(InvalidTag):
            cp.decrypt_payload(enc, dek, aad="wrong-aad")

    def test_kem_strict_mode_raises_without_backend(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider, KEMPolicyError
        cp = QuantumReadyCryptoProvider(kem_mode="ml-kem-strict", force_disable_pqc=True, allow_placeholder_fallback=False)
        with pytest.raises(KEMPolicyError):
            cp.enforce_kem_policy()

    def test_dual_layer_hybrid_secret_is_deterministic(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider()
        s1 = cp.derive_dual_layer_hybrid_secret(b"classical", b"pqc", context=b"ctx")
        s2 = cp.derive_dual_layer_hybrid_secret(b"classical", b"pqc", context=b"ctx")
        assert s1 == s2
        assert len(s1) == 32

    def test_quantum_native_policy_requires_kem_and_dsa(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider, KEMPolicyError
        cp = QuantumReadyCryptoProvider(kem_mode="quantum-native")
        cp.set_runtime_pqc_capabilities(ml_kem_available=True, ml_dsa_available=False)
        with pytest.raises(KEMPolicyError):
            cp.enforce_kem_policy()

    def test_ml_kem_strict_passes_when_runtime_backend_enabled(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider(kem_mode="ml-kem-strict")
        cp.enforce_kem_policy()

    def test_lms_hss_profile_metadata(self):
        from abir_ephemeral_vault.crypto_provider import QuantumReadyCryptoProvider
        cp = QuantumReadyCryptoProvider()
        profile = cp.lms_hss_boot_integrity_profile()
        assert profile["algorithm_family"] == "LMS/HSS"
        assert profile["status"] == "integration-track"


# ================================================================== Phase 4: ephemeral controls

class TestEphemeralControls:
    def test_create_and_consume(self):
        v = make_vault()
        res = v.create_payload("tenant-1", "account:9999", ttl_seconds=60)
        out = v.consume_payload(res["payload_id"], res["access_token"])
        assert out["plaintext"] == "account:9999"

    def test_one_time_read_burned_after_consume(self):
        v = make_vault()
        res = v.create_payload("t", "once", ttl_seconds=60, one_time_read=True)
        v.consume_payload(res["payload_id"], res["access_token"])
        with pytest.raises(VaultError) as exc:
            v.consume_payload(res["payload_id"], res["access_token"])
        assert exc.value.code == ErrorCode.BURNED

    def test_multi_read_allowed_when_not_one_time(self):
        v = make_vault()
        res = v.create_payload("t", "persistent", ttl_seconds=60, one_time_read=False)
        v.consume_payload(res["payload_id"], res["access_token"])
        out = v.consume_payload(res["payload_id"], res["access_token"])
        assert out["plaintext"] == "persistent"

    def test_invalid_token_rejected(self):
        v = make_vault()
        res = v.create_payload("t", "data", ttl_seconds=60)
        with pytest.raises(VaultError) as exc:
            v.consume_payload(res["payload_id"], "bad-token")
        assert exc.value.code == ErrorCode.INVALID_TOKEN

    def test_ttl_expiry(self):
        # Use a fake clock to simulate expiry
        clock = [0.0]
        v = make_vault(now=lambda: clock[0])
        res = v.create_payload("t", "data", ttl_seconds=10)
        clock[0] = 20.0   # advance past TTL
        with pytest.raises(VaultError) as exc:
            v.consume_payload(res["payload_id"], res["access_token"])
        assert exc.value.code == ErrorCode.EXPIRED

    def test_expiry_sweep_burns_expired(self):
        clock = [0.0]
        v = make_vault(now=lambda: clock[0])
        res = v.create_payload("t", "data", ttl_seconds=5)
        clock[0] = 10.0
        burned = v.run_expiry_sweep()
        assert res["payload_id"] in burned

    def test_revoke(self):
        v = make_vault()
        res = v.create_payload("t", "data", ttl_seconds=60, one_time_read=False)
        v.revoke_payload(res["payload_id"], "test-revoke")
        with pytest.raises(VaultError) as exc:
            v.consume_payload(res["payload_id"], res["access_token"])
        assert exc.value.code == ErrorCode.REVOKED

    def test_kill_switch_blocks_create(self):
        v = make_vault()
        v.activate_kill_switch()
        with pytest.raises(VaultError) as exc:
            v.create_payload("t", "data", ttl_seconds=60)
        assert exc.value.code == ErrorCode.KILL_SWITCH_ACTIVE

    def test_kill_switch_blocks_consume(self):
        v = make_vault()
        res = v.create_payload("t", "data", ttl_seconds=60)
        v.activate_kill_switch()
        with pytest.raises(VaultError) as exc:
            v.consume_payload(res["payload_id"], res["access_token"])
        assert exc.value.code == ErrorCode.KILL_SWITCH_ACTIVE

    def test_burn_all_for_incident(self):
        v = make_vault()
        r1 = v.create_payload("t", "a", ttl_seconds=60, one_time_read=False)
        r2 = v.create_payload("t", "b", ttl_seconds=60, one_time_read=False)
        burned = v.burn_all_for_incident("security-incident")
        assert set(burned) == {r1["payload_id"], r2["payload_id"]}

    def test_audit_chain_integrity(self):
        v = make_vault()
        res = v.create_payload("t", "data", ttl_seconds=60)
        v.consume_payload(res["payload_id"], res["access_token"])
        assert v.verify_audit_chain()

    def test_not_found(self):
        v = make_vault()
        with pytest.raises(VaultError) as exc:
            v.consume_payload("nonexistent-id", "any-token")
        assert exc.value.code == ErrorCode.NOT_FOUND

    def test_deadman_sync_triggers_purge(self):
        clock = [0.0]
        v = make_vault(now=lambda: clock[0], deadman_timeout_seconds=10)
        r1 = v.create_payload("t", "a", ttl_seconds=60, one_time_read=False)
        clock[0] = 20.0
        assert v.check_deadman_sync() is True
        with pytest.raises(VaultError) as exc:
            v.consume_payload(r1["payload_id"], r1["access_token"])
        assert exc.value.code == ErrorCode.KILL_SWITCH_ACTIVE

    def test_geofence_policy_blocks_and_burns(self):
        v = make_vault(geofence_validator=lambda loc: loc == "MIL-BASE")
        r = v.create_payload("t", "data", ttl_seconds=60)
        with pytest.raises(VaultError) as exc:
            v.consume_payload(r["payload_id"], r["access_token"], location="OUTSIDE")
        assert exc.value.code == ErrorCode.REVOKED

    def test_pressure_triggered_burn(self):
        v = make_vault(attack_detector=lambda _pid: True)
        r = v.create_payload("t", "data", ttl_seconds=60)
        with pytest.raises(VaultError) as exc:
            v.consume_payload(r["payload_id"], r["access_token"])
        assert exc.value.code == ErrorCode.TAMPER_DETECTED

    def test_meltdown_payload_wipes_ciphertext(self):
        v = make_vault()
        r = v.create_payload("t", "data", ttl_seconds=60, one_time_read=False)
        v.meltdown_payload(r["payload_id"])
        record = v._store.get(r["payload_id"])
        assert record["encrypted"] is None
        assert record["state"] == "burned"

    def test_secure_erase_plan_dry_run(self):
        v = make_vault()
        plan = v.secure_erase_unit_plan("/dev/nvme0n1", execute=False)
        assert plan["executed"] is False
        assert "nvme format" in plan["command"]

    def test_sha3_chain_and_worm_mirror(self, tmp_path):
        from abir_ephemeral_vault.store import VaultStore
        worm_file = tmp_path / "worm.log"
        store = VaultStore(hash_algorithm="sha3_256", worm_mirror_path=str(worm_file))
        v = EphemeralVault(store=store)
        r = v.create_payload("t", "data", ttl_seconds=60)
        v.consume_payload(r["payload_id"], r["access_token"])
        assert v.verify_audit_chain()
        lines = worm_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) >= 2


# ================================================================== Phase 5: abir-guard adapter

class TestAbirGuardAdapter:
    def test_seal_and_consume(self):
        adapter = AbirGuardAdapter()
        res = adapter.seal_financial_data(
            "tenant-fin", {"account": "1234", "balance": 9999}, ttl_seconds=60
        )
        assert "payload_id" in res
        assert "access_token" in res

        out = adapter.consume_financial_payload(res["payload_id"], res["access_token"])
        assert out["data"]["account"] == "1234"
        assert out["data"]["balance"] == 9999
        assert out["fortress"] is True

    def test_incident_burn(self):
        adapter = AbirGuardAdapter()
        adapter.seal_financial_data("t", {"tx": "abc"}, ttl_seconds=60)
        adapter.seal_financial_data("t", {"tx": "def"}, ttl_seconds=60)
        result = adapter.trigger_incident_burn("test-incident")
        assert result["burned_count"] == 2

    def test_verify_fortress_payload_structure(self):
        adapter = AbirGuardAdapter()
        ok = adapter.verify_fortress_payload_structure(
            {
                "mode": "fortress-pattern",
                "fortress_version": "1.0",
                "outer_policy": {"ttl_seconds": 60, "one_time_read": True},
                "inner": {"foo": "bar"},
            }
        )
        assert ok is True

    def test_fortress_conformance_vectors(self):
        adapter = AbirGuardAdapter()
        fixture_path = Path(__file__).resolve().parents[1] / "conformance/fixtures/fortress_vectors.json"
        vectors = json.loads(fixture_path.read_text(encoding="utf-8"))["vectors"]

        for v in vectors:
            sealed = adapter.seal_financial_data(
                v["tenant_id"],
                v["payload"],
                ttl_seconds=v["ttl_seconds"],
                one_time_read=v["one_time_read"],
            )
            out = adapter.consume_financial_payload(sealed["payload_id"], sealed["access_token"])
            assert out["data"] == v["payload"]
            assert out["fortress"] is True
