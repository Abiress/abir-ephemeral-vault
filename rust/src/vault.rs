//! Phases 3 + 4 — EphemeralVault core (Rust)
//!
//! Phase 3: envelope encrypt, DEK wrap/unwrap/burn, KEM hook
//! Phase 4: TTL decay, one-time-read, auto-burn, sweep, kill switch

use std::time::{SystemTime, UNIX_EPOCH};
use serde_json::{json, Value};
use sha2::{Sha256, Digest};

use crate::crypto::CryptoProvider;
use crate::errors::{ErrorCode, VaultError};
use crate::store::VaultStore;

const TERMINAL: &[&str] = &["burned", "revoked", "expired"];

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub struct EphemeralVault {
    store: VaultStore,
    crypto: CryptoProvider,
    kill_switch: bool,
    clock_skew_secs: u64,
}

impl EphemeralVault {
    pub fn new() -> Self {
        Self {
            store: VaultStore::new(),
            crypto: CryptoProvider::new(),
            kill_switch: false,
            clock_skew_secs: 0,
        }
    }

    // ---------------------------------------------------------------- Phase 4: kill switch

    pub fn activate_kill_switch(&mut self) {
        self.kill_switch = true;
        self.store.append_audit("*", "kill_switch_activated", json!({}));
    }

    fn assert_not_frozen(&self) -> Result<(), VaultError> {
        if self.kill_switch {
            return Err(VaultError::new(ErrorCode::KillSwitchActive, "Kill switch is active"));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- Phase 3+4: create

    pub fn create_payload(
        &mut self,
        tenant_id: &str,
        plaintext: &str,
        ttl_secs: u64,
        one_time_read: bool,
    ) -> Result<Value, VaultError> {
        self.assert_not_frozen()?;

        let payload_id = uuid::Uuid::new_v4().to_string();
        // generate 64-char hex access token
        let raw_token: [u8; 32] = {
            use aes_gcm::aead::rand_core::RngCore;
            use aes_gcm::aead::OsRng;
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            b
        };
        let access_token = hex::encode(raw_token);

        let created_at = now_secs();
        let expires_at = created_at + ttl_secs;

        // Phase 3: envelope encrypt
        let mut dek = self.crypto.create_dek();
        let wrapped_dek = self.crypto.wrap_dek(&dek)
            .map_err(|e| VaultError::new(ErrorCode::CryptoError, e))?;

        let aad = format!("{tenant_id}:{payload_id}:{expires_at}");
        let encrypted = self.crypto.encrypt_payload(plaintext.as_bytes(), &dek, aad.as_bytes())
            .map_err(|e| VaultError::new(ErrorCode::CryptoError, e))?;

        CryptoProvider::burn_dek(&mut dek);   // Phase 3: key burn

        let wrapped_json = serde_json::to_value(&wrapped_dek).unwrap();
        let encrypted_json = serde_json::to_value(&encrypted).unwrap();

        let record = json!({
            "payload_id": payload_id,
            "tenant_id": tenant_id,
            "state": "sealed",
            "created_at": created_at,
            "expires_at": expires_at,
            "consumed_at": null,
            "burned_at": null,
            "one_time_read": one_time_read,
            "token_hash": hash_token(&access_token),
            "wrapped_dek": wrapped_json,
            "encrypted": encrypted_json,
            "tombstone": null,
        });

        self.store.create(record)
            .map_err(|e| VaultError::new(ErrorCode::TamperDetected, e.message))?;
        self.store.append_audit(&payload_id, "created",
            json!({"tenant_id": tenant_id, "expires_at": expires_at, "one_time_read": one_time_read}));

        Ok(json!({
            "payload_id": payload_id,
            "access_token": access_token,
            "expires_at": expires_at,
            "kem_metadata": self.crypto.kem_metadata(),
        }))
    }

    // ---------------------------------------------------------------- Phase 4: consume

    pub fn consume_payload(
        &mut self,
        payload_id: &str,
        access_token: &str,
    ) -> Result<Value, VaultError> {
        self.assert_not_frozen()?;

        let record = self.must_get(payload_id)?;
        self.assert_readable(&record, access_token)?;

        let tenant_id = record["tenant_id"].as_str().unwrap_or("").to_string();
        let expires_at = record["expires_at"].as_u64().unwrap_or(0);
        let one_time = record["one_time_read"].as_bool().unwrap_or(true);

        // Deserialize wrapped DEK and encrypted payload
        let wrapped: crate::crypto::WrappedDek =
            serde_json::from_value(record["wrapped_dek"].clone())
                .map_err(|e| VaultError::new(ErrorCode::CryptoError, e.to_string()))?;
        let encrypted: crate::crypto::EncryptedPayload =
            serde_json::from_value(record["encrypted"].clone())
                .map_err(|e| VaultError::new(ErrorCode::CryptoError, e.to_string()))?;

        let mut dek = self.crypto.unwrap_dek(&wrapped)
            .map_err(|e| VaultError::new(ErrorCode::CryptoError, e))?;

        let aad = format!("{tenant_id}:{payload_id}:{expires_at}");
        let plaintext_bytes = self.crypto.decrypt_payload(&encrypted, &dek, aad.as_bytes())
            .map_err(|e| VaultError::new(ErrorCode::CryptoError, e))?;

        CryptoProvider::burn_dek(&mut dek);     // Phase 3: key burn

        let plaintext = String::from_utf8(plaintext_bytes)
            .map_err(|e| VaultError::new(ErrorCode::CryptoError, e.to_string()))?;

        let consumed_at = now_secs();
        let new_state = if one_time { "consumed" } else { "sealed" };
        self.store.update(payload_id, |r| {
            r["state"] = json!(new_state);
            r["consumed_at"] = json!(consumed_at);
        })?;
        self.store.append_audit(payload_id, "consumed", json!({"consumed_at": consumed_at}));

        if one_time {
            self.burn_payload(payload_id, "one-time-consume");   // Phase 4: auto-burn
        }

        Ok(json!({"payload_id": payload_id, "plaintext": plaintext}))
    }

    // ---------------------------------------------------------------- Phase 4: revoke

    pub fn revoke_payload(&mut self, payload_id: &str, reason: &str) -> Result<(), VaultError> {
        let record = self.must_get(payload_id)?;
        let state = record["state"].as_str().unwrap_or("");
        if TERMINAL.contains(&state) {
            return Ok(());
        }
        let ts = now_secs();
        self.store.update(payload_id, |r| {
            r["state"] = json!("revoked");
            r["tombstone"] = json!({"reason": reason, "revoked_at": ts});
        })?;
        self.store.append_audit(payload_id, "revoked", json!({"reason": reason}));
        Ok(())
    }

    // ---------------------------------------------------------------- Phase 4: sweep

    pub fn run_expiry_sweep(&mut self) -> Vec<String> {
        let now = now_secs();
        let ids = self.store.all_ids();
        let mut expired = Vec::new();

        for pid in ids {
            let state;
            let exp;
            if let Some(rec) = self.store.get(&pid) {
                state = rec["state"].as_str().unwrap_or("").to_string();
                exp = rec["expires_at"].as_u64().unwrap_or(0);
            } else { continue; }

            if state == "sealed" && now > exp + self.clock_skew_secs {
                let _ = self.store.update(&pid, |r| { r["state"] = json!("expired"); });
                self.store.append_audit(&pid, "expired", json!({"expired_at": now}));
                self.burn_payload(&pid, "ttl-expiry");
                expired.push(pid);
            }
        }
        expired
    }

    pub fn burn_all_for_incident(&mut self, reason: &str) -> Vec<String> {
        let ids = self.store.all_ids();
        let mut burned = Vec::new();
        for pid in ids {
            let state = self.store.get(&pid)
                .and_then(|r| r["state"].as_str().map(|s| s.to_string()))
                .unwrap_or_default();
            if !TERMINAL.contains(&state.as_str()) {
                self.burn_payload(&pid, reason);
                burned.push(pid);
            }
        }
        burned
    }

    // ---------------------------------------------------------------- helpers

    fn burn_payload(&mut self, payload_id: &str, reason: &str) {
        if let Some(rec) = self.store.get(payload_id) {
            let state = rec["state"].as_str().unwrap_or("").to_string();
            if TERMINAL.contains(&state.as_str()) { return; }
        } else { return; }

        let ts = now_secs();
        let _ = self.store.update(payload_id, |r| {
            // burn wrapped DEK bytes in the stored JSON
            if let Some(wdek) = r.get_mut("wrapped_dek") {
                wdek["iv"] = json!("");
                wdek["encrypted_dek"] = json!("");
                wdek["tag"] = json!("");
                wdek["burned"] = json!(true);
            }
            r["state"] = json!("burned");
            r["burned_at"] = json!(ts);
            r["tombstone"] = json!({"reason": reason, "burned_at": ts});
        });
        self.store.append_audit(payload_id, "burned", json!({"reason": reason}));
    }

    fn must_get(&self, payload_id: &str) -> Result<Value, VaultError> {
        self.store.get(payload_id)
            .cloned()
            .ok_or_else(|| VaultError::new(ErrorCode::NotFound, format!("not found: {payload_id}")))
    }

    fn assert_readable(&self, record: &Value, access_token: &str) -> Result<(), VaultError> {
        let state = record["state"].as_str().unwrap_or("");
        match state {
            "burned"   => return Err(VaultError::new(ErrorCode::Burned, "Payload burned")),
            "revoked"  => return Err(VaultError::new(ErrorCode::Revoked, "Payload revoked")),
            "consumed" => return Err(VaultError::new(ErrorCode::AlreadyConsumed, "Already consumed")),
            _ => {}
        }

        let expires_at = record["expires_at"].as_u64().unwrap_or(0);
        if now_secs() > expires_at + self.clock_skew_secs {
            return Err(VaultError::new(ErrorCode::Expired, "TTL expired"));
        }

        let expected = record["token_hash"].as_str().unwrap_or("");
        if hash_token(access_token) != expected {
            return Err(VaultError::new(ErrorCode::InvalidToken, "Invalid access token"));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- introspection

    pub fn verify_audit_chain(&self) -> bool {
        self.store.verify_chain()
    }
}

impl Default for EphemeralVault {
    fn default() -> Self {
        Self::new()
    }
}

// ======================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;

    fn make_vault() -> EphemeralVault { EphemeralVault::new() }

    #[test]
    fn test_create_and_consume() {
        let mut v = make_vault();
        let res = v.create_payload("t1", "secret-data", 60, true).unwrap();
        let pid = res["payload_id"].as_str().unwrap();
        let tok = res["access_token"].as_str().unwrap();
        let out = v.consume_payload(pid, tok).unwrap();
        assert_eq!(out["plaintext"], "secret-data");
    }

    #[test]
    fn test_one_time_read_burned_after_consume() {
        let mut v = make_vault();
        let res = v.create_payload("t1", "once", 60, true).unwrap();
        let pid = res["payload_id"].as_str().unwrap();
        let tok = res["access_token"].as_str().unwrap();
        v.consume_payload(pid, tok).unwrap();
        let err = v.consume_payload(pid, tok).unwrap_err();
        assert_eq!(err.code, ErrorCode::Burned);
    }

    #[test]
    fn test_wrong_token_rejected() {
        let mut v = make_vault();
        let res = v.create_payload("t1", "data", 60, true).unwrap();
        let pid = res["payload_id"].as_str().unwrap();
        let err = v.consume_payload(pid, "wrong-token").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidToken);
    }

    #[test]
    fn test_revoke() {
        let mut v = make_vault();
        let res = v.create_payload("t1", "data", 60, false).unwrap();
        let pid = res["payload_id"].as_str().unwrap();
        let tok = res["access_token"].as_str().unwrap();
        v.revoke_payload(pid, "test-revoke").unwrap();
        let err = v.consume_payload(pid, tok).unwrap_err();
        assert_eq!(err.code, ErrorCode::Revoked);
    }

    #[test]
    fn test_kill_switch() {
        let mut v = make_vault();
        v.activate_kill_switch();
        let err = v.create_payload("t1", "data", 60, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::KillSwitchActive);
    }

    #[test]
    fn test_audit_chain_integrity() {
        let mut v = make_vault();
        let res = v.create_payload("t1", "data", 60, true).unwrap();
        let pid = res["payload_id"].as_str().unwrap();
        let tok = res["access_token"].as_str().unwrap();
        v.consume_payload(pid, tok).unwrap();
        assert!(v.verify_audit_chain());
    }
}
