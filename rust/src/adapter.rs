//! Phase 5 fortress-pattern adapter for abir-guard integration

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::errors::VaultError;
use crate::vault::EphemeralVault;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortressEnvelope {
    pub mode: String,
    pub fortress_version: String,
    pub issued_at: u64,
    pub outer_policy: Value,
    pub inner: Value,
}

pub struct AbirGuardEphemeralAdapter {
    vault: EphemeralVault,
}

impl AbirGuardEphemeralAdapter {
    pub fn new(vault: EphemeralVault) -> Self {
        Self { vault }
    }

    pub fn seal_financial_data(
        &mut self,
        tenant_id: &str,
        financial_data: Value,
        ttl_secs: u64,
        one_time_read: bool,
    ) -> Result<Value, VaultError> {
        let issued_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let envelope = FortressEnvelope {
            mode: "fortress-pattern".into(),
            fortress_version: "1.0".into(),
            issued_at,
            outer_policy: json!({
                "ttl_seconds": ttl_secs,
                "one_time_read": one_time_read,
            }),
            inner: financial_data,
        };

        let plaintext = serde_json::to_string(&envelope)
            .map_err(|e| crate::errors::VaultError::new(crate::errors::ErrorCode::CryptoError, e.to_string()))?;

        self.vault.create_payload(tenant_id, &plaintext, ttl_secs, one_time_read)
    }

    pub fn consume_financial_data(
        &mut self,
        payload_id: &str,
        access_token: &str,
    ) -> Result<Value, VaultError> {
        let out = self.vault.consume_payload(payload_id, access_token)?;
        let plaintext = out["plaintext"].as_str().unwrap_or("{}");
        let payload: FortressEnvelope = serde_json::from_str(plaintext)
            .map_err(|e| crate::errors::VaultError::new(crate::errors::ErrorCode::CryptoError, e.to_string()))?;

        Ok(json!({
            "payload_id": payload_id,
            "data": payload.inner,
            "fortress": self.verify_fortress_payload(&payload),
        }))
    }

    pub fn trigger_incident_burn(&mut self, reason: &str) -> Value {
        let burned = self.vault.burn_all_for_incident(reason);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        json!({"burned_count": burned.len(), "reason": reason, "ts": ts})
    }

    pub fn verify_fortress_payload(&self, payload: &FortressEnvelope) -> bool {
        payload.mode == "fortress-pattern"
            && !payload.fortress_version.is_empty()
            && payload.outer_policy.get("ttl_seconds").is_some()
            && payload.outer_policy.get("one_time_read").is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::EphemeralVault;
    use std::fs;

    #[test]
    fn fortress_adapter_roundtrip() {
        let mut adapter = AbirGuardEphemeralAdapter::new(EphemeralVault::new());
        let sealed = adapter
            .seal_financial_data("tenant-1", json!({"account": "1234", "amount": 999}), 60, true)
            .unwrap();

        let payload_id = sealed["payload_id"].as_str().unwrap();
        let token = sealed["access_token"].as_str().unwrap();

        let consumed = adapter.consume_financial_data(payload_id, token).unwrap();
        assert_eq!(consumed["data"]["account"], "1234");
        assert_eq!(consumed["fortress"], true);
    }

    #[test]
    fn fortress_adapter_conformance_vectors() {
        let raw = fs::read_to_string("conformance/fixtures/fortress_vectors.json").unwrap();
        let doc: Value = serde_json::from_str(&raw).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();

        for v in vectors {
            let tenant_id = v["tenant_id"].as_str().unwrap();
            let payload = v["payload"].clone();
            let ttl = v["ttl_seconds"].as_u64().unwrap();
            let one_time = v["one_time_read"].as_bool().unwrap();

            let mut adapter = AbirGuardEphemeralAdapter::new(EphemeralVault::new());
            let sealed = adapter
                .seal_financial_data(tenant_id, payload.clone(), ttl, one_time)
                .unwrap();

            let pid = sealed["payload_id"].as_str().unwrap();
            let tok = sealed["access_token"].as_str().unwrap();
            let consumed = adapter.consume_financial_data(pid, tok).unwrap();

            assert_eq!(consumed["data"], payload);
            assert_eq!(consumed["fortress"], true);
        }
    }
}
