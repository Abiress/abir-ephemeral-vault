//! Phase 3 — In-memory store with SHA-256 tamper-evident audit chain

use std::collections::HashMap;
use sha2::{Sha256, Digest};
use serde_json;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub payload_id: String,
    pub event: String,
    pub ts: u64,          // unix millis
    pub data: serde_json::Value,
    pub hash: String,
}

pub struct VaultStore {
    records: HashMap<String, serde_json::Value>,
    audit: Vec<AuditEntry>,
    seq: u64,
}

impl VaultStore {
    pub fn new() -> Self {
        Self { records: HashMap::new(), audit: Vec::new(), seq: 0 }
    }

    pub fn create(&mut self, record: serde_json::Value) -> Result<(), crate::errors::VaultError> {
        let id = record["payload_id"].as_str().unwrap_or("").to_string();
        if self.records.contains_key(&id) {
            return Err(crate::errors::VaultError::new(
                crate::errors::ErrorCode::TamperDetected,
                format!("duplicate payload_id: {id}"),
            ));
        }
        self.records.insert(id, record);
        Ok(())
    }

    pub fn get(&self, payload_id: &str) -> Option<&serde_json::Value> {
        self.records.get(payload_id)
    }

    pub fn get_mut(&mut self, payload_id: &str) -> Option<&mut serde_json::Value> {
        self.records.get_mut(payload_id)
    }

    pub fn update<F>(&mut self, payload_id: &str, mutator: F) -> Result<(), crate::errors::VaultError>
    where
        F: FnOnce(&mut serde_json::Value),
    {
        let rec = self.records.get_mut(payload_id).ok_or_else(|| {
            crate::errors::VaultError::new(
                crate::errors::ErrorCode::NotFound,
                format!("payload not found: {payload_id}"),
            )
        })?;
        mutator(rec);
        Ok(())
    }

    pub fn remove(&mut self, payload_id: &str) {
        self.records.remove(payload_id);
    }

    pub fn all_ids(&self) -> Vec<String> {
        self.records.keys().cloned().collect()
    }

    // ---------------------------------------------------------------- audit

    pub fn append_audit(&mut self, payload_id: &str, event: &str, data: serde_json::Value) {
        let prev_hash = self.audit.last().map(|e| e.hash.clone()).unwrap_or_else(|| "genesis".into());
        self.seq += 1;

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let raw = serde_json::json!({
            "seq": self.seq, "payload_id": payload_id,
            "event": event, "ts": ts, "data": &data, "prev": prev_hash,
        })
        .to_string();

        let hash = hex::encode(Sha256::digest(raw.as_bytes()));

        self.audit.push(AuditEntry {
            seq: self.seq,
            payload_id: payload_id.to_string(),
            event: event.to_string(),
            ts,
            data,
            hash,
        });
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Verify hash chain integrity
    pub fn verify_chain(&self) -> bool {
        let mut prev = "genesis".to_string();
        for entry in &self.audit {
            let raw = serde_json::json!({
                "seq": entry.seq, "payload_id": &entry.payload_id,
                "event": &entry.event, "ts": entry.ts, "data": &entry.data, "prev": &prev,
            })
            .to_string();
            let expected = hex::encode(Sha256::digest(raw.as_bytes()));
            if entry.hash != expected {
                return false;
            }
            prev = entry.hash.clone();
        }
        true
    }
}

impl Default for VaultStore {
    fn default() -> Self {
        Self::new()
    }
}
