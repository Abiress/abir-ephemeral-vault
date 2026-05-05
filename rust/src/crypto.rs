//! Phase 3 — Cryptographic Core
//!
//! AES-256-GCM envelope encryption with mandatory native ML-KEM-1024 and
//! ML-DSA-87 execution for wrapped-DEK authenticity.

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use aes_gcm::aead::rand_core::RngCore;
use pqcrypto_mldsa::mldsa87;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{
    Ciphertext as KemCiphertextTrait, SharedSecret as KemSharedSecretTrait,
};
use pqcrypto_traits::sign::{
    DetachedSignature as SigDetachedSignatureTrait, PublicKey as SigPublicKeyTrait,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

// ------------------------------------------------------------------ types

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDek {
    pub iv: Vec<u8>,
    pub encrypted_dek: Vec<u8>,
    pub tag: Vec<u8>,
    pub ephemeral_classical_pub: Vec<u8>,
    pub pq_ciphertext: Vec<u8>,
    pub pq_signature: Vec<u8>,
    pub mldsa_public_key: Vec<u8>,
    pub kem_mode: String,
    pub active_kem: String,
    pub burned: bool,
}

// ------------------------------------------------------------------ provider

pub struct CryptoProvider {
    pub kem_mode: String,
    pub allow_placeholder_fallback: bool,
    ml_kem_available: bool,
    ml_dsa_available: bool,
    x25519_secret: StaticSecret,
    x25519_public: X25519PublicKey,
    mlkem_pk: mlkem1024::PublicKey,
    mlkem_sk: mlkem1024::SecretKey,
    mldsa_pk: mldsa87::PublicKey,
    mldsa_sk: mldsa87::SecretKey,
}

impl CryptoProvider {
    pub fn new() -> Self {
        let mut xsk = [0u8; 32];
        OsRng.fill_bytes(&mut xsk);
        let x25519_secret = StaticSecret::from(xsk);
        let x25519_public = X25519PublicKey::from(&x25519_secret);

        let (mlkem_pk, mlkem_sk) = mlkem1024::keypair();
        let (mldsa_pk, mldsa_sk) = mldsa87::keypair();

        Self {
            kem_mode: "hybrid-ready".into(),
            allow_placeholder_fallback: false,
            ml_kem_available: true,
            ml_dsa_available: true,
            x25519_secret,
            x25519_public,
            mlkem_pk,
            mlkem_sk,
            mldsa_pk,
            mldsa_sk,
        }
    }

    pub fn set_kem_mode(&mut self, mode: &str) {
        self.kem_mode = mode.to_string();
    }

    pub fn set_ml_kem_available(&mut self, available: bool) {
        self.ml_kem_available = available;
    }

    pub fn set_ml_dsa_available(&mut self, available: bool) {
        self.ml_dsa_available = available;
    }

    pub fn kem_metadata(&self) -> serde_json::Value {
        let active = if self.ml_kem_available && self.ml_dsa_available {
            "ml-kem"
        } else {
            "unavailable"
        };
        serde_json::json!({
            "mode": self.kem_mode,
            "active_kem": active,
            "pqc_provider": if self.ml_kem_available && self.ml_dsa_available {
                "native-ml-kem-ml-dsa"
            } else {
                "unavailable"
            },
            "fallback_allowed": self.allow_placeholder_fallback,
        })
    }

    pub fn enforce_kem_policy(&self) -> Result<(), String> {
        if !self.ml_kem_available {
            return Err("ML-KEM backend is mandatory but unavailable".into());
        }
        if !self.ml_dsa_available {
            return Err("ML-DSA backend is mandatory but unavailable".into());
        }
        if !self.allow_placeholder_fallback && !self.ml_kem_available {
            return Err("Placeholder fallback disabled, ML-KEM unavailable".into());
        }
        Ok(())
    }

    pub fn create_dek(&self) -> [u8; 32] {
        let mut dek = [0u8; 32];
        OsRng.fill_bytes(&mut dek);
        dek
    }

    pub fn burn_dek(dek: &mut [u8; 32]) {
        dek.fill(0);
    }

    fn derive_hybrid_wrapping_key(
        &self,
        classical_shared: &[u8],
        pq_shared: &[u8],
        context: &[u8],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"abir-ephemeral-vault-hybrid-wrap-v1");
        hasher.update(context);
        hasher.update(classical_shared);
        hasher.update(pq_shared);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest[..32]);
        out
    }

    fn build_wrapped_binding(
        &self,
        iv: &[u8],
        encrypted_dek: &[u8],
        tag: &[u8],
        eph_pub: &[u8],
        pq_ciphertext: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            iv.len() + encrypted_dek.len() + tag.len() + eph_pub.len() + pq_ciphertext.len() + self.kem_mode.len() + 5,
        );
        out.extend_from_slice(iv);
        out.push(b'|');
        out.extend_from_slice(encrypted_dek);
        out.push(b'|');
        out.extend_from_slice(tag);
        out.push(b'|');
        out.extend_from_slice(eph_pub);
        out.push(b'|');
        out.extend_from_slice(pq_ciphertext);
        out.push(b'|');
        out.extend_from_slice(self.kem_mode.as_bytes());
        out
    }

    pub fn wrap_dek(&self, dek: &[u8; 32]) -> Result<WrappedDek, String> {
        self.enforce_kem_policy()?;

        let mut eph_sk_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut eph_sk_bytes);
        let eph_sk = StaticSecret::from(eph_sk_bytes);
        let eph_pk = X25519PublicKey::from(&eph_sk);
        let classical_shared = eph_sk.diffie_hellman(&self.x25519_public);
        let eph_pub_bytes = eph_pk.as_bytes().to_vec();

        let (pq_ss, pq_ct) = mlkem1024::encapsulate(&self.mlkem_pk);
        let pq_shared = pq_ss.as_bytes();
        let pq_ciphertext = pq_ct.as_bytes().to_vec();
        if pq_shared.is_empty() {
            return Err("ML-KEM shared secret is required".into());
        }

        let mut context = eph_pub_bytes.clone();
        context.extend_from_slice(&pq_ciphertext);
        let wrapping_key = self.derive_hybrid_wrapping_key(
            classical_shared.as_bytes(),
            pq_shared,
            &context,
        );

        let mut iv = [0u8; 12];
        OsRng.fill_bytes(&mut iv);

        let key = Key::<Aes256Gcm>::from_slice(&wrapping_key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&iv);
        let ct_and_tag = cipher
            .encrypt(nonce, dek.as_ref())
            .map_err(|e| format!("wrap_dek encrypt error: {e}"))?;

        let split = ct_and_tag.len() - 16;
        let (ciphertext, tag) = ct_and_tag.split_at(split);
        let binding = self.build_wrapped_binding(&iv, ciphertext, tag, &eph_pub_bytes, &pq_ciphertext);
        let sig = mldsa87::detached_sign(&binding, &self.mldsa_sk);

        Ok(WrappedDek {
            iv: iv.to_vec(),
            encrypted_dek: ciphertext.to_vec(),
            tag: tag.to_vec(),
            ephemeral_classical_pub: eph_pub_bytes,
            pq_ciphertext,
            pq_signature: sig.as_bytes().to_vec(),
            mldsa_public_key: self.mldsa_pk.as_bytes().to_vec(),
            kem_mode: self.kem_mode.clone(),
            active_kem: "ml-kem".into(),
            burned: false,
        })
    }

    pub fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<[u8; 32], String> {
        if wrapped.burned {
            return Err("Attempted to unwrap a burned DEK".into());
        }
        if wrapped.ephemeral_classical_pub.is_empty() {
            return Err("wrapped DEK missing classical ephemeral key".into());
        }
        if wrapped.pq_ciphertext.is_empty() {
            return Err("wrapped DEK missing ML-KEM ciphertext".into());
        }

        let eph_pub_arr: [u8; 32] = wrapped
            .ephemeral_classical_pub
            .as_slice()
            .try_into()
            .map_err(|_| "invalid X25519 public key length")?;
        let eph_pub = X25519PublicKey::from(eph_pub_arr);
        let classical_shared = self.x25519_secret.diffie_hellman(&eph_pub);

        let sig = mldsa87::DetachedSignature::from_bytes(&wrapped.pq_signature)
            .map_err(|_| "invalid ML-DSA signature bytes")?;
        let sig_pk = mldsa87::PublicKey::from_bytes(&wrapped.mldsa_public_key)
            .map_err(|_| "invalid ML-DSA public key bytes")?;

        let binding = self.build_wrapped_binding(
            &wrapped.iv,
            &wrapped.encrypted_dek,
            &wrapped.tag,
            &wrapped.ephemeral_classical_pub,
            &wrapped.pq_ciphertext,
        );
        mldsa87::verify_detached_signature(&sig, &binding, &sig_pk)
            .map_err(|_| "ML-DSA signature verification failed for wrapped DEK")?;

        let pq_ct = mlkem1024::Ciphertext::from_bytes(&wrapped.pq_ciphertext)
            .map_err(|_| "invalid ML-KEM ciphertext bytes")?;
        let pq_ss = mlkem1024::decapsulate(&pq_ct, &self.mlkem_sk);
        let pq_shared = pq_ss.as_bytes();
        if pq_shared.is_empty() {
            return Err("ML-KEM shared secret is required".into());
        }

        let mut context = wrapped.ephemeral_classical_pub.clone();
        context.extend_from_slice(&wrapped.pq_ciphertext);
        let wrapping_key = self.derive_hybrid_wrapping_key(
            classical_shared.as_bytes(),
            pq_shared,
            &context,
        );

        let key = Key::<Aes256Gcm>::from_slice(&wrapping_key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&wrapped.iv);

        let mut ct_and_tag = wrapped.encrypted_dek.clone();
        ct_and_tag.extend_from_slice(&wrapped.tag);

        let plaintext = cipher
            .decrypt(nonce, ct_and_tag.as_ref())
            .map_err(|e| format!("unwrap_dek decrypt error: {e}"))?;

        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plaintext[..32]);
        Ok(dek)
    }

    pub fn burn_wrapped_key(wrapped: &mut WrappedDek) {
        wrapped.iv.fill(0);
        wrapped.encrypted_dek.fill(0);
        wrapped.tag.fill(0);
        wrapped.ephemeral_classical_pub.fill(0);
        wrapped.pq_ciphertext.fill(0);
        wrapped.pq_signature.fill(0);
        wrapped.mldsa_public_key.fill(0);
        wrapped.burned = true;
    }

    pub fn encrypt_payload(
        &self,
        plaintext: &[u8],
        dek: &[u8; 32],
        aad: &[u8],
    ) -> Result<EncryptedPayload, String> {
        let mut iv_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut iv_bytes);

        let key = Key::<Aes256Gcm>::from_slice(dek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&iv_bytes);

        use aes_gcm::aead::Payload;
        let ct_and_tag = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|e| format!("encrypt_payload error: {e}"))?;

        let split = ct_and_tag.len() - 16;
        let (ciphertext, tag) = ct_and_tag.split_at(split);

        Ok(EncryptedPayload {
            iv: iv_bytes.to_vec(),
            ciphertext: ciphertext.to_vec(),
            tag: tag.to_vec(),
        })
    }

    pub fn decrypt_payload(
        &self,
        encrypted: &EncryptedPayload,
        dek: &[u8; 32],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let key = Key::<Aes256Gcm>::from_slice(dek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&encrypted.iv);

        let mut ct_and_tag = encrypted.ciphertext.clone();
        ct_and_tag.extend_from_slice(&encrypted.tag);

        use aes_gcm::aead::Payload;
        cipher
            .decrypt(nonce, Payload { msg: &ct_and_tag, aad })
            .map_err(|e| format!("decrypt_payload error: {e}"))
    }
}

impl Default for CryptoProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::CryptoProvider;

    #[test]
    fn strict_mode_fails_without_backend() {
        let mut cp = CryptoProvider::new();
        cp.set_kem_mode("ml-kem-strict");
        cp.set_ml_kem_available(false);
        assert!(cp.enforce_kem_policy().is_err());
    }

    #[test]
    fn strict_mode_passes_with_backend() {
        let mut cp = CryptoProvider::new();
        cp.set_kem_mode("ml-kem-strict");
        cp.set_ml_kem_available(true);
        cp.set_ml_dsa_available(true);
        assert!(cp.enforce_kem_policy().is_ok());
    }
}
