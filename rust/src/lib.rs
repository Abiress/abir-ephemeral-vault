//! abir-ephemeral-vault Rust core
//!
//! Phase 3: Cryptographic Core (Quantum-Ready)
//!   - AES-256-GCM envelope encryption
//!   - Per-payload DEK with wrap/unwrap/burn
//!   - KEM policy abstraction (ML-KEM drop-in ready)
//!
//! Phase 4: Ephemeral Controls
//!   - TTL-based cryptographic decay
//!   - One-time-read enforcement (state machine)
//!   - Auto-delete + key burn after consume / expiry
//!   - Expiry sweep
//!   - Kill switch
//!
//! Phase 5: abir-guard integration types

pub mod crypto;
pub mod errors;
pub mod store;
pub mod vault;
pub mod adapter;

pub use crypto::CryptoProvider;
pub use errors::{VaultError, ErrorCode};
pub use store::VaultStore;
pub use vault::EphemeralVault;
pub use adapter::{AbirGuardEphemeralAdapter, FortressEnvelope};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
