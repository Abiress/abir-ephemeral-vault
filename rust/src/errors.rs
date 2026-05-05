//! Phase 3+4 error types

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCode {
    NotFound,
    Expired,
    Burned,
    Revoked,
    AlreadyConsumed,
    InvalidToken,
    KemPolicyViolation,
    KillSwitchActive,
    TamperDetected,
    CryptoError,
}

#[derive(Debug, Clone)]
pub struct VaultError {
    pub code: ErrorCode,
    pub message: String,
}

impl VaultError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultError({:?}): {}", self.code, self.message)
    }
}

impl std::error::Error for VaultError {}
