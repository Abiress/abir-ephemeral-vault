# Threat Model

## Objective

Protect financial payload confidentiality after breach by enforcing short-lived decryptability and irreversible key burn semantics.

## Assets

- Financial payload plaintext
- Wrapped DEKs and associated metadata
- Access tokens and token hashes
- Audit chain and incident records

## Adversaries

- External attacker with stolen database snapshots
- Insider with delayed credential access
- Runtime attacker attempting brute force or replay

## Primary Threats

1. Harvest now, decrypt later against persisted ciphertext.
2. Token replay and unauthorized payload consumption.
3. Delayed decryption after key compromise.
4. Tampering with audit records and burn states.

## Security Controls

- AES-256-GCM envelope encryption per payload.
- Mandatory ML-KEM-1024 + X25519 hybrid key wrapping.
- Mandatory ML-DSA-87 signature verification on wrapped key material.
- One-time read, TTL expiry sweep, and incident burn pathways.
- Hash-chain audit log verification and optional WORM mirroring.

## Trust Boundaries

- Client -> vault API boundary
- Vault logic -> storage boundary
- Runtime process -> host operating system boundary

## Residual Risks

- Fully compromised host can still read authorized plaintext at consume time.
- Managed-runtime zeroization is best-effort, not formal memory proof.
- External compliance certifications require separate audited programs.
