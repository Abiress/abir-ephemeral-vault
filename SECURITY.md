# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| 0.1.x | Yes | Initial public baseline |

Security fixes are delivered on the main branch during pre-1.0 development.

## Reporting a Vulnerability

Do not open public issues for vulnerabilities.

1. Email: security@abir-guard.local
2. Include: affected version/commit, impact, attack path, and reproduction details.
3. Include whether exploitation requires local, adjacent, or remote access.

Target acknowledgment time: 48 hours.

## Coordinated Disclosure Process

1. Intake and initial triage.
2. Severity assessment and exploitability review.
3. Patch development and validation.
4. Release preparation with advisories.
5. Coordinated public disclosure.

## Security Goals

abir-ephemeral-vault aims to reduce post-breach decryptability for sensitive financial payloads through:

- Time-based payload expiration.
- One-time payload consumption semantics.
- Key burn and tombstone transitions.
- Incident kill switch for emergency containment.

## Cryptographic and Operational Notes

- Native ML-KEM-1024 and ML-DSA-87 backends are implemented and mandatory in all language tracks.
- Wrapped DEKs are ML-DSA signed and verified before unwrap.
- In-memory key zeroization is best effort in managed runtimes.

## Automated Security Gates

The repository includes automated hardening and audit commands:

- `npm run security:audit` (dependency vulnerability scan + lockfile audit)
- `npm run deterministic:verify` (deterministic release manifest validation)
- `npm run perf:soak` (soak benchmark for create/consume/burn paths)

Current audit policy exception:

- `RUSTSEC-2024-0436` (`paste` crate unmaintained) is temporarily allowlisted in `audit.toml` because it is pulled transitively by `pqcrypto-mldsa`. This exception must be removed when upstream migrates.

## Out of Scope

This project does not guarantee protection against:

- Fully compromised hosts.
- Physical attacks against active endpoints.
- Plaintext leakage after valid decryption by authorized workloads.

## Recommended Operator Controls

1. Run within hardened environments.
2. Protect token delivery paths.
3. Monitor burn, revoke, and consume audit anomalies.
4. Use strict retention defaults for high-risk tenant classes.

## Incident Handling

For incident workflow details, see [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md).
