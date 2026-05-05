# Incident Response

## Trigger Conditions

- Suspected credential compromise
- Suspicious consume patterns or geofence violations
- Detected tamper or brute-force pressure events

## Immediate Actions

1. Activate kill switch if not already active.
2. Execute tenant or global burn path:

```python
vault.burn_all_for_incident("incident-response")
```

3. Preserve audit artifacts and release manifest files for forensics.

## Investigation Checklist

1. Confirm affected payload IDs and tenant scope.
2. Verify audit-chain integrity.
3. Validate burn/tombstone transitions completed.
4. Rotate external credentials and API tokens.

## Recovery

1. Validate service integrity and key lifecycle checks.
2. Re-enable write operations only after containment.
3. Publish incident summary and follow-up controls.
