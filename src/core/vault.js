const crypto = require("node:crypto");
const { VaultError, ErrorCode } = require("./errors");

class EphemeralVault {
  constructor({
    store,
    cryptoProvider,
    now = () => Date.now(),
    allowedClockSkewMs = 0,
    burnFailureInjector = null,
    geofenceValidator = null,
    attackDetector = null,
    deadmanTimeoutMs = 60_000
  }) {
    this.store = store;
    this.cryptoProvider = cryptoProvider;
    this.now = now;
    this.allowedClockSkewMs = allowedClockSkewMs;
    this.burnFailureInjector = burnFailureInjector;
    this.geofenceValidator = geofenceValidator;
    this.attackDetector = attackDetector;
    this.deadmanTimeoutMs = deadmanTimeoutMs;
    this.activeConsumes = new Set();
    this.killSwitch = false;
    this.pendingBurnRetries = new Map();
    this.lastHeartbeat = this.now();
  }

  heartbeat() {
    this.lastHeartbeat = this.now();
    this.audit("system", "heartbeat", { timestamp: this.lastHeartbeat });
  }

  checkDeadmanSync(timeoutMs = this.deadmanTimeoutMs) {
    const ageMs = this.now() - this.lastHeartbeat;
    if (ageMs <= timeoutMs) {
      return false;
    }

    this.burnAllForIncident("deadman-sync-timeout");
    this.audit("system", "deadman-purge", { ageMs, timeoutMs });
    return true;
  }

  createPayload({ tenantId, plaintext, ttlSeconds = 60, oneTimeRead = true }) {
    const payloadId = crypto.randomUUID();
    const accessToken = crypto.randomBytes(32).toString("hex");
    const createdAt = this.now();
    const expiresAt = createdAt + ttlSeconds * 1000;

    const dek = this.cryptoProvider.createDEK();
    const wrappedDEK = this.cryptoProvider.wrapDEK(dek);
    const aad = `${tenantId}:${payloadId}:${expiresAt}`;
    const encrypted = this.cryptoProvider.encryptPayload(plaintext, dek, aad);

    dek.fill(0);

    const record = {
      payloadId,
      tenantId,
      state: "sealed",
      createdAt,
      expiresAt,
      consumedAt: null,
      burnedAt: null,
      oneTimeRead,
      tokenHash: this.hashToken(accessToken),
      wrappedDEK,
      encrypted,
      kemMetadata: wrappedDEK.metadata,
      tombstone: null
    };

    this.store.create(record);
    this.audit(payloadId, "created", { tenantId, expiresAt, oneTimeRead });

    return {
      payloadId,
      accessToken,
      expiresAt,
      kemMetadata: wrappedDEK.metadata
    };
  }

  consumePayload({ payloadId, accessToken, location = null }) {
    if (this.killSwitch) {
      throw new VaultError(ErrorCode.KILL_SWITCH_ACTIVE, "Global kill switch is active");
    }

    if (this.activeConsumes.has(payloadId)) {
      throw new VaultError(ErrorCode.ALREADY_CONSUMED, "Payload is currently being consumed");
    }

    this.activeConsumes.add(payloadId);

    try {
      const record = this.mustGet(payloadId);

      if (this.attackDetector && this.attackDetector(payloadId)) {
        this.burnAllForIncident("pressure-triggered-burn");
        throw new VaultError(ErrorCode.TAMPER_DETECTED, "Integrity monitor triggered pressure burn");
      }

      if (this.geofenceValidator && !this.geofenceValidator(location)) {
        this.burnPayload(payloadId, "geofence-violation");
        throw new VaultError(ErrorCode.REVOKED, "Payload access denied by geofence policy");
      }

      this.assertReadable(record, accessToken);

      const aad = `${record.tenantId}:${record.payloadId}:${record.expiresAt}`;
      const dek = this.cryptoProvider.unwrapDEK(record.wrappedDEK);
      const plaintext = this.cryptoProvider.decryptPayload(record.encrypted, dek, aad);
      dek.fill(0);

      this.store.update(payloadId, (current) => {
        current.state = current.oneTimeRead ? "consumed" : "sealed";
        current.consumedAt = this.now();
        return current;
      });

      this.audit(payloadId, "consumed", { consumedAt: this.now() });

      if (record.oneTimeRead) {
        this.burnPayload(payloadId, "one-time-consume");
      }

      return {
        payloadId,
        plaintext
      };
    } finally {
      this.activeConsumes.delete(payloadId);
    }
  }

  revokePayload(payloadId, reason = "manual-revoke") {
    const record = this.mustGet(payloadId);
    if (["burned", "expired", "revoked"].includes(record.state)) {
      return record;
    }

    const updated = this.store.update(payloadId, (current) => {
      current.state = "revoked";
      current.tombstone = {
        reason,
        revokedAt: this.now()
      };
      return current;
    });

    this.audit(payloadId, "revoked", { reason });
    return updated;
  }

  burnPayload(payloadId, reason = "manual-burn") {
    const record = this.mustGet(payloadId);
    if (record.state === "burned" || record.state === "expired") {
      return record;
    }

    this.store.update(payloadId, (current) => {
      current.state = "burn_pending";
      current.tombstone = {
        reason,
        burnPendingAt: this.now()
      };
      return current;
    });

    let updated;
    try {
      updated = this.finalizeBurn(payloadId, reason);
      this.pendingBurnRetries.delete(payloadId);
    } catch (error) {
      const retry = this.pendingBurnRetries.get(payloadId) || { attempts: 0 };
      retry.attempts += 1;
      retry.reason = reason;
      retry.lastError = error.message;
      retry.nextAttemptAt = this.now();
      this.pendingBurnRetries.set(payloadId, retry);
      this.audit(payloadId, "burn-retry-queued", { reason, attempts: retry.attempts, error: error.message });

      return this.mustGet(payloadId);
    }

    this.audit(payloadId, "burned", { reason, burnedAt: updated.burnedAt });
    return updated;
  }

  processBurnRetries(maxItems = 100) {
    let processed = 0;
    let successful = 0;

    for (const [payloadId, retry] of this.pendingBurnRetries.entries()) {
      if (processed >= maxItems) {
        break;
      }

      processed += 1;

      try {
        this.finalizeBurn(payloadId, retry.reason || "burn-retry");
        this.pendingBurnRetries.delete(payloadId);
        successful += 1;
        this.audit(payloadId, "burn-retry-succeeded", { attempts: retry.attempts });
      } catch (error) {
        retry.attempts += 1;
        retry.lastError = error.message;
        retry.nextAttemptAt = this.now();
        this.pendingBurnRetries.set(payloadId, retry);
        this.audit(payloadId, "burn-retry-failed", { attempts: retry.attempts, error: error.message });
      }
    }

    return {
      processed,
      successful,
      pending: this.pendingBurnRetries.size
    };
  }

  getPendingBurnRetries() {
    return Array.from(this.pendingBurnRetries.entries()).map(([payloadId, retry]) => ({
      payloadId,
      ...retry
    }));
  }

  runExpirySweep() {
    let expiredCount = 0;
    const current = this.now();

    for (const record of this.store.list()) {
      if (record.state === "sealed" && record.expiresAt <= current) {
        this.store.update(record.payloadId, (currentRecord) => {
          currentRecord.state = "expired";
          currentRecord.burnedAt = current;
          currentRecord.wrappedDEK = this.cryptoProvider.burnWrappedKey(currentRecord.wrappedDEK);
          currentRecord.encrypted = {
            iv: null,
            ciphertext: null,
            tag: null
          };
          currentRecord.tokenHash = null;
          currentRecord.tombstone = {
            reason: "ttl-expired",
            burnedAt: current
          };
          return currentRecord;
        });

        this.audit(record.payloadId, "expired", { expiredAt: current });
        expiredCount += 1;
      }
    }

    return { expiredCount };
  }

  burnAllForIncident(reason = "incident-response") {
    this.killSwitch = true;
    let burnedCount = 0;

    for (const record of this.store.list()) {
      if (!["burned", "expired"].includes(record.state)) {
        this.burnPayload(record.payloadId, reason);
        burnedCount += 1;
      }
    }

    this.audit("system", "kill-switch", { reason, burnedCount });
    return { burnedCount, killSwitch: this.killSwitch };
  }

  getAuditTrail(payloadId) {
    return this.store.getAudit(payloadId);
  }

  finalizeBurn(payloadId, reason) {
    const existing = this.mustGet(payloadId);
    if (existing.state === "burned") {
      return existing;
    }

    const retryEntry = this.pendingBurnRetries.get(payloadId);
    const attempt = retryEntry ? retryEntry.attempts : 1;
    if (this.burnFailureInjector && this.burnFailureInjector(payloadId, reason, attempt)) {
      throw new Error("Injected burn finalize failure");
    }

    return this.store.update(payloadId, (current) => {
      current.state = "burned";
      current.burnedAt = this.now();
      current.wrappedDEK = this.cryptoProvider.burnWrappedKey(current.wrappedDEK);
      current.encrypted = {
        iv: null,
        ciphertext: null,
        tag: null
      };
      current.tokenHash = null;
      current.tombstone = {
        reason,
        burnedAt: current.burnedAt
      };
      return current;
    });
  }

  hashToken(token) {
    return crypto.createHash("sha256").update(token, "utf8").digest();
  }

  tokenMatches(token, tokenHash) {
    if (!tokenHash) {
      return false;
    }

    const candidate = this.hashToken(token);
    if (candidate.length !== tokenHash.length) {
      return false;
    }

    return crypto.timingSafeEqual(candidate, tokenHash);
  }

  assertReadable(record, accessToken) {
    if (record.state === "burned" || record.state === "burn_pending") {
      throw new VaultError(ErrorCode.BURNED, "Payload has been burned");
    }

    if (record.state === "revoked") {
      throw new VaultError(ErrorCode.REVOKED, "Payload has been revoked");
    }

    if (record.state === "expired" || record.expiresAt + this.allowedClockSkewMs <= this.now()) {
      throw new VaultError(ErrorCode.EXPIRED, "Payload has expired");
    }

    if (record.state === "consumed" && record.oneTimeRead) {
      throw new VaultError(ErrorCode.ALREADY_CONSUMED, "Payload has already been consumed");
    }

    if (!this.tokenMatches(accessToken, record.tokenHash)) {
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid access token");
    }
  }

  mustGet(payloadId) {
    const record = this.store.get(payloadId);
    if (!record) {
      throw new VaultError(ErrorCode.NOT_FOUND, `Payload ${payloadId} not found`);
    }
    return record;
  }

  audit(payloadId, action, details) {
    this.store.appendAudit({
      payloadId,
      action,
      details,
      timestamp: this.now()
    });
  }
}

module.exports = {
  EphemeralVault
};
