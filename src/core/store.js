const crypto = require("node:crypto");

class InMemoryVaultStore {
  constructor() {
    this.payloads = new Map();
    this.audit = [];
  }

  create(record) {
    this.payloads.set(record.payloadId, record);
    return record;
  }

  get(payloadId) {
    return this.payloads.get(payloadId) || null;
  }

  update(payloadId, updater) {
    const existing = this.get(payloadId);
    if (!existing) {
      return null;
    }
    const updated = updater({ ...existing });
    this.payloads.set(payloadId, updated);
    return updated;
  }

  updateWhere(payloadId, predicate, updater) {
    const existing = this.get(payloadId);
    if (!existing || !predicate(existing)) {
      return null;
    }

    const updated = updater({ ...existing });
    this.payloads.set(payloadId, updated);
    return updated;
  }

  list() {
    return Array.from(this.payloads.values());
  }

  appendAudit(event) {
    const hash = crypto
      .createHash("sha256")
      .update(JSON.stringify(event))
      .digest("hex");

    const auditEvent = {
      ...event,
      hash
    };

    this.audit.push(auditEvent);
    return auditEvent;
  }

  getAudit(payloadId) {
    return this.audit.filter((event) => event.payloadId === payloadId);
  }
}

module.exports = {
  InMemoryVaultStore
};
