class AbirGuardEphemeralAdapter {
  constructor(vault) {
    this.vault = vault;
    this.fortressVersion = "1.0";
  }

  sealFinancialData({ tenantId, financialJson, ttlSeconds = 300, oneTimeRead = true }) {
    const envelope = {
      mode: "fortress-pattern",
      fortressVersion: this.fortressVersion,
      issuedAt: Date.now(),
      outerPolicy: {
        ttlSeconds,
        oneTimeRead
      },
      inner: financialJson
    };

    return this.vault.createPayload({
      tenantId,
      plaintext: JSON.stringify(envelope),
      ttlSeconds,
      oneTimeRead
    });
  }

  consumeFinancialData({ payloadId, accessToken }) {
    const result = this.vault.consumePayload({ payloadId, accessToken });
    const payload = JSON.parse(result.plaintext);
    return {
      payloadId: result.payloadId,
      financialJson: payload.inner,
      fortress: this.verifyFortressPayload(payload)
    };
  }

  triggerIncidentBurn(reason = "abir-guard-incident") {
    return this.vault.burnAllForIncident(reason);
  }

  verifyFortressPayload(payload) {
    if (!payload || payload.mode !== "fortress-pattern") {
      return false;
    }

    return Boolean(
      payload.fortressVersion &&
      payload.outerPolicy &&
      Object.prototype.hasOwnProperty.call(payload.outerPolicy, "ttlSeconds") &&
      Object.prototype.hasOwnProperty.call(payload.outerPolicy, "oneTimeRead") &&
      Object.prototype.hasOwnProperty.call(payload, "inner")
    );
  }
}

module.exports = {
  AbirGuardEphemeralAdapter
};
