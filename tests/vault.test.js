const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const { EphemeralVault } = require("../src/core/vault");
const { InMemoryVaultStore } = require("../src/core/store");
const { QuantumReadyCryptoProvider } = require("../src/crypto/crypto-provider");
const { AbirGuardEphemeralAdapter } = require("../src/integration/abir-guard-adapter");
const { VaultError, ErrorCode } = require("../src/core/errors");

function createVault(nowRef) {
  return new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value
  });
}

test("one-time payload can be consumed only once", () => {
  const nowRef = { value: 1000 };
  const vault = createVault(nowRef);

  const created = vault.createPayload({
    tenantId: "tenant-1",
    plaintext: "secret",
    ttlSeconds: 60,
    oneTimeRead: true
  });

  const first = vault.consumePayload({
    payloadId: created.payloadId,
    accessToken: created.accessToken
  });

  assert.equal(first.plaintext, "secret");

  assert.throws(() => {
    vault.consumePayload({
      payloadId: created.payloadId,
      accessToken: created.accessToken
    });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.BURNED);
});

test("expired payload is denied and sweep burns it", () => {
  const nowRef = { value: 1000 };
  const vault = createVault(nowRef);

  const created = vault.createPayload({
    tenantId: "tenant-2",
    plaintext: "soon-expired",
    ttlSeconds: 1,
    oneTimeRead: true
  });

  nowRef.value += 2000;

  assert.throws(() => {
    vault.consumePayload({
      payloadId: created.payloadId,
      accessToken: created.accessToken
    });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.EXPIRED);

  const sweep = vault.runExpirySweep();
  assert.equal(sweep.expiredCount, 1);
});

test("invalid token cannot consume payload", () => {
  const nowRef = { value: 1000 };
  const vault = createVault(nowRef);

  const created = vault.createPayload({
    tenantId: "tenant-3",
    plaintext: "token-protected",
    ttlSeconds: 60,
    oneTimeRead: true
  });

  assert.throws(() => {
    vault.consumePayload({
      payloadId: created.payloadId,
      accessToken: `${created.accessToken}bad`
    });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.INVALID_TOKEN);
});

test("kill switch burns all sealed payloads", () => {
  const nowRef = { value: 1000 };
  const vault = createVault(nowRef);

  vault.createPayload({ tenantId: "tenant-4", plaintext: "a", ttlSeconds: 60, oneTimeRead: true });
  vault.createPayload({ tenantId: "tenant-4", plaintext: "b", ttlSeconds: 60, oneTimeRead: true });

  const result = vault.burnAllForIncident("security-incident");

  assert.equal(result.killSwitch, true);
  assert.equal(result.burnedCount, 2);
});

test("strict ML-KEM mode rejects create when PQ backend is unavailable", () => {
  assert.throws(() => {
    new QuantumReadyCryptoProvider({ kemMode: "ml-kem-strict", forceDisablePQC: true });
  }, /Native ML-KEM and ML-DSA backends are required/);
});

test("strict ML-KEM mode allows create when backend is available", () => {
  const nowRef = { value: 1000 };
  const provider = new QuantumReadyCryptoProvider({ kemMode: "ml-kem-strict" });

  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: provider,
    now: () => nowRef.value
  });

  const created = vault.createPayload({
    tenantId: "tenant-pq-ok",
    plaintext: "strict-mode-ok",
    ttlSeconds: 30,
    oneTimeRead: true
  });

  assert.equal(typeof created.payloadId, "string");
});

test("hybrid classical+quantum wrapping roundtrip works", () => {
  const provider = new QuantumReadyCryptoProvider();
  const dek = provider.createDEK();
  const wrapped = provider.wrapDEK(dek);
  const unwrapped = provider.unwrapDEK(wrapped);
  assert.deepEqual(unwrapped, dek);
});

test("burn retry queue recovers from transient finalize failure", () => {
  const nowRef = { value: 1000 };
  const failedOnce = new Set();
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value,
    burnFailureInjector: (payloadId) => {
      if (!failedOnce.has(payloadId)) {
        failedOnce.add(payloadId);
        return true;
      }
      return false;
    }
  });

  const created = vault.createPayload({
    tenantId: "tenant-burn",
    plaintext: "retry-burn",
    ttlSeconds: 60,
    oneTimeRead: false
  });

  const pending = vault.burnPayload(created.payloadId, "test-burn");
  assert.equal(pending.state, "burn_pending");
  assert.equal(vault.getPendingBurnRetries().length, 1);

  const result = vault.processBurnRetries();
  assert.equal(result.successful, 1);
  assert.equal(result.pending, 0);

  const finalRecord = vault.mustGet(created.payloadId);
  assert.equal(finalRecord.state, "burned");
});

test("allowed clock skew permits consume inside skew window", () => {
  const nowRef = { value: 1000 };
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value,
    allowedClockSkewMs: 500
  });

  const created = vault.createPayload({
    tenantId: "tenant-skew",
    plaintext: "clock-skew",
    ttlSeconds: 1,
    oneTimeRead: false
  });

  nowRef.value += 1200;
  const consumeWithinSkew = vault.consumePayload({
    payloadId: created.payloadId,
    accessToken: created.accessToken
  });
  assert.equal(consumeWithinSkew.plaintext, "clock-skew");

  nowRef.value += 400;
  assert.throws(() => {
    vault.consumePayload({
      payloadId: created.payloadId,
      accessToken: created.accessToken
    });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.EXPIRED);
});

test("dead-man sync triggers incident burn and kill switch", () => {
  const nowRef = { value: 1000 };
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value,
    deadmanTimeoutMs: 500
  });

  const created = vault.createPayload({ tenantId: "tenant-dm", plaintext: "dm", ttlSeconds: 60, oneTimeRead: true });
  nowRef.value += 1000;

  const triggered = vault.checkDeadmanSync();
  assert.equal(triggered, true);

  assert.throws(() => {
    vault.consumePayload({ payloadId: created.payloadId, accessToken: created.accessToken });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.KILL_SWITCH_ACTIVE);
});

test("geofence policy blocks access and burns payload", () => {
  const nowRef = { value: 1000 };
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value,
    geofenceValidator: (location) => location === "BANK-HQ"
  });

  const created = vault.createPayload({ tenantId: "tenant-gf", plaintext: "gf", ttlSeconds: 60, oneTimeRead: false });

  assert.throws(() => {
    vault.consumePayload({ payloadId: created.payloadId, accessToken: created.accessToken, location: "OUTSIDE" });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.REVOKED);
});

test("pressure-triggered burn detects attack and halts operations", () => {
  const nowRef = { value: 1000 };
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value,
    attackDetector: () => true
  });

  const created = vault.createPayload({ tenantId: "tenant-pr", plaintext: "pr", ttlSeconds: 60, oneTimeRead: false });

  assert.throws(() => {
    vault.consumePayload({ payloadId: created.payloadId, accessToken: created.accessToken });
  }, (err) => err instanceof VaultError && err.code === ErrorCode.TAMPER_DETECTED);
});

test("fortress adapter wraps and verifies payload contract", () => {
  const nowRef = { value: 1000 };
  const vault = createVault(nowRef);
  const adapter = new AbirGuardEphemeralAdapter(vault);

  const created = adapter.sealFinancialData({
    tenantId: "tenant-fortress",
    financialJson: { account: "1234", amount: 500 },
    ttlSeconds: 60,
    oneTimeRead: true
  });

  const consumed = adapter.consumeFinancialData({
    payloadId: created.payloadId,
    accessToken: created.accessToken
  });

  assert.equal(consumed.financialJson.account, "1234");
  assert.equal(consumed.fortress, true);
});

test("fortress conformance vectors", () => {
  const fixturePath = path.resolve(__dirname, "../conformance/fixtures/fortress_vectors.json");
  const vectors = JSON.parse(fs.readFileSync(fixturePath, "utf8")).vectors;

  for (const vector of vectors) {
    const nowRef = { value: 1000 };
    const vault = createVault(nowRef);
    const adapter = new AbirGuardEphemeralAdapter(vault);

    const sealed = adapter.sealFinancialData({
      tenantId: vector.tenant_id,
      financialJson: vector.payload,
      ttlSeconds: vector.ttl_seconds,
      oneTimeRead: vector.one_time_read
    });

    const out = adapter.consumeFinancialData({
      payloadId: sealed.payloadId,
      accessToken: sealed.accessToken
    });

    assert.deepEqual(out.financialJson, vector.payload);
    assert.equal(out.fortress, true);
  }
});
