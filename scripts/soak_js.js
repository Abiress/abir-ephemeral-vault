const { performance } = require("node:perf_hooks");

const { EphemeralVault } = require("../src/core/vault");
const { InMemoryVaultStore } = require("../src/core/store");
const { QuantumReadyCryptoProvider } = require("../src/crypto/crypto-provider");

function runSoak(iterations) {
  const nowRef = { value: Date.now() };
  const vault = new EphemeralVault({
    store: new InMemoryVaultStore(),
    cryptoProvider: new QuantumReadyCryptoProvider(),
    now: () => nowRef.value
  });

  const createStart = performance.now();
  const created = [];
  for (let i = 0; i < iterations; i += 1) {
    created.push(
      vault.createPayload({
        tenantId: "tenant-soak",
        plaintext: `payload-${i}`,
        ttlSeconds: 300,
        oneTimeRead: true
      })
    );
  }
  const createMs = performance.now() - createStart;

  const consumeStart = performance.now();
  for (const item of created) {
    vault.consumePayload({ payloadId: item.payloadId, accessToken: item.accessToken });
  }
  const consumeMs = performance.now() - consumeStart;

  const burnStart = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    vault.createPayload({
      tenantId: "tenant-soak-burn",
      plaintext: `burn-${i}`,
      ttlSeconds: 300,
      oneTimeRead: false
    });
  }
  const burnResult = vault.burnAllForIncident("soak-burn");
  const burnMs = performance.now() - burnStart;

  return {
    language: "javascript",
    iterations,
    create_ms_total: Number(createMs.toFixed(3)),
    consume_ms_total: Number(consumeMs.toFixed(3)),
    burn_ms_total: Number(burnMs.toFixed(3)),
    burned_count: burnResult.burnedCount
  };
}

const iterations = Number(process.argv[2] || "1000");
const out = runSoak(iterations);
console.log(JSON.stringify(out));
