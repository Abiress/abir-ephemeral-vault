const { EphemeralVault } = require("./core/vault");
const { InMemoryVaultStore } = require("./core/store");
const { QuantumReadyCryptoProvider } = require("./crypto/crypto-provider");
const { AbirGuardEphemeralAdapter } = require("./integration/abir-guard-adapter");

function createDefaultVault() {
  const store = new InMemoryVaultStore();
  const cryptoProvider = new QuantumReadyCryptoProvider();
  return new EphemeralVault({ store, cryptoProvider });
}

if (require.main === module) {
  const vault = createDefaultVault();
  const payload = vault.createPayload({
    tenantId: "demo-tenant",
    plaintext: JSON.stringify({ account: "****1234", amount: 99.5 }),
    ttlSeconds: 60,
    oneTimeRead: true
  });

  const consumed = vault.consumePayload({
    payloadId: payload.payloadId,
    accessToken: payload.accessToken
  });

  console.log("Consumed payload:", consumed);
}

module.exports = {
  EphemeralVault,
  InMemoryVaultStore,
  QuantumReadyCryptoProvider,
  AbirGuardEphemeralAdapter,
  createDefaultVault
};
