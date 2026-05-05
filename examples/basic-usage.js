const {
  EphemeralVault,
  InMemoryVaultStore,
  QuantumReadyCryptoProvider,
  AbirGuardEphemeralAdapter
} = require("../src/index");

const store = new InMemoryVaultStore();
const cryptoProvider = new QuantumReadyCryptoProvider();
const vault = new EphemeralVault({ store, cryptoProvider });
const adapter = new AbirGuardEphemeralAdapter(vault);

const sealed = adapter.sealFinancialData({
  tenantId: "tenant-a",
  financialJson: {
    accountId: "acct_4471",
    amount: 1450.2,
    currency: "USD"
  },
  ttlSeconds: 120
});

console.log("Sealed payload:", {
  payloadId: sealed.payloadId,
  expiresAt: sealed.expiresAt,
  kemMetadata: sealed.kemMetadata
});

const consumed = adapter.consumeFinancialData({
  payloadId: sealed.payloadId,
  accessToken: sealed.accessToken
});

console.log("Consumed financial payload:", consumed);
