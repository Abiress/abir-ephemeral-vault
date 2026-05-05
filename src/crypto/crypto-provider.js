const crypto = require("node:crypto");
const { ml_kem1024 } = require("@noble/post-quantum/ml-kem.js");
const { ml_dsa87 } = require("@noble/post-quantum/ml-dsa.js");

class QuantumReadyCryptoProvider {
  constructor({ kemMode = "hybrid-ready", allowPlaceholderFallback = false, forceDisablePQC = false } = {}) {
    this.masterWrappingKey = crypto.randomBytes(32);
    this.kemMode = kemMode;
    this.allowPlaceholderFallback = allowPlaceholderFallback;
    this.forceDisablePQC = forceDisablePQC;
    this.mlKemAvailable = !forceDisablePQC;
    this.mlDsaAvailable = !forceDisablePQC;

    const staticPair = crypto.generateKeyPairSync("x25519");
    this.classicalPrivateKey = staticPair.privateKey;
    this.classicalPublicKey = staticPair.publicKey;

    this.pqPublicKey = null;
    this.pqSecretKey = null;
    this.mlDsaPublicKey = null;
    this.mlDsaSecretKey = null;

    if (!forceDisablePQC) {
      const kemKeys = ml_kem1024.keygen();
      this.pqPublicKey = Buffer.from(kemKeys.publicKey);
      this.pqSecretKey = Buffer.from(kemKeys.secretKey);

      const dsaKeys = ml_dsa87.keygen();
      this.mlDsaPublicKey = Buffer.from(dsaKeys.publicKey);
      this.mlDsaSecretKey = Buffer.from(dsaKeys.secretKey);
    }

    if (!this.mlKemAvailable || !this.mlDsaAvailable) {
      throw new Error("Native ML-KEM and ML-DSA backends are required for provider initialization");
    }
  }

  // Architecture-ready hook for future ML-KEM provider swap.
  getKEMMetadata() {
    const activeKEM = this.mlKemAvailable ? "ml-kem" : "unavailable";

    return {
      mode: this.kemMode,
      activeKEM,
      pqcProvider: this.mlKemAvailable && this.mlDsaAvailable ? "native-ml-kem-ml-dsa" : "unavailable",
      fallbackAllowed: this.allowPlaceholderFallback
    };
  }

  enforceKEMPolicy() {
    if (!this.mlKemAvailable) {
      throw new Error("ML-KEM backend is mandatory but unavailable");
    }

    if (!this.mlDsaAvailable) {
      throw new Error("ML-DSA backend is mandatory but unavailable");
    }

    if (!this.allowPlaceholderFallback && !this.mlKemAvailable) {
      throw new Error("Placeholder KEM fallback is disabled but ML-KEM backend is unavailable");
    }
  }

  createDEK() {
    return crypto.randomBytes(32);
  }

  deriveHybridWrappingKey(classicalShared, pqShared, context) {
    const hashAlgo = crypto.getHashes().includes("sha3-256") ? "sha3-256" : "sha256";
    const h = crypto.createHash(hashAlgo);
    h.update(Buffer.from("abir-ephemeral-vault-hybrid-wrap-v1", "utf8"));
    h.update(context);
    h.update(classicalShared);
    if (pqShared && pqShared.length > 0) {
      h.update(pqShared);
    }
    return h.digest();
  }

  hybridKexForWrap() {
    const eph = crypto.generateKeyPairSync("x25519");
    const classicalShared = crypto.diffieHellman({
      privateKey: eph.privateKey,
      publicKey: this.classicalPublicKey
    });
    const ephPubPem = Buffer.from(eph.publicKey.export({ type: "spki", format: "pem" }), "utf8");

    const encapsulated = ml_kem1024.encapsulate(this.pqPublicKey);
    const pqCiphertext = Buffer.from(encapsulated.cipherText);
    const pqShared = Buffer.from(encapsulated.sharedSecret);

    return {
      classicalShared,
      pqShared,
      ephemeralClassicalPub: ephPubPem,
      pqCiphertext
    };
  }

  hybridKexForUnwrap(wrapped) {
    const ephPubPem = Buffer.from(wrapped.ephemeralClassicalPub, "base64").toString("utf8");
    const ephPublicKey = crypto.createPublicKey(ephPubPem);
    const classicalShared = crypto.diffieHellman({
      privateKey: this.classicalPrivateKey,
      publicKey: ephPublicKey
    });

    const pqCiphertextRaw = wrapped.pqCiphertext ? Buffer.from(wrapped.pqCiphertext, "base64") : Buffer.alloc(0);
    if (pqCiphertextRaw.length === 0) {
      throw new Error("Wrapped payload is missing ML-KEM ciphertext");
    }

    const secret = ml_kem1024.decapsulate(pqCiphertextRaw, this.pqSecretKey);
    const pqShared = Buffer.from(secret);

    return {
      classicalShared,
      pqShared,
      pqCiphertextRaw
    };
  }

  wrapDEK(dek) {
    this.enforceKEMPolicy();

    const { classicalShared, pqShared, ephemeralClassicalPub, pqCiphertext } = this.hybridKexForWrap();
    if (pqShared.length === 0) {
      throw new Error("ML-KEM shared secret is required for DEK wrapping");
    }

    const context = Buffer.concat([ephemeralClassicalPub, pqCiphertext]);
    const wrappingKey = this.deriveHybridWrappingKey(classicalShared, pqShared, context);

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", wrappingKey, iv);
    const encrypted = Buffer.concat([cipher.update(dek), cipher.final()]);
    const tag = cipher.getAuthTag();
    const binding = Buffer.concat([
      iv,
      encrypted,
      tag,
      ephemeralClassicalPub,
      pqCiphertext,
      Buffer.from(this.kemMode, "utf8")
    ]);
    const signature = Buffer.from(ml_dsa87.sign(binding, this.mlDsaSecretKey));

    return {
      iv: iv.toString("base64"),
      encryptedDEK: encrypted.toString("base64"),
      tag: tag.toString("base64"),
      ephemeralClassicalPub: ephemeralClassicalPub.toString("base64"),
      pqCiphertext: pqCiphertext.toString("base64"),
      pqSignature: signature.toString("base64"),
      mlDsaPublicKey: this.mlDsaPublicKey.toString("base64"),
      metadata: this.getKEMMetadata()
    };
  }

  unwrapDEK(wrapped) {
    if (!wrapped.ephemeralClassicalPub) {
      throw new Error("Wrapped DEK missing classical ephemeral key");
    }

    const { classicalShared, pqShared, pqCiphertextRaw } = this.hybridKexForUnwrap(wrapped);
    if (pqShared.length === 0) {
      throw new Error("ML-KEM shared secret is required for DEK unwrapping");
    }

    const context = Buffer.concat([
      Buffer.from(wrapped.ephemeralClassicalPub, "base64"),
      pqCiphertextRaw
    ]);
    const wrappingKey = this.deriveHybridWrappingKey(classicalShared, pqShared, context);

    const iv = Buffer.from(wrapped.iv, "base64");
    const encrypted = Buffer.from(wrapped.encryptedDEK, "base64");
    const tag = Buffer.from(wrapped.tag, "base64");
    const sig = Buffer.from(wrapped.pqSignature || "", "base64");
    const sigPk = Buffer.from(wrapped.mlDsaPublicKey || "", "base64");
    const binding = Buffer.concat([
      iv,
      encrypted,
      tag,
      Buffer.from(wrapped.ephemeralClassicalPub, "base64"),
      pqCiphertextRaw,
      Buffer.from(this.kemMode, "utf8")
    ]);
    if (!ml_dsa87.verify(sig, binding, sigPk)) {
      throw new Error("ML-DSA signature verification failed for wrapped DEK");
    }

    const decipher = crypto.createDecipheriv("aes-256-gcm", wrappingKey, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]);
  }

  encryptPayload(plaintext, dek, aad = "") {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv);

    if (aad) {
      cipher.setAAD(Buffer.from(aad));
    }

    const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      iv: iv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      tag: tag.toString("base64")
    };
  }

  decryptPayload(encrypted, dek, aad = "") {
    const iv = Buffer.from(encrypted.iv, "base64");
    const ciphertext = Buffer.from(encrypted.ciphertext, "base64");
    const tag = Buffer.from(encrypted.tag, "base64");

    const decipher = crypto.createDecipheriv("aes-256-gcm", dek, iv);
    if (aad) {
      decipher.setAAD(Buffer.from(aad));
    }
    decipher.setAuthTag(tag);

    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString("utf8");
  }

  burnWrappedKey(wrapped) {
    if (!wrapped) {
      return null;
    }

    return {
      ...wrapped,
      iv: null,
      encryptedDEK: null,
      tag: null,
      ephemeralClassicalPub: null,
      pqCiphertext: null,
      pqSignature: null,
      mlDsaPublicKey: null,
      burnedAt: new Date().toISOString()
    };
  }
}

module.exports = {
  QuantumReadyCryptoProvider
};
