class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

const ErrorCode = {
  NOT_FOUND: "NOT_FOUND",
  INVALID_TOKEN: "INVALID_TOKEN",
  EXPIRED: "EXPIRED",
  ALREADY_CONSUMED: "ALREADY_CONSUMED",
  BURNED: "BURNED",
  REVOKED: "REVOKED",
  KILL_SWITCH_ACTIVE: "KILL_SWITCH_ACTIVE",
  TAMPER_DETECTED: "TAMPER_DETECTED"
};

module.exports = {
  VaultError,
  ErrorCode
};
