type CryptoErrorCode =
|"crypto-file-damaged"
|"crypto-file-not-encrypted"
|"crypto-file-unsupported"
|"crypto-key-missing"
|"crypto-keys-invalid"
|"crypto-keys-missing"
|"crypto-kind-mismatch"
|"crypto-password-required"
|"crypto-password-too-short"
|"crypto-password-wrong"
|"crypto-token-invalid";

class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "CryptoError";
    this.code = code;
  }
}

function isCryptoError(error: unknown): error is CryptoError {
  return error instanceof CryptoError;
}

export { CryptoError, isCryptoError };
export type { CryptoErrorCode };
