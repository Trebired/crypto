import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { toTrimmedString } from "@trebired/utils";
import { CryptoError } from "#8de5p229lbdk";
import { loadKeyRing } from "#qivivck5zudr";
import { ringKey, subkey } from "#ej3icxztokso";

type SecretCipher = {
  decrypt: (value: unknown) => string;
  encrypt: (value: unknown) => string;
};

type Sealer = {
  asCipher: (context?: string) => SecretCipher;
  isCurrent: (token: string) => boolean;
  open: (token: string, context: string) => string;
  purpose: string;
  reseal: (token: string, context: string) => string;
  seal: (plaintext: string, context: string) => string;
};

const PREFIX = "tbs1";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const TOKEN_PATTERN = /^tbs1\.([a-z0-9_-]{1,32})\.([A-Za-z0-9_-]+)$/u;
const PURPOSE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;

function additionalData(keyId: string, purpose: string, context: string): Buffer {
  return Buffer.from(`${PREFIX}|${keyId}|${purpose}|${context}`, "utf8");
}

function parseToken(token: string): { body: Buffer; keyId: string } {
  const match = TOKEN_PATTERN.exec(toTrimmedString(token));
  if (!match) throw new CryptoError("crypto-token-invalid", "not a tbs1 token");
  const body = Buffer.from(match[2], "base64url");
  if (body.length < IV_BYTES + TAG_BYTES) throw new CryptoError("crypto-token-invalid", "token is too short");
  return { body, keyId: match[1] };
}

function isSealed(value: unknown): boolean {
  return typeof value === "string" && TOKEN_PATTERN.test(value);
}

function sealWith(purpose: string, plaintext: string, context: string): string {
  const ring = loadKeyRing();
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", subkey(ringKey(ring, ring.activeId), purpose), iv);
  cipher.setAAD(additionalData(ring.activeId, purpose, context));
  const body = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  return `${PREFIX}.${ring.activeId}.${Buffer.concat([iv, body, cipher.getAuthTag()]).toString("base64url")}`;
}

function openWith(purpose: string, token: string, context: string): string {
  const { body, keyId } = parseToken(token);
  const key = subkey(ringKey(loadKeyRing(), keyId), purpose);
  const decipher = createDecipheriv("aes-256-gcm", key, body.subarray(0, IV_BYTES));
  decipher.setAAD(additionalData(keyId, purpose, context));
  decipher.setAuthTag(body.subarray(body.length - TAG_BYTES));
  try {
    return Buffer.concat([decipher.update(body.subarray(IV_BYTES, body.length - TAG_BYTES)), decipher.final()]).toString("utf8");
  } catch {
    throw new CryptoError("crypto-token-invalid", "the token is damaged or belongs to another purpose or context");
  }
}

function createCipherAdapter(sealer: Pick<Sealer, "open"|"seal">, context: string): SecretCipher {
  return {
    decrypt: (value) => {
      if (!isSealed(value)) return "";
      try {
        return sealer.open(value as string, context);
      } catch {
        return "";
      }
    },
    encrypt: (value) => {
      const text = value == null ? "" : String(value);
      return text ? sealer.seal(text, context) : "";
    },
  };
}

function createSealer(purpose: string): Sealer {
  if (!PURPOSE_PATTERN.test(purpose)) throw new Error(`crypto: invalid sealer purpose "${purpose}"`);
  const seal = (plaintext: string, context: string) => sealWith(purpose, plaintext, context);
  const open = (token: string, context: string) => openWith(purpose, token, context);
  const isCurrent = (token: string) => parseToken(token).keyId === loadKeyRing().activeId;
  const reseal = (token: string, context: string) => (isCurrent(token) ? token : seal(open(token, context), context));
  return {
    asCipher: (context = "") => createCipherAdapter({ open, seal }, context),
    isCurrent,
    open,
    purpose,
    reseal,
    seal,
  };
}

export { createSealer, isSealed };
export type { Sealer, SecretCipher };
