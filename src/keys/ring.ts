import { hkdfSync, randomBytes } from "node:crypto";
import { CryptoError } from "#8de5p229lbdk";

type KeyRing = {
  activeId: string;
  keys: ReadonlyMap<string, Buffer>;
};

const KEY_BYTES = 32;
const KEY_ID_LENGTH = 8;
const KEY_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const KEY_ID_PATTERN = /^[a-z0-9_-]{1,32}$/u;
const SUBKEY_SALT = Buffer.from("trebired/crypto v1", "utf8");

const subkeyCache = new WeakMap<Buffer, Map<string, Buffer>>();

function generateKeyId(): string {
  return [...randomBytes(KEY_ID_LENGTH)].map((byte) => KEY_ID_ALPHABET[byte&31]).join("");
}

function generateKeyEntry(): string {
  return `${generateKeyId()}:${randomBytes(KEY_BYTES).toString("base64url")}`;
}

function parseKeyEntry(part: string): [string, Buffer] {
  const separator = part.indexOf(":");
  if (separator <= 0) throw new CryptoError("crypto-keys-invalid", "each key is <id>:<base64>");
  const id = part.slice(0, separator).trim();
  const key = Buffer.from(part.slice(separator + 1).trim(), "base64");
  if (!KEY_ID_PATTERN.test(id)) throw new CryptoError("crypto-keys-invalid", `bad key id ${id}`);
  if (key.length !== KEY_BYTES) throw new CryptoError("crypto-keys-invalid", `key ${id} is not 32 bytes`);
  return [id, key];
}

function parseKeyRing(spec: string): KeyRing {
  const keys = new Map<string, Buffer>();
  let activeId = "";
  for (const part of spec.split(",").map((item) => item.trim()).filter(Boolean)) {
    const [id, key] = parseKeyEntry(part);
    if (keys.has(id)) throw new CryptoError("crypto-keys-invalid", `key id ${id} is listed twice`);
    keys.set(id, key);
    if (!activeId) activeId = id;
  }
  if (!activeId) throw new CryptoError("crypto-keys-missing");
  return { activeId, keys };
}

function formatKeyRing(ring: KeyRing): string {
  const ordered = [ring.activeId, ...[...ring.keys.keys()].filter((id) => id !== ring.activeId)];
  return ordered.map((id) => `${id}:${(ring.keys.get(id) as Buffer).toString("base64url")}`).join(",");
}

function subkey(master: Buffer, purpose: string): Buffer {
  let perKey = subkeyCache.get(master);
  if (!perKey) {
    perKey = new Map();
    subkeyCache.set(master, perKey);
  }
  let derived = perKey.get(purpose);
  if (!derived) {
    derived = Buffer.from(hkdfSync("sha256", master, SUBKEY_SALT, Buffer.from(purpose, "utf8"), KEY_BYTES));
    perKey.set(purpose, derived);
  }
  return derived;
}

function ringKey(ring: KeyRing, id: string): Buffer {
  const key = ring.keys.get(id);
  if (!key) throw new CryptoError("crypto-key-missing", `key ${id} is not in this key ring`);
  return key;
}

export { formatKeyRing, generateKeyEntry, generateKeyId, parseKeyRing, ringKey, subkey };
export type { KeyRing };
