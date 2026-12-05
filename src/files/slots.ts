import { argon2, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { CryptoError } from "#8de5p229lbdk";
import { hasKeyRing, loadKeyRing } from "#qivivck5zudr";
import { subkey } from "#ej3icxztokso";
import type { FileHeader, FileSlot, KeySlot, PasswordSlot } from "./format.js";

type PasswordCost = { memory: number; parallelism: number; passes: number };

type SlotOptions = {
  keyRing?: boolean;
  password?: string;
  passwordCost?: Partial<PasswordCost>;
};

const FILE_KEY_BYTES = 32;
const WRAP_IV_BYTES = 12;
const WRAP_TAG_BYTES = 16;
const SALT_BYTES = 16;
const MIN_PASSWORD_LENGTH = 8;
const FILES_PURPOSE = "files";
const DEFAULT_PASSWORD_COST: PasswordCost = { memory: 64 * 1024, parallelism: 4, passes: 3 };
const COST_LIMITS = {
  memory: [8 * 1024, 1024 * 1024],
  parallelism: [1, 16],
  passes: [1, 16],
} as const;

function withinLimits(cost: PasswordCost): boolean {
  return (Object.keys(COST_LIMITS) as(keyof PasswordCost)[]).every((name) => {
      const [min, max] = COST_LIMITS[name];
      return Number.isInteger(cost[name]) && cost[name] >= min && cost[name] <= max;
  });
}

function passwordKey(password: string, salt: Buffer, cost: PasswordCost): Promise<Buffer> {
  const parameters = { ...cost, message: password, nonce: salt, tagLength: FILE_KEY_BYTES };
  return new Promise((resolve, reject) => {
      argon2("argon2id", parameters, (error, key) => (error ? reject(error) : resolve(Buffer.from(key))));
  });
}

function slotData(index: number): Buffer {
  return Buffer.from(`tbenc1|slot|${index}`, "utf8");
}

function wrapKey(kek: Buffer, fileKey: Buffer, index: number): string {
  const iv = randomBytes(WRAP_IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", kek, iv);
  cipher.setAAD(slotData(index));
  return Buffer.concat([iv, cipher.update(fileKey), cipher.final(), cipher.getAuthTag()]).toString("base64url");
}

function unwrapKey(kek: Buffer, wrapped: string, index: number): Buffer | null {
  const bytes = Buffer.from(String(wrapped || ""), "base64url");
  if (bytes.length !== WRAP_IV_BYTES + FILE_KEY_BYTES + WRAP_TAG_BYTES) return null;
  const decipher = createDecipheriv("aes-256-gcm", kek, bytes.subarray(0, WRAP_IV_BYTES));
  decipher.setAAD(slotData(index));
  decipher.setAuthTag(bytes.subarray(WRAP_IV_BYTES + FILE_KEY_BYTES));
  try {
    return Buffer.concat([decipher.update(bytes.subarray(WRAP_IV_BYTES, WRAP_IV_BYTES + FILE_KEY_BYTES)), decipher.final()]);
  } catch {
    return null;
  }
}

async function passwordSlot(password: string, fileKey: Buffer, index: number, costInput?: Partial<PasswordCost>) {
  if (password.length < MIN_PASSWORD_LENGTH) throw new CryptoError("crypto-password-too-short");
  const cost = { ...DEFAULT_PASSWORD_COST, ...costInput };
  if (!withinLimits(cost)) throw new Error("crypto: passwordCost is outside the supported limits");
  const salt = randomBytes(SALT_BYTES);
  const kek = await passwordKey(password, salt, cost);
  const slot: PasswordSlot = { kdf: "argon2id", ...cost, salt: salt.toString("base64url"), type: "password", wrapped: "" };
  slot.wrapped = wrapKey(kek, fileKey, index);
  return slot;
}

function keySlot(fileKey: Buffer, index: number): KeySlot {
  const ring = loadKeyRing();
  const kek = subkey(ring.keys.get(ring.activeId) as Buffer, FILES_PURPOSE);
  return { keyId: ring.activeId, type: "key", wrapped: wrapKey(kek, fileKey, index) };
}

async function createSlots(options: SlotOptions): Promise<{fileKey:Buffer;slots:FileSlot[]}> {
  const fileKey = randomBytes(FILE_KEY_BYTES);
  const slots: FileSlot[] = [];
  if (options.keyRing) slots.push(keySlot(fileKey, slots.length));
  if (typeof options.password === "string") {
    slots.push(await passwordSlot(options.password, fileKey, slots.length, options.passwordCost));
  }
  if (!slots.length) throw new Error("crypto: give a password, keyRing: true, or both");
  return { fileKey, slots };
}

function unlockWithKeyRing(slots: FileSlot[]): Buffer | null {
  if (!hasKeyRing()) return null;
  const ring = loadKeyRing();
  for (const [index, slot] of slots.entries()) {
    const master = slot.type === "key" ? ring.keys.get(slot.keyId) : undefined;
    const fileKey = master ? unwrapKey(subkey(master, FILES_PURPOSE), slot.wrapped, index) : null;
    if (fileKey) return fileKey;
  }
  return null;
}

async function unlockWithPassword(slots: FileSlot[], password: string): Promise<Buffer|null> {
  for (const [index, slot] of slots.entries()) {
    if (slot.type !== "password") continue;
    const cost = { memory: slot.memory, parallelism: slot.parallelism, passes: slot.passes };
    if (slot.kdf !== "argon2id" || !withinLimits(cost)) throw new CryptoError("crypto-file-unsupported", "password slot");
    const kek = await passwordKey(password, Buffer.from(String(slot.salt || ""), "base64url"), cost);
    const fileKey = unwrapKey(kek, slot.wrapped, index);
    if (fileKey) return fileKey;
  }
  return null;
}

async function unlockFileKey(header: FileHeader, password?: string): Promise<Buffer> {
  const fromRing = unlockWithKeyRing(header.slots);
  if (fromRing) return fromRing;
  const hasPasswordSlot = header.slots.some((slot) => slot.type === "password");
  if (hasPasswordSlot && password) {
    const fromPassword = await unlockWithPassword(header.slots, password);
    if (fromPassword) return fromPassword;
    throw new CryptoError("crypto-password-wrong");
  }
  if (hasPasswordSlot) throw new CryptoError("crypto-password-required");
  if (header.slots.some((slot) => slot.type === "key")) throw new CryptoError("crypto-key-missing");
  throw new CryptoError("crypto-file-unsupported", "no known slot type");
}

export { createSlots, MIN_PASSWORD_LENGTH, unlockFileKey };
export type { PasswordCost, SlotOptions };
