import { createHash } from "node:crypto";
import { CryptoError } from "#8de5p229lbdk";

type PasswordSlot = {
  kdf: "argon2id";
  memory: number;
  parallelism: number;
  passes: number;
  salt: string;
  type: "password";
  wrapped: string;
};

type KeySlot = {
  keyId: string;
  type: "key";
  wrapped: string;
};

type FileSlot = KeySlot | PasswordSlot;

type FileHeader = {
  chunk: number;
  cipher: "aes-256-gcm";
  created: string;
  kind: string;
  meta: Record<string, unknown>;
  nonce: string;
  slots: FileSlot[];
};

const MAGIC = Buffer.from([0x54, 0x42, 0x45, 0x4e, 0x43, 0x0d, 0x0a, 0x1a]);
const FORMAT_VERSION = 1;
const PREFIX_BYTES = MAGIC.length + 5;
const MAX_HEADER_BYTES = 64 * 1024;
const DEFAULT_CHUNK_BYTES = 64 * 1024;
const MIN_CHUNK_BYTES = 1024;
const MAX_CHUNK_BYTES = 16 * 1024 * 1024;
const NONCE_PREFIX_BYTES = 7;
const TAG_BYTES = 16;
const MAX_CHUNKS = 2 ** 32 - 1;
const KIND_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const FILE_EXTENSION = ".tb.enc";
const MEDIA_TYPE = "application/vnd.trebired.encrypted";

function hasMagic(bytes: Buffer): boolean {
  return bytes.length >= MAGIC.length && bytes.subarray(0, MAGIC.length).equals(MAGIC);
}

function encodeHeader(header: FileHeader): Buffer {
  const json = Buffer.from(JSON.stringify(header), "utf8");
  if (json.length > MAX_HEADER_BYTES) throw new Error("crypto: the file header is larger than 64 KiB; shorten meta");
  const prefix = Buffer.alloc(PREFIX_BYTES);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, MAGIC.length);
  prefix.writeUInt32BE(json.length, MAGIC.length + 1);
  return Buffer.concat([prefix, json]);
}

function decodePrefix(bytes: Buffer): number {
  if (!hasMagic(bytes)) throw new CryptoError("crypto-file-not-encrypted");
  const version = bytes.readUInt8(MAGIC.length);
  if (version !== FORMAT_VERSION) throw new CryptoError("crypto-file-unsupported", `format version ${version}`);
  const length = bytes.readUInt32BE(MAGIC.length + 1);
  if (length < 2 || length > MAX_HEADER_BYTES) throw new CryptoError("crypto-file-damaged", "bad header length");
  return length;
}

function readJson(bytes: Buffer): Record<string, unknown> {
  try {
    const parsed = JSON.parse(bytes.toString("utf8"));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  throw new CryptoError("crypto-file-damaged", "the header is not JSON");
}

function validChunk(value: unknown): boolean {
  return Number.isInteger(value) && (value as number) >= MIN_CHUNK_BYTES && (value as number) <= MAX_CHUNK_BYTES;
}

function parseHeader(bytes: Buffer): FileHeader {
  const raw = readJson(bytes);
  if (raw.cipher !== "aes-256-gcm") throw new CryptoError("crypto-file-unsupported", `cipher ${String(raw.cipher)}`);
  const nonce = Buffer.from(String(raw.nonce || ""), "base64url");
  const valid =
  validChunk(raw.chunk) &&
    nonce.length === NONCE_PREFIX_BYTES &&
    typeof raw.kind === "string" &&
    KIND_PATTERN.test(raw.kind) &&
    typeof raw.created === "string" &&
    Array.isArray(raw.slots) &&
    raw.slots.length > 0;
  if (!valid) throw new CryptoError("crypto-file-damaged", "the header is incomplete");
  const meta = raw.meta && typeof raw.meta === "object" && !Array.isArray(raw.meta) ? raw.meta : {};
  return { ...(raw as FileHeader), meta: meta as Record<string, unknown> };
}

function chunkNonce(prefix: Buffer, counter: number, last: boolean): Buffer {
  if (counter > MAX_CHUNKS) throw new CryptoError("crypto-file-damaged", "too many chunks");
  const nonce = Buffer.alloc(NONCE_PREFIX_BYTES + 5);
  prefix.copy(nonce, 0);
  nonce.writeUInt32BE(counter, NONCE_PREFIX_BYTES);
  nonce.writeUInt8(last ? 1 : 0, NONCE_PREFIX_BYTES + 4);
  return nonce;
}

function headerDigest(headerBytes: Buffer): Buffer {
  return createHash("sha256").update(headerBytes).digest();
}

export {
  chunkNonce,
  DEFAULT_CHUNK_BYTES,
  decodePrefix,
  encodeHeader,
  FILE_EXTENSION,
  hasMagic,
  headerDigest,
  KIND_PATTERN,
  MAGIC,
  MAX_CHUNK_BYTES,
  MEDIA_TYPE,
  MIN_CHUNK_BYTES,
  NONCE_PREFIX_BYTES,
  parseHeader,
  PREFIX_BYTES,
  TAG_BYTES,
};
export type { FileHeader, FileSlot, KeySlot, PasswordSlot };
