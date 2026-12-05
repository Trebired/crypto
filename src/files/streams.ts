import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { Transform, type TransformCallback } from "node:stream";
import { CryptoError } from "#8de5p229lbdk";
import {
  chunkNonce,
  DEFAULT_CHUNK_BYTES,
  decodePrefix,
  encodeHeader,
  headerDigest,
  KIND_PATTERN,
  MAX_CHUNK_BYTES,
  MIN_CHUNK_BYTES,
  NONCE_PREFIX_BYTES,
  parseHeader,
  PREFIX_BYTES,
  TAG_BYTES,
  type FileHeader,
} from "./format.js";
import { createSlots, unlockFileKey, type SlotOptions } from "./slots.js";

type EncryptOptions = SlotOptions& {
  chunkBytes?: number;
  kind: string;
  meta?: Record<string, unknown>;
};

type DecryptOptions = {
  kind?: string;
  onHeader?: (header: FileHeader) => void;
  password?: string;
};

type ChunkKeys = { aad: Buffer; fileKey: Buffer; prefix: Buffer };

function sealChunk(keys: ChunkKeys, counter: number, last: boolean, plain: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", keys.fileKey, chunkNonce(keys.prefix, counter, last));
  cipher.setAAD(keys.aad);
  return Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

function openChunk(keys: ChunkKeys, counter: number, last: boolean, sealed: Buffer): Buffer {
  if (sealed.length < TAG_BYTES) throw new CryptoError("crypto-file-damaged", "the file is truncated");
  const decipher = createDecipheriv("aes-256-gcm", keys.fileKey, chunkNonce(keys.prefix, counter, last));
  decipher.setAAD(keys.aad);
  decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
  try {
    return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - TAG_BYTES)), decipher.final()]);
  } catch {
    throw new CryptoError("crypto-file-damaged", `chunk ${counter} failed its check`);
  }
}

class ChunkEncryptor extends Transform {
  private buffered = Buffer.alloc(0);
  private counter = 0;
  private headerSent = false;

  constructor(private readonly keys: ChunkKeys, private readonly headerBytes: Buffer, private readonly chunkBytes: number) {
    super();
  }

  private sendHeader() {
    if (this.headerSent) return;
    this.headerSent = true;
    this.push(this.headerBytes);
  }

  _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback) {
    this.sendHeader();
    this.buffered = Buffer.concat([this.buffered, chunk]);
    while (this.buffered.length > this.chunkBytes) {
      this.push(sealChunk(this.keys, this.counter, false, this.buffered.subarray(0, this.chunkBytes)));
      this.buffered = this.buffered.subarray(this.chunkBytes);
      this.counter += 1;
    }
    callback();
  }

  _flush(callback: TransformCallback) {
    this.sendHeader();
    this.push(sealChunk(this.keys, this.counter, true, this.buffered));
    callback();
  }
}

class ChunkDecryptor extends Transform {
  private buffered = Buffer.alloc(0);
  private counter = 0;
  private keys: ChunkKeys | null = null;
  private sealedChunkBytes = 0;

  constructor(private readonly options: DecryptOptions) {
    super();
  }

  private async readHeader(): Promise<boolean> {
    if (this.buffered.length < PREFIX_BYTES) return false;
    const headerLength = decodePrefix(this.buffered.subarray(0, PREFIX_BYTES));
    if (this.buffered.length < PREFIX_BYTES + headerLength) return false;
    const headerBytes = this.buffered.subarray(0, PREFIX_BYTES + headerLength);
    const header = parseHeader(headerBytes.subarray(PREFIX_BYTES));
    if (this.options.kind && header.kind !== this.options.kind) throw new CryptoError("crypto-kind-mismatch", header.kind);
    this.options.onHeader?.(header);
    const fileKey = await unlockFileKey(header, this.options.password);
    this.keys = { aad: headerDigest(headerBytes), fileKey, prefix: Buffer.from(header.nonce, "base64url") };
    this.sealedChunkBytes = header.chunk + TAG_BYTES;
    this.buffered = this.buffered.subarray(headerBytes.length);
    return true;
  }

  private async drain() {
    if (!this.keys && !(await this.readHeader())) return;
    const keys = this.keys as ChunkKeys;
    while (this.buffered.length > this.sealedChunkBytes) {
      this.push(openChunk(keys, this.counter, false, this.buffered.subarray(0, this.sealedChunkBytes)));
      this.buffered = this.buffered.subarray(this.sealedChunkBytes);
      this.counter += 1;
    }
  }

  _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback) {
    this.buffered = Buffer.concat([this.buffered, chunk]);
    this.drain().then(() => callback(), callback);
  }

  _flush(callback: TransformCallback) {
    if (!this.keys) {
      const code = this.buffered.length < PREFIX_BYTES ? "crypto-file-not-encrypted" : "crypto-file-damaged";
      callback(new CryptoError(code, "the header is incomplete"));
      return;
    }
    try {
      this.push(openChunk(this.keys, this.counter, true, this.buffered));
      callback();
    } catch (error) {
      callback(error as Error);
    }
  }
}

function checkedChunkBytes(value: number | undefined): number {
  const chunk = value ?? DEFAULT_CHUNK_BYTES;
  if (!Number.isInteger(chunk) || chunk < MIN_CHUNK_BYTES || chunk > MAX_CHUNK_BYTES) {
    throw new Error("crypto: chunkBytes must be an integer from 1 KiB to 16 MiB");
  }
  return chunk;
}

async function createEncryptStream(options: EncryptOptions): Promise<Transform> {
  if (!KIND_PATTERN.test(options.kind)) throw new Error(`crypto: invalid file kind "${options.kind}"`);
  const chunk = checkedChunkBytes(options.chunkBytes);
  const { fileKey, slots } = await createSlots(options);
  const prefix = randomBytes(NONCE_PREFIX_BYTES);
  const header: FileHeader = {
    chunk,
    cipher: "aes-256-gcm",
    created: new Date().toISOString(),
    kind: options.kind,
    meta: options.meta || {},
    nonce: prefix.toString("base64url"),
    slots,
  };
  const headerBytes = encodeHeader(header);
  return new ChunkEncryptor({ aad: headerDigest(headerBytes), fileKey, prefix }, headerBytes, chunk);
}

function createDecryptStream(options: DecryptOptions = {}): Transform {
  return new ChunkDecryptor(options);
}

export { createDecryptStream, createEncryptStream };
export type { DecryptOptions, EncryptOptions };
