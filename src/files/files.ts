import fs from "node:fs";
import { pipeline } from "node:stream/promises";
import *as result from "@trebired/result";
import { isCryptoError } from "#8de5p229lbdk";
import { hasKeyRing, loadKeyRing } from "#qivivck5zudr";
import { decodePrefix, FILE_EXTENSION, hasMagic, parseHeader, PREFIX_BYTES, type FileHeader } from "./format.js";
import { createDecryptStream, createEncryptStream, type DecryptOptions, type EncryptOptions } from "./streams.js";

type FileInfo = {
  created: string;
  kind: string;
  meta: Record<string, unknown>;
  unlock: { keyAvailable: boolean; keyIds: string[]; password: boolean };
};

type FilePaths = { source: string; target: string };

function partialPath(target: string): string {
  return `${target}.partial`;
}

function failure(error: unknown) {
  if (!isCryptoError(error)) throw error;
  return result.badRequest(error.code, { data: { code: error.code } });
}

async function writeThrough(paths: FilePaths, transform: NodeJS.ReadWriteStream) {
  const partial = partialPath(paths.target);
  try {
    await pipeline(fs.createReadStream(paths.source), transform, fs.createWriteStream(partial, { mode: 0o600 }));
    fs.renameSync(partial, paths.target);
  } catch (error) {
    fs.rmSync(partial, { force: true });
    throw error;
  }
}

async function encryptFile(options: EncryptOptions&FilePaths) {
  try {
    await writeThrough(options, await createEncryptStream(options));
    return result.ok("crypto-file-encrypted", { message: false, data: { target: options.target } });
  } catch (error) {
    return failure(error);
  }
}

async function decryptFile(options: DecryptOptions&FilePaths) {
  let header: FileHeader | null = null;
  const stream = createDecryptStream({
      ...options,
      onHeader: (value) => {
        header = value;
        options.onHeader?.(value);
      },
  });
  try {
    await writeThrough(options, stream);
    const opened = header as unknown as FileHeader;
    return result.ok("crypto-file-decrypted", {
        message: false,
        data: { created: opened.created, kind: opened.kind, meta: opened.meta, target: options.target },
    });
  } catch (error) {
    return failure(error);
  }
}

function readHeaderBytes(filePath: string): Buffer | null {
  const fd = fs.openSync(filePath, "r");
  try {
    const prefix = Buffer.alloc(PREFIX_BYTES);
    if (fs.readSync(fd, prefix, 0, PREFIX_BYTES, 0) < PREFIX_BYTES || !hasMagic(prefix)) return null;
    const json = Buffer.alloc(decodePrefix(prefix));
    if (fs.readSync(fd, json, 0, json.length, PREFIX_BYTES) < json.length) return null;
    return json;
  } finally {
    fs.closeSync(fd);
  }
}

function availableKeyIds(): Set<string> {
  return hasKeyRing() ? new Set(loadKeyRing().keys.keys()) : new Set();
}

function inspectFile(filePath: string): FileInfo | null {
  try {
    const json = readHeaderBytes(filePath);
    if (!json) return null;
    const header = parseHeader(json);
    const keyIds = header.slots.flatMap((slot) => (slot.type === "key" ? [slot.keyId] : []));
    const known = availableKeyIds();
    return {
      created: header.created,
      kind: header.kind,
      meta: header.meta,
      unlock: {
        keyAvailable: keyIds.some((id) => known.has(id)),
        keyIds,
        password: header.slots.some((slot) => slot.type === "password"),
      },
    };
  } catch {
    return null;
  }
}

function isEncryptedFile(filePath: string): boolean {
  try {
    const fd = fs.openSync(filePath, "r");
    try {
      const prefix = Buffer.alloc(PREFIX_BYTES);
      return fs.readSync(fd, prefix, 0, PREFIX_BYTES, 0) === PREFIX_BYTES && hasMagic(prefix);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

function encryptedFileName(kind: string, date = new Date()): string {
  return `${kind}-${date.toISOString().slice(0, 10)}${FILE_EXTENSION}`;
}

export { decryptFile, encryptedFileName, encryptFile, inspectFile, isEncryptedFile };
export type { FileInfo, FilePaths };
