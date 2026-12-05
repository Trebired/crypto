import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { Readable, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { resolveLogger } from "@package/logger-adapter";
import {
  createDecryptStream,
  createEncryptStream,
  decryptFile,
  encryptedFileName,
  encryptFile,
  generateKeyEntry,
  inspectFile,
  isEncryptedFile,
  useKeyRing,
} from "../../dist/index.js";

const log = resolveLogger({ source: "@trebired/crypto" });
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const workDir = path.join(rootDir, ".tmp", "verify-files");
const password = "correct horse battery";

function check(condition, message) {
  if (!condition) throw new Error(`verify:files: ${message}`);
}

function file(name) {
  return path.join(workDir, name);
}

async function expectCode(promise, code, message) {
  const outcome = await promise;
  check(!outcome.ok && outcome.status_code === code, `${message}: expected ${code}, got ${outcome.status_code}`);
}

async function roundTrip(name, data, options) {
  fs.writeFileSync(file(`${name}.bin`), data);
  const encrypted = await encryptFile({ kind: "verify-data", source: file(`${name}.bin`), target: file(`${name}.tb.enc`), ...options });
  check(encrypted.ok, `${name}: encrypt failed with ${encrypted.status_code}`);
  const decrypted = await decryptFile({ password: options.password, source: file(`${name}.tb.enc`), target: file(`${name}.out`) });
  check(decrypted.ok, `${name}: decrypt failed with ${decrypted.status_code}`);
  check(fs.readFileSync(file(`${name}.out`)).equals(data), `${name}: decrypted bytes differ`);
}

async function verifyRoundTrips() {
  for (const size of [0, 1, 1023, 1024, 1025, 64 * 1024, 64 * 1024 + 1, 1024 * 1024 + 17]) {
    await roundTrip(`size-${size}`, randomBytes(size), { chunkBytes: size > 70000 ? 1024 : undefined, password });
  }
  useKeyRing(generateKeyEntry());
  await roundTrip("ring", randomBytes(5000), { keyRing: true });
  await roundTrip("both", randomBytes(5000), { keyRing: true, password });
}

async function verifyUnlocking() {
  useKeyRing(generateKeyEntry());
  const source = file("size-1025.bin");
  check((await encryptFile({ kind: "verify-data", password, source, target: file("pw.tb.enc") })).ok, "password file");
  const wrong = decryptFile({ password: "wrong password", source: file("pw.tb.enc"), target: file("x") });
  await expectCode(wrong, "crypto-password-wrong", "wrong password");
  await expectCode(decryptFile({ source: file("pw.tb.enc"), target: file("x") }), "crypto-password-required", "no password");
  await expectCode(decryptFile({ kind: "other", password, source: file("pw.tb.enc"), target: file("x") }), "crypto-kind-mismatch", "kind");
  await expectCode(encryptFile({ kind: "verify-data", password: "short", source, target: file("x") }), "crypto-password-too-short", "short");
  check(!fs.existsSync(file("x")) && !fs.existsSync(file("x.partial")), "a failed run leaves no output");
  useKeyRing(generateKeyEntry());
  await expectCode(decryptFile({ source: file("ring.tb.enc"), target: file("x") }), "crypto-key-missing", "another ring");
  check((await decryptFile({ password, source: file("both.tb.enc"), target: file("both.again") })).ok, "password opens a two-slot file");
  check(fs.readFileSync(file("both.again")).equals(fs.readFileSync(file("both.bin"))), "two-slot file bytes");
}

function chunkLayout(encrypted) {
  const headerLength = encrypted.readUInt32BE(9);
  return { bodyStart: 13 + headerLength, sealedChunk: 1024 + 16 };
}

async function expectDamaged(name, bytes, code = "crypto-file-damaged") {
  fs.writeFileSync(file(`${name}.tb.enc`), bytes);
  await expectCode(decryptFile({ password, source: file(`${name}.tb.enc`), target: file(`${name}.out`) }), code, name);
}

async function verifyTampering() {
  const original = fs.readFileSync(file(`size-${1024 * 1024 + 17}.tb.enc`));
  const { bodyStart, sealedChunk } = chunkLayout(original);
  const flip = (offset) => {
    const copy = Buffer.from(original);
    copy[offset] ^= 1;
    return copy;
  };
  const createdAt = original.indexOf(Buffer.from("\"created\":\"")) + 12;
  await expectDamaged("header-byte", flip(createdAt));
  await expectDamaged("body-byte", flip(bodyStart + 5));
  await expectDamaged("last-tag", flip(original.length - 1));
  await expectDamaged("cut-last", original.subarray(0, original.length - 33));
  await expectDamaged("cut-chunk", original.subarray(0, bodyStart + sealedChunk * 3));
  const swapped = Buffer.concat([
      original.subarray(0, bodyStart),
      original.subarray(bodyStart + sealedChunk, bodyStart + sealedChunk * 2),
      original.subarray(bodyStart, bodyStart + sealedChunk),
      original.subarray(bodyStart + sealedChunk * 2),
  ]);
  await expectDamaged("swapped", swapped);
  await expectDamaged("appended", Buffer.concat([original, Buffer.from("junk")]));
  const newer = Buffer.from(original);
  newer[8] = 2;
  await expectDamaged("version", newer, "crypto-file-unsupported");
  await expectDamaged("plain", Buffer.from("just text"), "crypto-file-not-encrypted");
}

function verifyInspect() {
  const info = inspectFile(file("both.tb.enc"));
  check(info && info.kind === "verify-data" && info.unlock.password && info.unlock.keyIds.length === 1, "inspect lists slots");
  check(isEncryptedFile(file("both.tb.enc")) && !isEncryptedFile(file("both.bin")), "isEncryptedFile");
  check(inspectFile(file("both.bin")) === null, "inspect returns null for plain files");
  check(encryptedFileName("app-data", new Date("2026-12-05T10:00:00Z")) === "app-data-2026-12-05.tb.enc", "file name");
}

async function verifyStreamingMemory() {
  const total = 2 * 1024 ** 3;
  const block = Buffer.alloc(1024 * 1024, 7);
  let peak = 0;
  let seen = 0;
  async function *source() {
    for (let sent = 0; sent < total; sent += block.length) {
      peak = Math.max(peak, process.memoryUsage().rss);
      yield block;
    }
  }
  const sink = new Writable({
      write(chunk, _encoding, callback) {
        seen += chunk.length;
        callback();
      },
  });
  useKeyRing(generateKeyEntry());
  await pipeline(Readable.from(source()), await createEncryptStream({ keyRing: true, kind: "verify-data" }), createDecryptStream(), sink);
  check(seen === total, `streamed ${seen} of ${total} bytes`);
  check(peak < 300 * 1024 ** 2, `memory stayed flat (peak ${Math.round(peak / 1024 ** 2)} MB)`);
  return Math.round(peak / 1024 ** 2);
}

fs.rmSync(workDir, { force: true, recursive: true });
fs.mkdirSync(workDir, { recursive: true });
await verifyRoundTrips();
await verifyUnlocking();
await verifyTampering();
verifyInspect();

const peakMb = await verifyStreamingMemory();

fs.rmSync(workDir, { force: true, recursive: true });
log.info("verify-files", "Encrypted file verification succeeded.", { streamed_gb: 2, peak_rss_mb: peakMb });
