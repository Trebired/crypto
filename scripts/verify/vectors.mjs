import { createCipheriv, createHash, hkdfSync } from "node:crypto";
import { Readable, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { resolveLogger } from "@package/logger-adapter";
import { createDecryptStream, createSealer, useKeyRing } from "../../dist/index.js";

const log = resolveLogger({ source: "@trebired/crypto" });
const MASTER = Buffer.alloc(32, 1);
const KEY_ID = "testkey1";

function check(condition, message) {
  if (!condition) throw new Error(`verify:vectors: ${message}`);
}

function subkey(purpose) {
  return Buffer.from(hkdfSync("sha256", MASTER, Buffer.from("trebired/crypto v1"), Buffer.from(purpose), 32));
}

function gcm(key, iv, aad, plain) {
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

function sealedVector() {
  const iv = Buffer.alloc(12, 2);
  const sealed = gcm(subkey("example"), iv, Buffer.from(`tbs1|${KEY_ID}|example|row:1`), Buffer.from("vector"));
  return `tbs1.${KEY_ID}.${Buffer.concat([iv, sealed]).toString("base64url")}`;
}

function fileVector() {
  const fileKey = Buffer.alloc(32, 3);
  const prefix = Buffer.alloc(7, 4);
  const wrapIv = Buffer.alloc(12, 5);
  const wrapped = Buffer.concat([wrapIv, gcm(subkey("files"), wrapIv, Buffer.from("tbenc1|slot|0"), fileKey)]);
  const header = Buffer.from(JSON.stringify({
        chunk: 1024,
        cipher: "aes-256-gcm",
        created: "2026-12-05T00:00:00.000Z",
        kind: "example-data",
        meta: {},
        nonce: prefix.toString("base64url"),
        slots: [{ keyId: KEY_ID, type: "key", wrapped: wrapped.toString("base64url") }],
  }));
  const lead = Buffer.alloc(13);
  Buffer.from([0x54, 0x42, 0x45, 0x4e, 0x43, 0x0d, 0x0a, 0x1a]).copy(lead);
  lead.writeUInt8(1, 8);
  lead.writeUInt32BE(header.length, 9);
  const headerBytes = Buffer.concat([lead, header]);
  const aad = createHash("sha256").update(headerBytes).digest();
  const nonce = (counter, last) => Buffer.concat([prefix, Buffer.from([0, 0, 0, counter, last ? 1 : 0])]);
  const plain = Buffer.alloc(1500, 0x61);
  const chunks = [gcm(fileKey, nonce(0, false), aad, plain.subarray(0, 1024)), gcm(fileKey, nonce(1, true), aad, plain.subarray(1024))];
  return { bytes: Buffer.concat([headerBytes, ...chunks]), plain };
}

async function decrypt(bytes) {
  const parts = [];
  const sink = new Writable({
      write(chunk, _encoding, callback) {
        parts.push(chunk);
        callback();
      },
  });
  await pipeline(Readable.from([bytes]), createDecryptStream({ kind: "example-data" }), sink);
  return Buffer.concat(parts);
}

useKeyRing(`${KEY_ID}:${MASTER.toString("base64url")}`);

const token = sealedVector();

check(createSealer("example").open(token, "row:1") === "vector", "the sealed vector opens");

const vector = fileVector();

check((await decrypt(vector.bytes)).equals(vector.plain), "the file vector decrypts");
log.info("verify-vectors", "SPEC.md test vectors verified.", {
    file_sha256: createHash("sha256").update(vector.bytes).digest("hex"),
    sealed_token: token,
});
