import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolveLogger } from "@package/logger-adapter";
import { encryptFile, useKeyRing } from "../../dist/index.js";

const log = resolveLogger({ source: "@trebired/crypto" });
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const workDir = path.join(rootDir, ".tmp", "verify-cli");
const cli = path.join(rootDir, "dist", "cli.js");

function check(condition, message) {
  if (!condition) throw new Error(`verify:cli: ${message}`);
}

function run(args) {
  const outcome = spawnSync(process.execPath, [cli, ...args], { cwd: workDir, encoding: "utf8" });
  return { code: outcome.status, stderr: outcome.stderr.trim(), stdout: outcome.stdout.trim(), output: `${outcome.stdout}${outcome.stderr}` };
}

function file(name) {
  return path.join(workDir, name);
}

async function verifyKeyRingDecrypt(data) {
  const keygen = run(["keygen"]);
  check(keygen.code === 0 && /^CRYPTO_KEYS=[a-z2-7]{8}:[A-Za-z0-9_-]{43}$/u.test(keygen.stdout), "keygen prints one key");
  fs.writeFileSync(file(".env"), `OTHER=1\n${keygen.stdout}\n`);
  useKeyRing(keygen.stdout.slice("CRYPTO_KEYS=".length));
  check((await encryptFile({ keyRing: true, kind: "cli-data", source: file("data.bin"), target: file("ring.tb.enc") })).ok, "encrypt");
  const decrypted = run(["decrypt", "ring.tb.enc", "--env", file(".env")]);
  check(decrypted.code === 0 && decrypted.stdout === "ring", `decrypt with --env: ${decrypted.stderr}`);
  check(fs.readFileSync(file("ring")).equals(data), "decrypt with --env wrote the original bytes");
  check(run(["decrypt", "ring.tb.enc", "-o", "cwd-env"]).code === 0, "decrypt reads the key ring from the current folder's .env");
  fs.rmSync(file(".env"));
  const missing = run(["decrypt", "ring.tb.enc", "-o", "nope"]);
  check(missing.code === 1 && missing.output.includes("The key this was encrypted with is not on this installation."), "no key fails");
}

function verifyPasswordFiles(data) {
  fs.writeFileSync(file("password"), "correct horse battery\n");
  fs.writeFileSync(file("wrong"), "incorrect horse battery\n");
  const encrypted = run(["encrypt", "data.bin", "--kind", "cli-data", "--password-file", "password"]);
  check(encrypted.code === 0 && encrypted.stdout === "data.bin.tb.enc", `encrypt: ${encrypted.stderr}`);
  const inspected = JSON.parse(run(["inspect", "data.bin.tb.enc"]).stdout);
  check(inspected.kind === "cli-data" && inspected.unlock.password === true, "inspect prints the header");
  const wrong = run(["decrypt", "data.bin.tb.enc", "-o", "bad", "--password-file", "wrong"]);
  check(wrong.code === 1 && wrong.output.includes("The password is wrong."), "a wrong password exits 1 with a message");
  const right = run(["decrypt", "data.bin.tb.enc", "-o", "good", "--password-file", "password"]);
  check(right.code === 0 && fs.readFileSync(file("good")).equals(data), "decrypt with --password-file");
  check(run(["inspect", "data.bin"]).code === 1 && run(["unknown"]).code === 2, "plain files and unknown commands fail");
}

fs.rmSync(workDir, { force: true, recursive: true });
fs.mkdirSync(workDir, { recursive: true });

const data = randomBytes(200_000);

fs.writeFileSync(file("data.bin"), data);
await verifyKeyRingDecrypt(data);
verifyPasswordFiles(data);
fs.rmSync(workDir, { force: true, recursive: true });
log.info("verify-cli", "CLI verification succeeded.");
