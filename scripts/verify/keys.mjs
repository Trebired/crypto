import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolveLogger } from "@package/logger-adapter";

const log = resolveLogger({ source: "@trebired/crypto" });
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const workDir = path.join(rootDir, ".tmp", "verify-keys");
const envFile = path.join(workDir, "keys.env");
const KEY_LINE = /^CRYPTO_KEYS=(.*)$/mu;

function check(condition, message) {
  if (!condition) throw new Error(`verify:keys: ${message}`);
}

function ringIds() {
  const match = KEY_LINE.exec(fs.readFileSync(envFile, "utf8"));
  return match ? match[1].split(",").map((entry) => entry.split(":")[0]) : [];
}

function runInProject(body) {
  const script = path.join(workDir, "run.mjs");
  fs.writeFileSync(script, [
      `const env = await import(${JSON.stringify(path.join(rootDir, "node_modules/@trebired/env/dist/index.js"))});`,
      `const crypto = await import(${JSON.stringify(path.join(rootDir, "dist/index.js"))});`,
      "await env.bootstrapProcessEnv({});",
      body,
    ].join("\n"));
  const outcome = spawnSync(process.execPath, [script], { cwd: workDir, encoding: "utf8" });
  check(outcome.status === 0, `child run failed: ${outcome.stderr}`);
  return outcome.stdout.trim().split("\n").pop();
}

function writeProject(kind = "external") {
  fs.rmSync(workDir, { force: true, recursive: true });
  fs.mkdirSync(path.join(workDir, ".trebired", "env"), { recursive: true });
  fs.writeFileSync(path.join(workDir, ".trebired", "env", "config.ts"), [
      "export default {",
      "  forVersion: \"0.2.6\",",
      kind === "external" ? "  envFileKinds: [\"internal\", \"external\"]," : "  envFileKinds: [\"internal\"],",
      kind === "external" ? "  files: { external: { defaultPath: \"{cwd}/keys.env\" } }," : "  files: { internal: { path: \"{cwd}/keys.env\" } },",
      "};",
    ].join("\n"));
  fs.writeFileSync(envFile, "OTHER=kept\n");
}

function verifyInternalOnlyProject() {
  writeProject("internal");
  const created = JSON.parse(runInProject("console.log(JSON.stringify(crypto.ensureKeyRing()));"));
  check(created.created === true && ringIds()[0] === created.activeId, "an app with only an internal env file gets its ring there");
  const rotated = runInProject("console.log(crypto.rotateKey());");
  check(ringIds().join() === [rotated, created.activeId].join(), "rotation writes to the internal env file");
}

function verifyEnvFileRing() {
  writeProject();
  const created = JSON.parse(runInProject("console.log(JSON.stringify(crypto.ensureKeyRing()));"));
  check(created.created === true && ringIds()[0] === created.activeId, "ensureKeyRing writes a new ring into the env file");
  check(fs.readFileSync(envFile, "utf8").includes("OTHER=kept"), "other lines stay");
  const token = runInProject("console.log(crypto.createSealer(\"example\").seal(\"value\", \"row:1\"));");
  const again = JSON.parse(runInProject("console.log(JSON.stringify(crypto.ensureKeyRing()));"));
  check(again.created === false && again.activeId === created.activeId, "a second ensureKeyRing keeps the ring");
  const rotated = runInProject("console.log(crypto.rotateKey());");
  check(ringIds().join() === [rotated, created.activeId].join(), "rotateKey puts the new key first");
  const opened = runInProject(`console.log(crypto.createSealer("example").open(${JSON.stringify(token)}, "row:1"));`);
  check(opened === "value", "a value sealed before rotation opens in a new process");
  const foreign = runInProject("console.log(crypto.generateKeyEntry());");
  const added = JSON.parse(runInProject(`console.log(JSON.stringify(crypto.importKeyRing(${JSON.stringify(foreign)})));`));
  check(added.length === 1 && ringIds()[0] === rotated && ringIds().length === 3, "importKeyRing adds a decrypt-only key");
  runInProject(`crypto.retireKey(${JSON.stringify(created.activeId)}); console.log("done");`);
  check(!ringIds().includes(created.activeId), "retireKey removes the key from the env file");
}

verifyEnvFileRing();
verifyInternalOnlyProject();
fs.rmSync(workDir, { force: true, recursive: true });
log.info("verify-keys", "Env file key ring verification succeeded.");
