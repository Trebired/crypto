import { resolveLogger } from "@package/logger-adapter";
import {
  createSealer,
  createSigner,
  exportKeyRing,
  generateKeyEntry,
  importKeyRing,
  isSealed,
  retireKey,
  rotateKey,
  useKeyRing,
} from "../../dist/index.js";

const log = resolveLogger({ source: "@trebired/crypto" });

function check(condition, message) {
  if (!condition) throw new Error(`verify:sealed: ${message}`);
}

function throwsCode(fn, code, message) {
  try {
    fn();
  } catch (error) {
    check(error && error.code === code, `${message}: expected ${code}, got ${error && error.code}`);
    return;
  }
  throw new Error(`verify:sealed: ${message}: expected ${code}, nothing was thrown`);
}

function verifyRoundTrip() {
  useKeyRing(generateKeyEntry());
  const mail = createSealer("mail-account-credentials");
  const plain = "heslo-žluťoučký-🔑";
  const token = mail.seal(plain, "mail_account:1");
  check(isSealed(token) && token.startsWith("tbs1."), "a token starts with tbs1.");
  check(mail.open(token, "mail_account:1") === plain, "a token opens with its context");
  check(mail.seal(plain, "mail_account:1") !== token, "two seals of one value differ");
  throwsCode(() => mail.open(token, "mail_account:2"), "crypto-token-invalid", "another context");
  throwsCode(() => createSealer("shop-admin-token").open(token, "mail_account:1"), "crypto-token-invalid", "another purpose");
  throwsCode(() => mail.open(`${token.slice(0, -2)}AA`, "mail_account:1"), "crypto-token-invalid", "a changed token");
  throwsCode(() => mail.open("v1:abc", "x"), "crypto-token-invalid", "a foreign format");
  check(mail.open(mail.seal("", "c"), "c") === "", "an empty value round trips");
}

function verifyRotation() {
  useKeyRing(generateKeyEntry());
  const sealer = createSealer("git-credentials");
  const oldToken = sealer.seal("secret", "credential:7");
  const oldId = oldToken.split(".")[1];
  check(sealer.isCurrent(oldToken), "a fresh token is current");
  const newId = rotateKey();
  check(newId !== oldId && !sealer.isCurrent(oldToken), "rotation makes old tokens not current");
  check(sealer.open(oldToken, "credential:7") === "secret", "old tokens open after rotation");
  const resealed = sealer.reseal(oldToken, "credential:7");
  check(resealed.split(".")[1] === newId && sealer.open(resealed, "credential:7") === "secret", "reseal moves to the active key");
  check(sealer.reseal(resealed, "credential:7") === resealed, "reseal keeps a current token");
  throwsCode(() => retireKey(newId), "crypto-keys-invalid", "retiring the active key");
  retireKey(oldId);
  throwsCode(() => sealer.open(oldToken, "credential:7"), "crypto-key-missing", "a retired key");
}

function verifyImport() {
  useKeyRing(generateKeyEntry());
  const token = createSealer("provider-tokens").seal("refresh", "user:3");
  const exported = exportKeyRing();
  useKeyRing(generateKeyEntry());
  const ownId = exportKeyRing().split(":")[0];
  throwsCode(() => createSealer("provider-tokens").open(token, "user:3"), "crypto-key-missing", "a token from another ring");
  check(importKeyRing(exported).length === 1, "import adds the other ring's key");
  check(exportKeyRing().split(":")[0] === ownId, "import keeps the active key");
  check(createSealer("provider-tokens").open(token, "user:3") === "refresh", "imported keys open old tokens");
  check(importKeyRing(exported).length === 0, "a second import adds nothing");
}

function verifyCipherAdapter() {
  useKeyRing(generateKeyEntry());
  const cipher = createSealer("auth-protected-state").asCipher("auth");
  const encrypted = cipher.encrypt("totp-secret");
  check(cipher.decrypt(encrypted) === "totp-secret", "the cipher adapter round trips");
  check(cipher.encrypt("") === "" && cipher.decrypt("plain") === "", "the cipher adapter passes empty values");
  useKeyRing(generateKeyEntry());
  check(
    createSealer("auth-protected-state").asCipher("auth").decrypt(encrypted) === "",
    "the cipher adapter returns an empty string when a value does not open"
  );
}

function verifySigner() {
  useKeyRing(generateKeyEntry());
  const signer = createSigner("interconnect");
  const signature = signer.sign("payload");
  check(signer.verify("payload", signature), "a signature verifies");
  check(!signer.verify("payload2", signature), "another payload fails");
  check(!createSigner("other").verify("payload", signature), "another purpose fails");
  check(!signer.verify("payload", "short"), "a malformed signature fails");
  rotateKey();
  check(signer.verify("payload", signature), "an old signature verifies after rotation");
  check(signer.sign("payload") !== signature, "new signatures use the new key");
}

verifyRoundTrip();
verifyRotation();
verifyImport();
verifyCipherAdapter();
verifySigner();

log.info("verify-sealed", "Sealed value verification succeeded.");
