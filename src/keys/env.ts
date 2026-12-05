import { claimConfiguredEnvKeys, readResolvedEnvPackageConfigSync } from "@trebired/env";
import { toTrimmedString } from "@trebired/utils";
import { CryptoError } from "#8de5p229lbdk";
import { cryptoLog } from "#iex3ezilyz4u";
import { PACKAGE_NAME } from "#dszj6107sh0x";
import { formatKeyRing, generateKeyEntry, parseKeyRing, type KeyRing } from "./ring.js";

const KEYS_ENV = "CRYPTO_KEYS";

let cachedRing: KeyRing | null = null;
let explicitSpec: string | null = null;

function keyFileKind(): "external" | "internal" {
  const kinds = readResolvedEnvPackageConfigSync().envFileKinds;
  return Array.isArray(kinds) && !kinds.includes("external") && kinds.includes("internal") ? "internal" : "external";
}

function claimKeys() {
  return claimConfiguredEnvKeys(PACKAGE_NAME, [KEYS_ENV], keyFileKind());
}

function readSpec(): string {
  if (explicitSpec !== null) return explicitSpec;
  return toTrimmedString(claimKeys().string(KEYS_ENV));
}

function loadKeyRing(): KeyRing {
  if (!cachedRing) cachedRing = parseKeyRing(readSpec());
  return cachedRing;
}

function hasKeyRing(): boolean {
  try {
    loadKeyRing();
    return true;
  } catch {
    return false;
  }
}

function saveKeyRing(ring: KeyRing): KeyRing {
  const spec = formatKeyRing(ring);
  if (explicitSpec !== null) explicitSpec = spec;
  else claimKeys().write(KEYS_ENV, spec);
  cachedRing = ring;
  return ring;
}

function useKeyRing(spec: string | null): void {
  explicitSpec = spec;
  cachedRing = null;
}

function reloadKeyRing(): void {
  cachedRing = null;
}

function ensureKeyRing(): { activeId: string; created: boolean } {
  if (!readSpec().trim()) {
    const ring = saveKeyRing(parseKeyRing(generateKeyEntry()));
    cryptoLog().info("keys", "Created the key ring.", { active_key: ring.activeId });
    return { activeId: ring.activeId, created: true };
  }
  return { activeId: loadKeyRing().activeId, created: false };
}

function rotateKey(): string {
  const fresh = parseKeyRing(generateKeyEntry());
  const current = loadKeyRing();
  const keys = new Map([...fresh.keys, ...current.keys]);
  saveKeyRing({ activeId: fresh.activeId, keys });
  cryptoLog().info("keys", "Rotated the active key.", { active_key: fresh.activeId, previous_key: current.activeId });
  return fresh.activeId;
}

function retireKey(id: string): void {
  const current = loadKeyRing();
  if (id === current.activeId) throw new CryptoError("crypto-keys-invalid", "the active key cannot be retired");
  if (!current.keys.has(id)) return;
  const keys = new Map(current.keys);
  keys.delete(id);
  saveKeyRing({ activeId: current.activeId, keys });
  cryptoLog().info("keys", "Retired a key.", { key: id });
}

function exportKeyRing(): string {
  return formatKeyRing(loadKeyRing());
}

function importKeyRing(spec: string): string[] {
  const incoming = parseKeyRing(spec);
  const current = loadKeyRing();
  const keys = new Map(current.keys);
  const added: string[] = [];
  for (const [id, key] of incoming.keys) {
    const existing = keys.get(id);
    if (existing && !existing.equals(key)) throw new CryptoError("crypto-keys-invalid", `key id ${id} exists with other key material`);
    if (existing) continue;
    keys.set(id, key);
    added.push(id);
  }
  if (added.length) {
    saveKeyRing({ activeId: current.activeId, keys });
    cryptoLog().info("keys", "Imported keys as decrypt-only.", { keys: added });
  }
  return added;
}

function activeKeyId(): string {
  return loadKeyRing().activeId;
}

export {
  activeKeyId,
  ensureKeyRing,
  exportKeyRing,
  hasKeyRing,
  importKeyRing,
  KEYS_ENV,
  loadKeyRing,
  reloadKeyRing,
  retireKey,
  rotateKey,
  useKeyRing,
};
