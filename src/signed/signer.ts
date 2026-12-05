import { createHmac, timingSafeEqual } from "node:crypto";
import { toTrimmedString } from "@trebired/utils";
import { loadKeyRing } from "#qivivck5zudr";
import { subkey } from "#ej3icxztokso";

type Signer = {
  purpose: string;
  sign: (payload: string | Buffer) => string;
  verify: (payload: string | Buffer, signature: string) => boolean;
};

const PURPOSE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SIGNATURE_BYTES = 32;

function signWith(key: Buffer, purpose: string, payload: string | Buffer): Buffer {
  return createHmac("sha256", subkey(key, `sign:${purpose}`)).update(payload).digest();
}

function createSigner(purpose: string): Signer {
  if (!PURPOSE_PATTERN.test(purpose)) throw new Error(`crypto: invalid signer purpose "${purpose}"`);
  const sign = (payload: string | Buffer) => {
    const ring = loadKeyRing();
    return signWith(ring.keys.get(ring.activeId) as Buffer, purpose, payload).toString("base64url");
  };
  const verify = (payload: string | Buffer, signature: string) => {
    const given = Buffer.from(toTrimmedString(signature), "base64url");
    if (given.length !== SIGNATURE_BYTES) return false;
    let matched = false;
    for (const key of loadKeyRing().keys.values()) {
      if (timingSafeEqual(signWith(key, purpose, payload), given)) matched = true;
    }
    return matched;
  };
  return { purpose, sign, verify };
}

export { createSigner };
export type { Signer };
