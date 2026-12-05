import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

type Bytes = Buffer | string;

function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

function sha256(value: Bytes): string {
  return createHash("sha256").update(value).digest("hex");
}

function hmacSha256(secret: Bytes, value: Bytes): string {
  return createHmac("sha256", secret).update(value).digest("hex");
}

function safeEqual(left: Bytes, right: Bytes): boolean {
  const leftDigest = createHash("sha256").update(left).digest();
  const rightDigest = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftDigest, rightDigest) && Buffer.from(left).length === Buffer.from(right).length;
}

export { hmacSha256, randomToken, safeEqual, sha256 };
