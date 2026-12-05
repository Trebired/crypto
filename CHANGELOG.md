# Changelog

All notable changes to `@trebired/crypto` will be documented here.

This project follows semantic versioning once published.

## 0.2.3

- The key ring lives in the internal env file when the application configures no external one. It was always written to the external env file, which fails in an application that has only `{cwd}/.env`.

## 0.2.2

- Changed `asCipher(context).decrypt` to return an empty string for a value that does not open (damaged, another context, or a key not in the ring), matching the string-cipher contract of `@trebired/auth`. `open` still throws.

## 0.2.1

- Fixed writing the key ring to the env file. `ensureKeyRing`, `rotateKey`, `retireKey` and `importKeyRing` failed with `EnvKeyClaimedError`, because they wrote `CRYPTO_KEYS` through the general env writer, which refuses claimed keys. They now write through the claim (`@trebired/env` 0.2.6), and `verify:keys` checks the env file in a real project.

## 0.2.0

- Added `createSigner(purpose)`: `sign(payload)` returns an HMAC-SHA256 signature made with the active key, and `verify(payload, signature)` accepts a signature from any key in the ring, so rotation does not break signatures already handed out.

## 0.1.0

- Added the key ring: `CRYPTO_KEYS` claimed through `@trebired/env`, random key ids, per-purpose HKDF subkeys, and `ensureKeyRing`, `rotateKey`, `retireKey`, `exportKeyRing`, and `importKeyRing`.
- Added sealed values (`tbs1`): `createSealer` with `seal`, `open`, `isCurrent`, `reseal`, and `asCipher`, bound to a purpose and a record context.
- Added the `.tb.enc` file format: public header, password (Argon2id) and key-ring slots, and authenticated 64 KiB chunks, with `encryptFile`, `decryptFile`, `inspectFile`, and streaming `createEncryptStream`/`createDecryptStream`.
- Added `SPEC.md` with the byte formats and test vectors.
- Added the `trebired-crypto` CLI with `inspect`, `decrypt`, `encrypt`, and `keygen`.
- Added English and Czech messages for every error code.
- Added logging of key ring changes through `@trebired/logger-adapter`.
