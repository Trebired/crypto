# @trebired/crypto

Encryption standard for Trebired applications: one key ring in the env file, sealed values for secrets stored in a database, and the `.tb.enc` file format for exports, backups, and downloads of sensitive data.

The package owns the key ring (`CRYPTO_KEYS`), every cipher and key-derivation choice, the byte formats defined in [SPEC.md](SPEC.md), and the `trebired-crypto` CLI. Callers own the purpose and context names, where sealed values are stored, when keys are rotated, and the loop that re-seals their own records. The package does not own password strength rules, a user interface, archive layouts, or the meaning of the files it encrypts.

## Install

Runtime support: Bun 1.4+.

```sh
bun i @trebired/crypto
```

## Quick Start

```ts
import { createSealer, encryptFile, encryptedFileName, ensureKeyRing } from "@trebired/crypto";

ensureKeyRing();

const credentials = createSealer("mail-account-credentials");
const token = credentials.seal("app-password", `mail_account:${accountId}`);
const password = credentials.open(token, `mail_account:${accountId}`);

const outcome = await encryptFile({
  kind: "app-data",
  password: userPassword,
  source: "/var/lib/app/staging/export.tar.gz",
  target: `/var/lib/app/staging/${encryptedFileName("app-data")}`,
});
```

## Concepts

### Key Ring

`CRYPTO_KEYS` holds every key the installation can decrypt with, as `<id>:<base64url key>` entries separated by commas. The first entry is the active key; new values always use it. `@trebired/crypto` claims `CRYPTO_KEYS` through `@trebired/env`, so the application never reads it. The ring lives in the external env file when the application configures one, and in the internal env file otherwise.

Each purpose gets its own subkey through HKDF, so a sealed mail password and a sealed session secret never share a key.

### Sealed Values

A sealed value is one string, `tbs1.<keyId>.<payload>`, that fits a text column or a JSON field. It carries its key id, so a separate key id column is not needed. The context passed to `seal` and `open` names the record the value belongs to; a value copied to another record does not open.

### Signatures

`createSigner(purpose)` signs short payloads such as tokens one installation hands to its own services. `sign` uses the active key; `verify` accepts any key in the ring. A signature proves the installation made the payload; it does not hide it.

### Encrypted Files

A `.tb.enc` file has a public header (kind, creation time, caller `meta`, and key slots) followed by authenticated chunks. A file opens with a password, with the installation's key ring, or with either when both slots are present. Every chunk is checked before its plaintext is written, so a damaged or truncated file never produces partial output.

The header is readable without a key. `inspectFile` uses it to show what a file holds before asking for a password. Do not put secrets in `meta`.

## Configuration

`@trebired/crypto` has no config file. The key ring comes from `CRYPTO_KEYS` in the env file that `@trebired/env` resolves.

### Password Cost

`encryptFile` and `createEncryptStream` accept `passwordCost: { memory, passes, parallelism }` for the Argon2id password slot. The defaults are 64 MiB, 3 passes, and 4 lanes. The values are written into the file, so raising them later does not affect files already written.

### Chunk Size

`chunkBytes` sets the plaintext bytes per chunk, from 1 KiB to 16 MiB. The default is 64 KiB.

## Runtime

### Key Ring Lifecycle

- `ensureKeyRing()` at startup creates `CRYPTO_KEYS` with one key when it is missing.
- `rotateKey()` adds a new active key. Old values keep opening.
- `sealer.reseal(token, context)` moves one value to the active key. The application loops its own records.
- `retireKey(id)` removes a key once nothing uses it. The active key cannot be retired.
- `exportKeyRing()` and `importKeyRing(spec)` move keys between installations. An import adds the other installation's keys as decrypt-only keys and never changes the active key, so imported records open without re-sealing.

### Logging

Key ring changes (created, rotated, retired, imported) are logged through `@trebired/logger-adapter` with the key ids involved. Key material, plaintext, and passwords are never logged. The CLI prints its messages the same way and writes only data (decrypted paths, `inspect` JSON, `keygen` entries) to stdout.

### Memory

Files are streamed chunk by chunk. Memory use does not grow with file size: a 2 GB stream peaks at about 140 MB of process memory, most of it the runtime itself. Password slots use the Argon2id memory cost (64 MiB by default) once per unlock.

### Results

`encryptFile` and `decryptFile` return `@trebired/result` results. A failure carries one of the codes below as `status_code`. `createSealer(...).open` throws a `CryptoError` with the same codes. `CRYPTO_MESSAGES` holds English and Czech messages for every code.

| Code | Meaning |
| --- | --- |
| `crypto-file-damaged` | A header or chunk failed its check, or the file is truncated |
| `crypto-file-not-encrypted` | The file is not a `.tb.enc` file |
| `crypto-file-unsupported` | A newer format version, cipher, or KDF |
| `crypto-key-missing` | No key slot or sealed value matches a key in this ring |
| `crypto-keys-invalid` | `CRYPTO_KEYS` is malformed, or a key operation was refused |
| `crypto-keys-missing` | `CRYPTO_KEYS` is empty |
| `crypto-kind-mismatch` | The file holds a different `kind` than the caller expects |
| `crypto-password-required` | The file has only password slots and no password was given |
| `crypto-password-too-short` | The password has fewer than 8 characters |
| `crypto-password-wrong` | No password slot opens with the given password |
| `crypto-token-invalid` | A sealed value is malformed, damaged, or belongs to another purpose or context |

## Public API

### Key Ring

`ensureKeyRing`, `rotateKey`, `retireKey`, `exportKeyRing`, `importKeyRing`, `activeKeyId`, `reloadKeyRing`, `useKeyRing`, `generateKeyEntry`, `KEYS_ENV`.

`useKeyRing(spec)` replaces the env lookup with an explicit ring, for scripts and tools; `useKeyRing(null)` returns to the env file.

### Sealed Values

`createSealer(purpose)` returns `{ seal, open, isCurrent, reseal, asCipher, purpose }`. `asCipher(context)` returns `{ encrypt, decrypt }` for packages that take a string cipher; its `decrypt` returns an empty string for a value that does not open, where `open` throws. `isSealed(value)` tells a sealed value from any other string.

### Signatures

`createSigner(purpose)` returns `{ sign, verify, purpose }`.

### Encrypted Files

`encryptFile`, `decryptFile`, `inspectFile`, `isEncryptedFile`, `encryptedFileName`, `createEncryptStream`, `createDecryptStream`, `FILE_EXTENSION` (`.tb.enc`), `MEDIA_TYPE` (`application/vnd.trebired.encrypted`), `MIN_PASSWORD_LENGTH`.

`createEncryptStream` and `createDecryptStream` return Node.js `Transform` streams for piping straight into an HTTP response, an archive tool, or a file.

### Utilities

`randomToken(bytes)`, `sha256(value)`, `hmacSha256(secret, value)`, `safeEqual(left, right)`, `CryptoError`, `isCryptoError`, `CRYPTO_MESSAGES`.

## CLI

`trebired-crypto` opens files without the application that wrote them.

```sh
trebired-crypto inspect export.tb.enc
trebired-crypto decrypt export.tb.enc -o export.tar.gz
trebired-crypto decrypt export.tb.enc --env /etc/app/.env
trebired-crypto encrypt export.tar.gz --kind app-data
trebired-crypto keygen
```

- `decrypt` uses the key ring from `--env`, or from the current folder's env file, and asks for the password when no key slot opens. `--password-file <file>` reads the password from a file instead.
- `encrypt` asks for the password twice.
- `keygen` prints one new `CRYPTO_KEYS` entry.

Exit codes: `0` success, `1` the operation failed (the message names the reason), `2` wrong usage.

## What It Does Not Do

This package does not:

- Run in the browser. It uses `node:crypto` and needs Bun 1.4 or newer for Argon2id.
- Rate passwords. It refuses passwords under 8 characters; strength meters belong to the application.
- Find or re-seal the application's records after a rotation. The application owns that loop.
- Define archive layouts, manifests, or import rules for the data inside a file.
- Hide the header. `kind`, `created`, and `meta` are readable by anyone holding the file.
- Recover a file whose password and keys are both lost.
