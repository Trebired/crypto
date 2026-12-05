# Trebired Encryption Formats, Version 1

This document defines the byte formats `@trebired/crypto` writes and reads: the key ring, sealed values (`tbs1`), and encrypted files (`.tb.enc`). An implementation that follows it opens what the package writes, and the package opens what the implementation writes. `scripts/verify/vectors.mjs` builds both test vectors below by hand with `node:crypto` and opens them with the package.

Notation: `‖` is byte concatenation. `base64url` is RFC 4648 section 5 without padding. `uint32be` is a 4-byte unsigned big-endian integer. All text is UTF-8.

## Primitives

- Cipher: AES-256-GCM, 12-byte nonce, 16-byte tag.
- Subkeys: HKDF-SHA256 (RFC 5869).
- Password keys: Argon2id (RFC 9106), 32-byte output.

## Key Ring

The key ring is one env value:

```txt
CRYPTO_KEYS=<id>:<key>,<id>:<key>,...
```

- `<id>` matches `[a-z0-9_-]{1,32}`. New ids are 8 characters from the alphabet `abcdefghijklmnopqrstuvwxyz234567`, drawn at random, so rings from different installations merge without collisions.
- `<key>` is 32 bytes, base64url. Readers also accept standard base64.
- The first entry is the active key. New values are always encrypted with it. The other entries only decrypt.
- An id appears once. A ring with no entries is not a ring.

Every use derives its own subkey from a master key:

```txt
subkey(master, purpose) = HKDF-SHA256(ikm = master, salt = "trebired/crypto v1", info = purpose, length = 32)
```

`purpose` matches `[a-z0-9][a-z0-9._-]{0,63}`. The purpose `files` is reserved for key slots of encrypted files.

## Sealed Values

A sealed value is one ASCII string:

```txt
tbs1.<keyId>.<base64url(iv ‖ ciphertext ‖ tag)>
```

- `iv` is 12 random bytes.
- The key is `subkey(master of <keyId>, purpose)`.
- The additional authenticated data is `tbs1|<keyId>|<purpose>|<context>`.
- `context` names the record the value belongs to, for example `mail_account:12`. A value moved to another record, purpose, or key id fails its tag check.

### Test Vector

| Input | Value |
| --- | --- |
| master | 32 bytes of `0x01` (`AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE`) |
| keyId | `testkey1` |
| purpose | `example` |
| context | `row:1` |
| iv | 12 bytes of `0x02` |
| plaintext | `vector` |

```txt
tbs1.testkey1.AgICAgICAgICAgICarK2W9n6wLIB3JR3bDeDWjdGOAk64w
```

## Signatures

A signature is `base64url(HMAC-SHA256(subkey(master, "sign:" + purpose), payload))`, 32 bytes before encoding. Signers use the active key. Verifiers accept a signature that matches any key in the ring. The `sign:` prefix keeps signing subkeys apart from sealing subkeys, because a purpose never contains `:`.

## Encrypted Files

File extension `.tb.enc`, media type `application/vnd.trebired.encrypted`.

### Layout

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic `54 42 45 4E 43 0D 0A 1A` (`TBENC\r\n\x1a`) |
| 8 | 1 | Format version, `1` |
| 9 | 4 | Header length `n`, uint32be, from 2 to 65536 |
| 13 | n | Header, UTF-8 JSON object |
| 13 + n | rest | Chunks |

The magic catches files mangled by text-mode transfers. A reader that meets a version other than `1` stops and reports the file as unsupported.

### Header

```json
{
  "chunk": 65536,
  "cipher": "aes-256-gcm",
  "created": "2026-12-05T10:00:00.000Z",
  "kind": "app-data",
  "meta": {},
  "nonce": "<base64url, 7 bytes>",
  "slots": []
}
```

| Field | Rule |
| --- | --- |
| `chunk` | Plaintext bytes per chunk, an integer from 1024 to 16777216. Writers use 65536. |
| `cipher` | `aes-256-gcm`. Any other value is unsupported. |
| `created` | ISO 8601 time the file was written. |
| `kind` | What the file holds, matching `[a-z0-9][a-z0-9._-]{0,63}`. Readers that expect a kind refuse any other. |
| `meta` | JSON object chosen by the writer. It is readable without a key and is not secret. |
| `nonce` | The 7-byte chunk nonce prefix, random per file. |
| `slots` | One or more key slots, below. |

The header is readable without a key so that an application can show what a file is before asking for a password. It is not trusted until a chunk decrypts: every chunk authenticates the header bytes.

### Slots

Each file has a random 32-byte file key. Every slot wraps that key:

```txt
wrapped = base64url(iv ‖ AES-256-GCM(kek, iv, fileKey, aad = "tbenc1|slot|<index>") ‖ tag)
```

`iv` is 12 random bytes and `<index>` is the slot's position in `slots`, from 0.

A key slot opens with the installation's key ring:

```json
{ "type": "key", "keyId": "x7k2m9qa", "wrapped": "..." }
```

`kek = subkey(master of keyId, "files")`.

A password slot opens with a password:

```json
{
  "type": "password",
  "kdf": "argon2id",
  "memory": 65536,
  "passes": 3,
  "parallelism": 4,
  "salt": "<base64url, 16 bytes>",
  "wrapped": "..."
}
```

`kek = Argon2id(password, salt, memory KiB, passes, parallelism, length 32)`. Readers accept `memory` from 8192 to 1048576, and `passes` and `parallelism` from 1 to 16, and refuse anything outside those bounds so a crafted file cannot exhaust memory. Writers use the values shown. Passwords are at least 8 characters.

A reader tries key slots whose `keyId` is in its ring first, then password slots. Unknown slot types are skipped.

### Chunks

The body is a sequence of chunks. Chunk `i` (from 0) is:

```txt
nonce(i)   = nonce prefix ‖ uint32be(i) ‖ last
sealed(i)  = AES-256-GCM(fileKey, nonce(i), plaintext chunk, aad = SHA-256(bytes 0 to 13 + n)) ‖ tag
```

- `last` is the byte `0x01` for the final chunk and `0x00` for every other chunk.
- Every chunk except the last holds exactly `chunk` plaintext bytes. The last holds from 0 to `chunk` bytes, so an empty file is one 16-byte chunk.
- A reader decrypts and checks each chunk before it releases that chunk's plaintext.
- A file that ends without a chunk marked last is truncated. Chunks in the wrong order fail their nonce. A changed header fails every chunk.
- A file holds at most 2^32 - 1 chunks.

### Test Vector

| Input | Value |
| --- | --- |
| key ring | `testkey1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE` |
| file key | 32 bytes of `0x03` |
| nonce prefix | 7 bytes of `0x04` |
| slot iv | 12 bytes of `0x05` |
| plaintext | 1500 bytes of `0x61` (`a`), two chunks of 1024 and 476 bytes |

Header JSON, byte for byte:

```json
{"chunk":1024,"cipher":"aes-256-gcm","created":"2026-12-05T00:00:00.000Z","kind":"example-data","meta":{},"nonce":"BAQEBAQEBA","slots":[{"keyId":"testkey1","type":"key","wrapped":"BQUFBQUFBQUFBQUFt7kyGk-kDd0FzHyo9P1G-ObauEdmwKSBM27lHpocyC_tnR7vIIEnPxaSTOHQ4vF8"}]}
```

SHA-256 of the whole file: `1150b3ecd07c506362e374678942c2f4ea70a52ea3daae90d790f3dc70a38a41`.

## Versioning

A change to any byte layout above is a new format version: `tbs2` for sealed values, version byte `2` for files. Readers keep reading version 1. New KDF parameters, new slot types, and new `meta` fields are not new versions; readers skip slot types they do not know.
