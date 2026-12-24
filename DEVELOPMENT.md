# TransferChain AES — developer guide

**Version:** 1.0.0. Runs GCM, CTR or `ctr-with-hmac` through the same interface.
The caller supplies the key; the plugin does not store it in Keystore/Keychain.
[Installation and usage](README.md).

## Source map

| File                            | Reason to change                                    |
| ------------------------------- | --------------------------------------------------- |
| [www/AES.js](www/AES.js)        | Argument order, binary views, multipart results     |
| [Android](src/android/AES.java) | javax.crypto, native validation, CTR counter checks |
| [iOS](src/ios/AES.swift)        | CryptoKit GCM / CommonCrypto CTR                    |
| [plugin.xml](plugin.xml)        | Native feature, class and JS global registration    |

## Usage

```js
const encrypted = await CryptoKit.AES.encrypt({ mode: 'GCM', key, data })
let plain
try {
  plain = await CryptoKit.AES.decrypt({
    mode: 'GCM', key, iv: encrypted.iv, data: encrypted.data,
    tag: encrypted.tag
  })
  await consumePlaintext(plain)
} finally {
  plain?.fill(0)
}
```

The example runs after deviceready. Inputs and consumer functions are supplied
by the caller; owned secret buffers are cleared when the operation finishes.
Details: [API](docs/API.md).

deviceready is required. AAD is additional data that is not encrypted but is
authenticated by the tag; for example, it can bind a record identity/version.
Decrypt must receive the same AAD. The result does not contain AAD; the storage
format must define it separately.

## Parameter and result contract

| Field          | GCM                                             | CTR                  |
| -------------- | ----------------------------------------------- | -------------------- |
| mode           | 'GCM'                                           | 'CTR'                |
| key            | 16, 24 or 32 bytes                              | 16, 24 or 32 bytes   |
| data           | 0–1,048,576 bytes                               | 0–1,048,576 bytes    |
| iv             | 12 bytes                                        | 16 bytes             |
| aad            | Optional; 0–1,048,576 bytes                     | Not accepted         |
| tag            | 16 bytes on decrypt; cannot be an encrypt input | Not accepted         |
| encrypt result | { mode, iv, data, tag }                         | { mode, iv, data }   |
| decrypt result | Uint8Array plaintext                            | Uint8Array plaintext |

Binary fields accept Uint8Array/ArrayBuffer. Native code generates a fresh
random IV if encrypt receives none. Decrypt requires an IV. The data ciphertext
length equals plaintext length; the GCM tag travels separately. Empty plaintext
is valid.

GCM authenticates integrity; altered data, AAD or tag rejects with
AUTHENTICATION_FAILED without returning plaintext. CTR does not provide
integrity: successful decryption of modified ciphertext does not mean the
plaintext is authenticated.

## Bridge and native operation

### Streaming mode: ctr-with-hmac

GCM/CTR encrypt/decrypt methods are unchanged. Use the streaming API directly
through CryptoKit.AES.open:

```js
const file = await CryptoKit.AES.open(async (transaction) => {
  const id = await transaction.create({ operation: 'encrypt', key, keyHmac })

  await transaction.update(id, chunk1)
  await transaction.update(id, chunk2)
  return transaction.finalize(id)
})
```

The same interface accepts 'decrypt'. finalize returns a Cordova File object; it
is neither a FileEntry nor a Blob loading the whole file into RAM.
transaction.abort(id) closes the session. Every create session must be finalized
or aborted before leaving the block. Callback/native errors or commit failure
roll back transaction outputs. A finalized file becomes the caller's
responsibility only after open returns successfully; delete it through
cordova-plugin-file when finished. Finalized files in successful transactions
are not automatically deleted; for temporary use, abort cannot be applied to an
already finalized session before leaving the block: transaction rollback is
required.

key: 16/24/32 bytes. keyHmac: 1–1,048,576 bytes; 64 random bytes are recommended
for a new key. Use independent keys. An update is at most 1 MiB; total stream
plaintext is at most 1 GiB. At most 16 open transactions/sessions are allowed.
create generates a random IV; no caller-supplied IV is accepted. Wire format is
Go-compatible: 0x01 | IV(16) | ciphertext | HMAC-SHA512(IV + ciphertext)(64).
The version is not included in the MAC; only 0x01 is accepted. Empty plaintext
is valid.

Encrypt writes chunks to a file using native cipher/MAC state. Decrypt separates
the 17-byte header and final 64-byte tag; ciphertext is written to a private
cache file. finalize does not produce plaintext before authenticating the MAC.
After verification, a second pass uses a 16 KiB buffer. Java uses
Mac/MessageDigest.isEqual; Swift uses CryptoKit incremental HMAC and
MessageAuthenticationCode equality (safeCompare), with CommonCrypto CTR. Do not
convert the tag to Data and add an ordinary Data == comparison in Swift.

Native stream actions:

| Action            | Arguments                                                          | Result                                     |
| ----------------- | ------------------------------------------------------------------ | ------------------------------------------ |
| open              | []                                                                 | transactionID                              |
| create            | [{transactionID, operation}, key ArrayBuffer, keyHmac ArrayBuffer] | sessionID                                  |
| update            | [sessionID, data ArrayBuffer]                                      | acknowledgement                            |
| finalize          | [sessionID]                                                        | File URL; JS resolves it to a Cordova File |
| abort             | [sessionID]                                                        | acknowledgement                            |
| commit / rollback | [transactionID]                                                    | acknowledgement                            |

The JS open callback manages commit/rollback. Native serial queues protect
stream state; Android uses the Cordova thread pool, iOS a private serial queue.
Key/intermediate byte buffers are wiped and the CommonCrypto context is
released. These tests do not prove wiping of all inaccessible provider or GC
internal copies; merely dropping references is not claimed as wiping.

### Positional Cordova arguments

Cordova service: AES; action: encrypt/decrypt. Arguments are positional:

| Index | Content                            |
| ----- | ---------------------------------- |
| 0     | { mode } metadata                  |
| 1     | key ArrayBuffer                    |
| 2     | data ArrayBuffer                   |
| 3     | iv ArrayBuffer or null for encrypt |
| 4     | aad ArrayBuffer or null            |
| 5     | tag ArrayBuffer or null            |

These six arguments apply only to existing GCM/CTR encrypt/decrypt actions.
Cordova manages binary transport.

The native encrypt callback returns multipart mode, iv, data, tag in that order.
For CTR, the final part is null; JS does not add a tag field to the result.
Changing this order requires coordinated changes to both platforms and the www
bridge.

Android uses AES/GCM/NoPadding and AES/CTR/NoPadding. The GCM provider's
combined ciphertext+tag output is split for the bridge and rejoined before
decrypt. iOS uses CryptoKit for GCM and CommonCrypto for CTR. CTR uses a 128-bit
big-endian counter; counter overflow during the operation is rejected. Work runs
in the native background layer.

## Security and error handling

- Do not reuse GCM IVs or CTR counter ranges with the same key. When supplying
  an IV externally, the caller owns uniqueness across calls.
- Fixed IVs are only for known test vectors. Do not replace default automatic IV
  generation with a constant for application convenience.
- Native code rechecks key size; the JS 16–32 range check alone does not make a
  17-byte key valid.
- Temporary buffers are wiped where possible. Callers manage their key/result
  array lifetimes; full erasure of native provider copies is not guaranteed.
- INVALID_ARGUMENT, AUTHENTICATION_FAILED, RESOURCE_LIMIT and OPERATION_FAILED
  are native error codes. Do not add keys to error payloads.

## Change and test workflow

For example, changing tag format affects more than a JSON field: Android doFinal
format, the iOS sealed box, multipart order, JS result conversion and stored
data versions are all involved. Preserve the existing 16-byte contract.

[Bridge tests](tests/js/bridge.test.js),
[Java vectors](tests/native/AESTests.java),
[Go reference](tests/reference/main.go) and
[fixture](tests/fixtures/aes-ctr-hmac-vectors.json) are included in the plugin.
Test setup: [TESTING](docs/TESTING.md).

Preserve NIST GCM/CTR, tamper, counter wrap, all three key sizes, empty data,
streaming rollback and multipart order. Do not accept fixture changes without
protocol review. Host results are not device verification.

## Authenticated memory path

The additive encryptBytes/decryptBytes actions share the existing V1 CTR/HMAC
wire format, use 32-byte AES and HMAC keys and cap plaintext at 64 KiB. Native
key/IV/input/output ownership is operation-local; no file registry is involved.
Encryption generates its IV through OS randomness; decryption verifies the MAC
before creating plaintext. See [API](docs/API.md) for exact bounds and
ownership.

Expanded checks include independent Go memory vectors, native memory/file
interoperability, exhaustive bit mutation, truncation/extension, invalid
versions/keys/types/counts, counter wrap, IV uniqueness and concurrent calls.
See [TESTING](docs/TESTING.md). Android-source JVM execution passed; Android
device and iOS compilation/execution remain separate pending acceptance gates.

## Composite database record (sealRecord / openRecord)

The additive sealRecord/openRecord actions serve database record profiles 2
(mnemonic) and 3 (token) in ONE bridge call instead of random, random, HKDF and
GCM (seal, 4 calls) or HKDF and GCM (open, 2 calls). They change no algorithm
and no byte: the envelope stays
`profile | 1 | 0x00000000 | salt(16) | nonce(12) | ciphertext | GCM tag(16)`,
the key is HKDF-SHA256(secret, salt, info, 32) and the cipher is AES-256-GCM
without AAD. Profile 1 (PBKDF2) is not served; it keeps the multi-call path.

| Action     | Positional arguments                                     | Result             |
| ---------- | -------------------------------------------------------- | ------------------ |
| sealRecord | [{profile}, secret 1–1048576, info 0–65536, plain 0–1 MiB] | envelope bytes     |
| openRecord | [{profile}, secret 1–1048576, info 0–65536, envelope]    | plaintext bytes    |

The envelope is 50 bytes longer than the plaintext. Native generates salt and
nonce from OS randomness (SecureRandom / SecRandomCopyBytes). openRecord checks
the header (profile equals the argument, version 1, zero iterations) before
deriving a key; a bad tag is AUTHENTICATION_FAILED and no plaintext exists
before that check, exactly like the separate GCM action. Bounds mirror the HKDF
and GCM actions, so rejections keep INVALID_ARGUMENT. JS exposes
`CryptoKit.AES.sealRecord/openRecord`; their absence (older native builds)
tells the app to use the multi-call path. All AES GCM/CTR byte rules still
apply: tests compare the actions with the multi-call path on fixed vectors,
and both directions must open each other's output.

Tests: bridge tests (argument order, snapshot wipe, bounds, malformed result),
[Java vectors](tests/native/AESTests.java) `compositeRecord` and
[Swift core tests](tests/ios/AESMemoryCoreTests.swift) use the same independent
Node vectors. Android and iOS execution remain separate acceptance gates.
