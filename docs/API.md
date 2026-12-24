# Usage and API

All examples run inside an async function after Cordova `deviceready`. They call
the public JavaScript module registered by plugin.xml. Consumer functions such
as consumeKey are placeholders supplied by the caller.

## One-shot interface

`CryptoKit.AES.encrypt(options)` returns Promise<{ mode, iv, data, tag? }>.
`decrypt(options)` returns Promise<Uint8Array>. options contains mode (GCM or
CTR), key, data, optional encryption iv, optional aad and GCM tag for decrypt.
Binary fields accept Uint8Array or ArrayBuffer. Use 32-byte keys for AES-256.
GCM uses a 12-byte nonce and 16-byte tag; CTR uses a 16-byte IV. CTR alone does
not authenticate ciphertext. Never reuse an IV with the same key.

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

key, data and consumePlaintext belong to the application. Clean owned input keys
after all operations using them have settled.

## Streaming CTR with HMAC

`open(callback)` owns a native transaction. Its callback receives create,
update, finalize and abort; these are not direct global plugin methods.

```js
const file = await CryptoKit.AES.open(async (transaction) => {
  const id = await transaction.create({ operation: 'encrypt', key, keyHmac })
  await transaction.update(id, chunk)
  return transaction.finalize(id)
})
```

operation may be encrypt or decrypt. update accepts chunks up to 1048576 bytes.
finalize returns a Cordova File reference; the File plugin is required. Await
open before consuming file: native commit transfers ownership only on success.
On failure the transaction rolls back its outputs. Decrypt authenticates HMAC
before exposing the output. abort(id) explicitly removes an active session. The
caller is responsible for deleting successfully committed output files.

## Errors and lifecycle

Handle rejected promises or failure callbacks explicitly. Do not substitute
plaintext, predictable keys or weaker algorithms after failure. Keep caller
buffers valid until async work completes, and wipe only buffers you own.

[Developer guide](../DEVELOPMENT.md) · [Security policy](../SECURITY.md) ·
[README](../README.md)

## Authenticated memory encryption and decryption

`CryptoKit.AES.encryptBytes({key, keyHmac, data})` returns a V1 encrypted
Uint8Array. Keys are exactly 32 bytes each; plaintext is 0–65536 bytes. Native
OS randomness supplies a fresh 16-byte IV. The output is
`01 | IV16 | ciphertext | HMAC-SHA512(IV+ciphertext)` and has 81 bytes overhead.
The caller cannot supply an IV through this API.

`CryptoKit.AES.decryptBytes({key, keyHmac, data})` accepts that complete
envelope (81–65617 bytes) and returns authenticated plaintext as Uint8Array.
Only version 01 is accepted. Both platforms revalidate lengths, authenticate the
complete IV+ciphertext before CTR, and reject counter wrap. These operations use
memory only: no temporary file, stream transaction or File plugin is required.
The existing GCM/CTR one-shot and file-streaming APIs are unchanged.

Bridge order is key/keyHmac/data as top-level binary arguments. Owned snapshots
contain only visible view ranges and are wiped after native settlement; caller
buffers are preserved. Malformed native output is rejected and wiped where
possible. Callers wipe successful plaintext and owned keys in finally after all
consumers finish. Provider, Cordova transport and immutable internal copies
cannot be guaranteed erased. Do not put raw keys in logs, state or caches.

Refresh installed JS/native plugin sources together before using these actions;
missing actions reject without fallback. Host bridge tests, independent Go
vectors and real Android-source JVM checks passed. This is not Android device
execution. iOS source and XCTest cases are prepared; macOS/Xcode compilation and
execution remain pending.

Android `cordova/exec` rewrites top-level binary arguments to base64 in place.
Memory-result length is captured before dispatch, while independently owned
snapshots remain tracked for cleanup. Returned native Files also carry a
nonenumerable, read-only `nativeURL` from native finalize. Keep `localURL` for
FileReader; use the native URL to resolve a committed output for removal. This
avoids Cordova File's URL guard rejecting a WebView-origin URL containing a
development-server port. If the native URL cannot be retained, finalization
rejects and the transaction rolls back. No vendor patch or URL reconstruction is
required.
