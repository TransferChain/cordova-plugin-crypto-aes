# Test layout and verification

Paths below are relative to the plugin root. Run tests in a disposable Cordova
test host containing this plugin; never use production credentials.

## JavaScript bridge tests

With Node.js and Mocha available in your development toolchain, run from the
plugin root:

```sh
pnpm exec mocha --no-config tests/js/bridge.test.js
```

These tests load the shipped www bridge with mocked Cordova callbacks. They
check JavaScript contracts and do not execute Android or iOS cryptography.

## Android and iOS

- tests/android/ contains Android instrumentation sources. Configure the test
  host with Cordova, the plugin and AndroidX test dependencies, and add these
  sources to its androidTest source set. Build and execute the selected
  instrumentation suite on an emulator or device.
- tests/ios/ contains XCTest sources and test support. Configure a Cordova test
  host and the required support module in Xcode, include the plugin sources and
  run the selected suite on macOS with a simulator or device.

The package provides test sources, not a standalone Gradle/Xcode test project or
application-level runner commands. Check the imports and support files when
configuring your host. Compilation and test-source preparation are not proof of
execution. Run validation jobs serially.

Java host suites in tests/native/ require Cordova/Android test doubles and
platform dependencies supplied by the harness. They do not run directly with
Mocha. Preserve vector, boundary and failure-path coverage during changes.

Streaming File results also require cordova-plugin-file in the test host. The Go
reference in tests/reference/main.go reads the bundled vector file:

```sh
go run tests/reference/main.go
```

Use Go 1.27 or later. The optional --write flag regenerates fixtures and must
only be used when intentionally updating reviewed protocol vectors.

See [README security results](../README.md#security) for recorded validation and
its limits, and [DEVELOPMENT.md](../DEVELOPMENT.md) for native invariants.

## Authenticated memory regressions

Bridge tests also cover decryptBytes exact key/envelope bounds, visible-range
snapshots, caller preservation, transport cleanup on success/failure and
malformed native outputs. AESTests.java adds direct-native memory envelopes
at0/1/15/16/17/16384/65536 plaintext bytes, IV/tag/version tampering, wrong MAC
keys, invalid types/counts/sizes and boundary rejection. It uses real Java
AES/HMAC providers with Cordova host doubles. No memory-only test creates a
plaintext file. Existing streaming vector/rollback checks remain enabled.
Android-source JVM execution passed; this is not Android device execution. iOS
source has the corresponding action but requires macOS/Xcode validation.

The memory encryptBytes companion now has bridge/native boundary tests too. The
Go reference validates 12 existing stream vectors and 9 new 32-byte-key memory
vectors. Native tests reject every single-bit mutation of a 98-byte envelope,
every truncation, appended bytes, all 255 unsupported versions, wrong MAC-key
bytes and an authenticated counter-wrap envelope. They also test fresh IVs, 16
concurrent native calls and bidirectional memory/file interoperability through
64 KiB. iOS has prepared XCTest boundary/roundtrip/tamper cases, unrun.

`tests/android/AESMemoryPluginTest.java` needs the memory vectors in
`tests/fixtures/` as androidTest assets. It checks 13 boundary sizes, independent
vectors, single-bit mutations, truncated prefixes, malformed native arguments,
wrong MAC keys, fresh IVs and concurrent calls.

Regression tests reproduce Android exec's in-place base64 mutation and the
ported WebView File URL cleanup failure before their fixes. They verify
preserved caller buffers, snapshot wiping, authoritative native URL retention,
invalid URL rejection and rollback when File reference metadata cannot be
attached.
