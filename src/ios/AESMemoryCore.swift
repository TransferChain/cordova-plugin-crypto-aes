import Foundation
import CryptoKit
import CommonCrypto

/// Shared native memory crypto; no Cordova, storage, network, paths or UI.
/// Borrowed inputs remain owned by the caller. Returned Data transfers ownership;
/// callers wipe it on every exit. Provider-internal heap erasure is not promised.
enum AESMemoryCore {
    struct Failure: Error {
        let code: String
        let message: String
    }

    /// Existing V1 password envelope, authenticated BEFORE any plaintext exists.
    /// No algorithm/version fallback and no arbitrary KDF or file decryption.
    static func decryptPassword(_ input: Data, key: Data, hmacKey: Data) throws -> Data {
        guard key.count == 32, hmacKey.count == 32,
              (81...65617).contains(input.count) else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Invalid password envelope inputs.")
        }
        var envelope = Data(input)
        defer { envelope.resetBytes(in: 0..<envelope.count) }
        guard envelope[0] == 1 else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Unsupported envelope version.")
        }
        var body = envelope.subdata(in: 1..<(envelope.count - 64))
        var tag = envelope.subdata(in: (envelope.count - 64)..<envelope.count)
        defer {
            body.resetBytes(in: 0..<body.count)
            tag.resetBytes(in: 0..<tag.count)
        }
        guard CryptoKit.HMAC<CryptoKit.SHA512>.isValidAuthenticationCode(tag,
            authenticating: body, using: CryptoKit.SymmetricKey(data: hmacKey)) else {
            throw Failure(code: "AUTHENTICATION_FAILED", message: "AES-CTR HMAC authentication failed.")
        }
        var iv = envelope.subdata(in: 1..<17)
        var ciphertext = envelope.subdata(in: 17..<(envelope.count - 64))
        defer {
            iv.resetBytes(in: 0..<iv.count)
            ciphertext.resetBytes(in: 0..<ciphertext.count)
        }
        try checkCounter(iv, ciphertext.count)
        return try ctr(ciphertext, key, iv, false)
    }

    static func checkCounter(_ iv: Data, _ length: Int) throws {
        guard iv.count == 16, length >= 0, length <= Int.max - 15 else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Invalid CTR inputs.")
        }
        var carry = max(0, (length + 15) / 16 - 1)

        for byte in iv.reversed() { carry = (Int(byte) + carry) >> 8 }

        if carry != 0 { throw Failure(code: "INVALID_ARGUMENT", message: "CTR counter would wrap for this data length.") }
    }

    // CryptoKit handles GCM; CommonCrypto handles CTR. CTR alone provides no
    // authentication. Callers requiring HMAC must use the stream interface.
    static func ctr(_ data: Data, _ key: Data, _ iv: Data,
                            _ encrypt: Bool) throws -> Data {
        guard [16, 24, 32].contains(key.count), iv.count == 16 else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Invalid CTR key or IV.")
        }
        try checkCounter(iv, data.count)
        var cryptor: CCCryptorRef?
        let created = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                    CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                    ivBytes.baseAddress, keyBytes.baseAddress, key.count,
                    nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
            }
        }

        guard created == kCCSuccess, let context = cryptor else {
            throw Failure(code: "OPERATION_FAILED", message: "Unable to create AES-CTR context.")
        }

        // Release the CommonCrypto context on every exit, including empty data and
        // errors. Borrowed key/IV pointers from the creation closures must not escape.
        defer { CCCryptorRelease(context) }

        if data.isEmpty { return Data() }

        var output = Data(count: data.count + kCCBlockSizeAES128)
        var moved = 0
        var finalMoved = 0
        let capacity = output.count
        let status = data.withUnsafeBytes { inputBytes in
            output.withUnsafeMutableBytes { outputBytes -> CCCryptorStatus in
                let updated = CCCryptorUpdate(context, inputBytes.baseAddress, data.count,
                                              outputBytes.baseAddress, capacity, &moved)
                if updated != kCCSuccess { return updated }

                return CCCryptorFinal(context, outputBytes.baseAddress!.advanced(by: moved),
                                      capacity - moved, &finalMoved)
            }
        }

        // CTR has no padding, so output length must equal input length. Check both
        // the provider status and byte count before exposing the resulting Data.
        guard status == kCCSuccess, moved + finalMoved == data.count else {
            output.resetBytes(in: 0..<output.count)
            throw Failure(code: "OPERATION_FAILED", message: "Native AES-CTR operation failed.")
        }

        output.count = moved + finalMoved
        return output
    }

    // COMPOSITE DATABASE RECORD (profiles 2 and 3, HKDF-SHA256 + AES-256-GCM)
    // sealRecord/openRecord run, in one native call, the steps the JS layer used to issue
    // as four calls (random salt, random nonce, HKDF, GCM). The envelope is unchanged:
    // profile(1) | version 1 (1) | iterations 0 (4, big-endian) | salt(16) | nonce(12) |
    // ciphertext | GCM tag(16). Profile 1 (PBKDF2) is not served here.
    static let recordHeaderSize = 34
    static let recordOverhead = 50

    /// Salt and nonce are parameters so tests can pin fixed vectors; the plugin supplies
    /// OS-random values. Returns the complete envelope; the caller wipes it.
    static func sealRecord(profile: UInt8, secret: Data, info: Data, plain: Data,
                           salt: Data, nonce: Data) throws -> Data {
        guard profile == 2 || profile == 3, salt.count == 16, nonce.count == 12 else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Invalid record inputs.")
        }
        let key = recordKey(secret, salt, info)
        let sealed = try CryptoKit.AES.GCM.seal(plain, using: key,
            nonce: CryptoKit.AES.GCM.Nonce(data: nonce))
        var record = Data([profile, 1, 0, 0, 0, 0])
        record.append(salt)
        record.append(nonce)
        record.append(sealed.ciphertext)
        record.append(sealed.tag)
        return record
    }

    /// Authenticates before any plaintext exists; a bad tag maps to AUTHENTICATION_FAILED
    /// exactly like the separate GCM decrypt action.
    static func openRecord(profile: UInt8, secret: Data, info: Data, record input: Data) throws -> Data {
        // Re-base slices so absolute indexes below are valid.
        let record = Data(input)
        guard profile == 2 || profile == 3, record.count >= recordOverhead,
              record[0] == profile, record[1] == 1,
              record[2...5].allSatisfy({ $0 == 0 }) else {
            throw Failure(code: "INVALID_ARGUMENT", message: "Invalid record header.")
        }
        let salt = record.subdata(in: 6..<22)
        let nonce = record.subdata(in: 22..<recordHeaderSize)
        let ciphertext = record.subdata(in: recordHeaderSize..<(record.count - 16))
        let tag = record.subdata(in: (record.count - 16)..<record.count)
        let key = recordKey(secret, salt, info)
        do {
            let box = try CryptoKit.AES.GCM.SealedBox(nonce: CryptoKit.AES.GCM.Nonce(data: nonce),
                ciphertext: ciphertext, tag: tag)
            return try CryptoKit.AES.GCM.open(box, using: key)
        } catch {
            throw Failure(code: "AUTHENTICATION_FAILED", message: "AES-GCM authentication failed.")
        }
    }

    // RFC 5869 HKDF-SHA256, 32-byte output: the value the HKDF plugin derives for this input.
    private static func recordKey(_ secret: Data, _ salt: Data, _ info: Data) -> CryptoKit.SymmetricKey {
        return CryptoKit.HKDF<CryptoKit.SHA256>.deriveKey(
            inputKeyMaterial: CryptoKit.SymmetricKey(data: secret), salt: salt,
            info: info, outputByteCount: 32)
    }
}
