import Foundation
import CryptoKit
import XCTest

final class AESMemoryCoreTests: XCTestCase {
    private let key = Data(repeating: 3, count: 32)
    private let mac = Data(repeating: 4, count: 32)
    // Independent Node/OpenSSL AES-256-CTR + HMAC-SHA512 synthetic vector.
    private let vector = "0100112233445566778899aabbccddeeff644f81c196c5ea4d2964f7241ccacfea9ae491cb58bf0742e430fd08510d012e55784e1a46ad0fae4ac7c90b31b02e3fdc68affed5da8ebd9c3316074a268521e19bb76891ddd6ccf0bcdd57d3a19655f3b021"
    private func unhex(_ value: String) -> Data {
        let bytes = Array(value)
        return Data(stride(from: 0, to: bytes.count, by: 2).map {
            UInt8(String(bytes[$0...($0 + 1)]), radix: 16)!
        })
    }
    private func rejects(_ envelope: Data, key: Data? = nil, mac: Data? = nil,
                         code: String) {
        XCTAssertThrowsError(try AESMemoryCore.decryptPassword(envelope,
            key: key ?? self.key, hmacKey: mac ?? self.mac)) {
            XCTAssertEqual(($0 as? AESMemoryCore.Failure)?.code, code)
        }
    }
    private func seal(_ plaintext: Data, iv: Data = Data(repeating: 0, count: 16)) throws -> Data {
        var body = iv
        body.append(try AESMemoryCore.ctr(plaintext, key, iv, true))
        var output = Data([1])
        output.append(body)
        output.append(contentsOf: CryptoKit.HMAC<CryptoKit.SHA512>.authenticationCode(
            for: body, using: CryptoKit.SymmetricKey(data: mac)))
        return output
    }

    func testIndependentPasswordVectorAndBorrowedOwnership() throws {
        let input = unhex(vector), original = input
        var output = try AESMemoryCore.decryptPassword(input, key: key, hmacKey: mac)
        XCTAssertEqual(String(decoding: output, as: UTF8.self), "Password=>synthetic")
        output.resetBytes(in: 0..<output.count)
        XCTAssertEqual(input, original)
        XCTAssertEqual(key, Data(repeating: 3, count: 32))
        XCTAssertEqual(mac, Data(repeating: 4, count: 32))
    }

    func testTamperingAndWrongMacFailBeforePlaintext() {
        let original = unhex(vector)
        for offset in [1, 16, 17, 35, original.count - 1] {
            var changed = original
            changed[offset] ^= 1
            rejects(changed, code: "AUTHENTICATION_FAILED")
        }
        rejects(original, mac: Data(repeating: 5, count: 32), code: "AUTHENTICATION_FAILED")
        var version = original
        version[0] = 2
        rejects(version, code: "INVALID_ARGUMENT")
    }

    func testBoundsAndExistingEmptyEnvelopeSemantics() throws {
        for size in [0, 80, 65618] { rejects(Data(count: size), code: "INVALID_ARGUMENT") }
        let input = unhex(vector)
        rejects(input, key: Data(count: 31), code: "INVALID_ARGUMENT")
        rejects(input, mac: Data(count: 33), code: "INVALID_ARGUMENT")
        XCTAssertEqual(try AESMemoryCore.decryptPassword(seal(Data()), key: key, hmacKey: mac), Data())
        let limit = Data(repeating: 7, count: 65536)
        var output = try AESMemoryCore.decryptPassword(seal(limit), key: key, hmacKey: mac)
        XCTAssertEqual(output, limit)
        output.resetBytes(in: 0..<output.count)
    }

    func testAuthenticatedCounterWrapStillRejected() throws {
        let iv = Data(repeating: 255, count: 16)
        var body = iv
        body.append(Data(repeating: 9, count: 17))
        var envelope = Data([1])
        envelope.append(body)
        envelope.append(contentsOf: CryptoKit.HMAC<CryptoKit.SHA512>.authenticationCode(
            for: body, using: CryptoKit.SymmetricKey(data: mac)))
        rejects(envelope, code: "INVALID_ARGUMENT")
        XCTAssertThrowsError(try AESMemoryCore.checkCounter(iv, Int.max))
        XCTAssertThrowsError(try AESMemoryCore.checkCounter(iv, -1))
    }

    func testExistingNistCounterModeCompatibility() throws {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c")
        let iv = unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        let plain = unhex("6bc1bee22e409f96e93d7e117393172a")
        let cipher = unhex("874d6191b620e3261bef6864990db6ce")
        XCTAssertEqual(try AESMemoryCore.ctr(plain, key, iv, true), cipher)
        XCTAssertEqual(try AESMemoryCore.ctr(cipher, key, iv, false), plain)
        XCTAssertThrowsError(try AESMemoryCore.ctr(plain, Data(count: 15), iv, false))
        XCTAssertThrowsError(try AESMemoryCore.ctr(plain, key, Data(count: 15), false))
    }

    func testSlicedDataDoesNotCrashOrMutateCaller() throws {
        let padded = Data([99]) + unhex(vector)
        let slice = padded.dropFirst()
        var output = try AESMemoryCore.decryptPassword(slice, key: key, hmacKey: mac)
        XCTAssertEqual(String(decoding: output, as: UTF8.self), "Password=>synthetic")
        output.resetBytes(in: 0..<output.count)
        XCTAssertEqual(padded.first, 99)
    }

    // Composite database record: independent Node HKDF-SHA256 + AES-256-GCM vectors with
    // fixed salt 01..10 and nonce a0..ab. sealRecord must reproduce them byte for byte.
    func testCompositeRecordMatchesIndependentVectorsAndRoundTrips() throws {
        let secret = Data("synthetic secret fixture".utf8)
        let plain = Data("synthetic record fixture 🔐".utf8)
        let salt = Data((1...16).map { UInt8($0) })
        let nonce = Data((0..<12).map { UInt8(0xa0 + $0) })
        let infos = ["TransferChain Pass/database-record/mnemonic/hkdf-sha256/v1",
                     "TransferChain Pass/database-record/user-identity-two/hkdf-sha256/v1"]
        let vectors = [
            "AgEAAAAAAQIDBAUGBwgJCgsMDQ4PEKChoqOkpaanqKmqq8r3ljrS0SVwNtMqB//Ihq/nA4dOq8t7aTHkfe+NcNnQr4wrUdpuRA7iLuBl2A==",
            "AwEAAAAAAQIDBAUGBwgJCgsMDQ4PEKChoqOkpaanqKmqq+5+TGNHljbtS5dgVu1X91eJZrrS7mgzFeWcTdiOmoehuOTfxsIQqqajyQqQHg=="]
        for index in 0..<2 {
            let profile = UInt8(index + 2), info = Data(infos[index].utf8)
            let vector = Data(base64Encoded: vectors[index])!
            XCTAssertEqual(try AESMemoryCore.sealRecord(profile: profile, secret: secret,
                info: info, plain: plain, salt: salt, nonce: nonce), vector)
            XCTAssertEqual(try AESMemoryCore.openRecord(profile: profile, secret: secret,
                info: info, record: vector), plain)
            var tampered = vector
            tampered[tampered.count - 1] ^= 1
            XCTAssertThrowsError(try AESMemoryCore.openRecord(profile: profile, secret: secret,
                info: info, record: tampered)) {
                XCTAssertEqual(($0 as? AESMemoryCore.Failure)?.code, "AUTHENTICATION_FAILED")
            }
            XCTAssertThrowsError(try AESMemoryCore.openRecord(profile: profile, secret: Data("wrong".utf8),
                info: info, record: vector)) {
                XCTAssertEqual(($0 as? AESMemoryCore.Failure)?.code, "AUTHENTICATION_FAILED")
            }
            var version = vector
            version[1] = 2
            XCTAssertThrowsError(try AESMemoryCore.openRecord(profile: profile, secret: secret,
                info: info, record: version)) {
                XCTAssertEqual(($0 as? AESMemoryCore.Failure)?.code, "INVALID_ARGUMENT")
            }
            XCTAssertThrowsError(try AESMemoryCore.openRecord(profile: profile, secret: secret,
                info: info, record: vector.prefix(49))) {
                XCTAssertEqual(($0 as? AESMemoryCore.Failure)?.code, "INVALID_ARGUMENT")
            }
        }
        XCTAssertThrowsError(try AESMemoryCore.sealRecord(profile: 1, secret: secret, info: Data(),
            plain: plain, salt: salt, nonce: nonce))
    }
}
