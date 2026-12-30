import CryptoKit
import Foundation
import XCTest
@testable import RelayE2EE

private struct TestVectors: Decodable {
    struct EnvelopeVector: Decodable {
        let name: String
        let hkdfInfo: String
        let recipientPrivateScalarB64: String
        let recipientPublicKeyX963B64: String
        let ephemeralPrivateScalarB64: String
        let ephemeralPublicKeyX963B64: String
        let nonceB64: String
        let plaintext: String
        let expectedEnvelopeB64: String
    }

    struct SafetyNumberVector: Decodable {
        let name: String
        let localPublicKeyB64: String
        let remotePublicKeyB64: String
        let localIdentityKeyB64: String?
        let remoteIdentityKeyB64: String?
        let expectedSafetyNumber: String
    }

    struct RawSignatureVector: Decodable {
        let senderPublicKeyX963B64: String
        let messageUtf8: String
        let signatureP1363B64: String
    }

    struct PayloadModel: Decodable {
        let messageId: String
        let sentAtMs: Int64
        let recipientPublicKeyX963B64: String
        let body: String
    }

    struct SignedPayloadVector: Decodable {
        let senderPublicKeyX963B64: String
        let payload: PayloadModel
        let canonicalUtf8: String
        let signatureP1363B64: String
    }

    struct SignatureVectors: Decodable {
        let rawEcdsaP256: RawSignatureVector
        let signedPayloadV1: SignedPayloadVector
    }

    let schemaVersion: Int
    let envelopeVectors: [EnvelopeVector]
    let safetyNumberVectors: [SafetyNumberVector]
    let signatureVectors: SignatureVectors
}

final class RelayE2EETests: XCTestCase {
    private let crypto = RelayCrypto()

    private func loadVectors() throws -> TestVectors {
        let fileURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // RelayE2EETests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("vectors/test-vectors.json")
        let data = try Data(contentsOf: fileURL)
        return try JSONDecoder().decode(TestVectors.self, from: data)
    }

    // MARK: - Shared Cross-Platform Envelope Vectors

    func testSharedEnvelopeVectorsByteForByte() throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.envelopeVectors.count, 4)

        for v in vectors.envelopeVectors {
            let recipientScalar = try XCTUnwrap(Data(base64Encoded: v.recipientPrivateScalarB64))
            let recipientPriv = try P256.KeyAgreement.PrivateKey(rawRepresentation: recipientScalar)
            XCTAssertEqual(
                crypto.publicKeyX963B64(for: recipientPriv),
                v.recipientPublicKeyX963B64,
                "recipient X9.63 public key mismatch for \(v.name)"
            )

            let ephemeralScalar = try XCTUnwrap(Data(base64Encoded: v.ephemeralPrivateScalarB64))
            let ephemeralPriv = try P256.KeyAgreement.PrivateKey(rawRepresentation: ephemeralScalar)
            XCTAssertEqual(
                crypto.publicKeyX963B64(for: ephemeralPriv),
                v.ephemeralPublicKeyX963B64,
                "ephemeral X9.63 public key mismatch for \(v.name)"
            )

            let nonce = try XCTUnwrap(Data(base64Encoded: v.nonceB64))

            // Encrypt deterministically and assert exact byte-for-byte match with WebCrypto.
            let produced = try crypto.encryptDeterministic(
                plaintext: v.plaintext,
                recipientPublicKeyX963B64: v.recipientPublicKeyX963B64,
                ephemeralPrivateKey: ephemeralPriv,
                nonce: nonce,
                hkdfInfo: v.hkdfInfo
            )
            XCTAssertEqual(produced, v.expectedEnvelopeB64, "encrypt mismatch for \(v.name)")

            // Decrypt the pinned WebCrypto envelope and assert exact plaintext match.
            let decrypted = try crypto.decrypt(
                envelopeB64: v.expectedEnvelopeB64,
                recipientPrivateKey: recipientPriv,
                hkdfInfo: v.hkdfInfo
            )
            XCTAssertEqual(decrypted, v.plaintext, "decrypt mismatch for \(v.name)")
        }
    }

    func testRoundTripEmptyAsciiAndUnicode() throws {
        let (priv, pubB64) = crypto.generateKeyPair()
        for text in ["", "hello world", "日本語テスト 🔐✨\nline two"] {
            let envelope = try crypto.encrypt(plaintext: text, recipientPublicKeyX963B64: pubB64)
            let raw = try XCTUnwrap(Data(base64Encoded: envelope))
            XCTAssertEqual(raw.first, 0x04)
            XCTAssertEqual(raw.count, RelayCrypto.minEnvelopeBytes + Data(text.utf8).count)
            XCTAssertEqual(try crypto.decrypt(envelopeB64: envelope, recipientPrivateKey: priv), text)
        }
    }

    func testFreshEphemeralKeyPerMessage() throws {
        let (_, pubB64) = crypto.generateKeyPair()
        let a = try crypto.encrypt(plaintext: "same", recipientPublicKeyX963B64: pubB64)
        let b = try crypto.encrypt(plaintext: "same", recipientPublicKeyX963B64: pubB64)
        XCTAssertNotEqual(a, b)
    }

    func testTamperDetectionAndWrongKey() throws {
        let (priv, pubB64) = crypto.generateKeyPair()
        let (wrongPriv, _) = crypto.generateKeyPair()
        let envelope = try crypto.encrypt(plaintext: "integrity matters", recipientPublicKeyX963B64: pubB64)
        let original = try XCTUnwrap(Data(base64Encoded: envelope))

        for pos in [0, 1, 32, RelayCrypto.publicKeyX963Bytes, RelayCrypto.publicKeyX963Bytes + RelayCrypto.nonceBytes, original.count - 1] {
            var tampered = original
            tampered[pos] ^= 0xFF
            XCTAssertThrowsError(
                try crypto.decrypt(envelopeB64: tampered.base64EncodedString(), recipientPrivateKey: priv)
            )
        }

        XCTAssertThrowsError(try crypto.decrypt(envelopeB64: envelope, recipientPrivateKey: wrongPriv))
        XCTAssertThrowsError(try crypto.decrypt(envelopeB64: envelope, recipientPrivateKey: priv, hkdfInfo: "wrong-domain"))
        XCTAssertThrowsError(try crypto.decrypt(envelopeB64: "AAAA", recipientPrivateKey: priv))
        XCTAssertThrowsError(try crypto.encrypt(plaintext: "hi", recipientPublicKeyX963B64: "AAAA"))
    }

    // MARK: - Shared Cross-Platform Safety Number Vectors

    func testSharedSafetyNumberVectors() throws {
        let vectors = try loadVectors()
        for v in vectors.safetyNumberVectors {
            let forward = SafetyNumber.compute(
                localPublicKeyB64: v.localPublicKeyB64,
                remotePublicKeyB64: v.remotePublicKeyB64,
                localIdentityKeyB64: v.localIdentityKeyB64,
                remoteIdentityKeyB64: v.remoteIdentityKeyB64
            )
            let reversed = SafetyNumber.compute(
                localPublicKeyB64: v.remotePublicKeyB64,
                remotePublicKeyB64: v.localPublicKeyB64,
                localIdentityKeyB64: v.remoteIdentityKeyB64,
                remoteIdentityKeyB64: v.localIdentityKeyB64
            )
            XCTAssertEqual(forward, v.expectedSafetyNumber, "safety number mismatch for \(v.name)")
            XCTAssertEqual(reversed, v.expectedSafetyNumber, "safety number symmetry mismatch for \(v.name)")
        }

        XCTAssertNil(SafetyNumber.compute(localPublicKeyB64: "", remotePublicKeyB64: "AAAA"))
        XCTAssertNil(SafetyNumber.compute(localPublicKeyB64: "not!base64", remotePublicKeyB64: "AAAA"))
    }

    // MARK: - Shared Cross-Platform ECDSA P-256 Signature Vectors

    func testSharedSignatureVectors() throws {
        let vectors = try loadVectors()
        let raw = vectors.signatureVectors.rawEcdsaP256

        XCTAssertTrue(
            RelaySignature.verify(
                signatureP1363B64: raw.signatureP1363B64,
                bytes: Data(raw.messageUtf8.utf8),
                publicKeyX963B64: raw.senderPublicKeyX963B64
            )
        )
        XCTAssertFalse(
            RelaySignature.verify(
                signatureP1363B64: raw.signatureP1363B64,
                bytes: Data((raw.messageUtf8 + "!").utf8),
                publicKeyX963B64: raw.senderPublicKeyX963B64
            )
        )

        let sp = vectors.signatureVectors.signedPayloadV1
        let payload = SignedPayload(
            messageId: sp.payload.messageId,
            sentAtMs: sp.payload.sentAtMs,
            recipientPublicKeyX963B64: sp.payload.recipientPublicKeyX963B64,
            body: sp.payload.body
        )
        XCTAssertEqual(
            String(decoding: RelaySignature.canonicalSignedPayload(payload), as: UTF8.self),
            sp.canonicalUtf8
        )
        XCTAssertTrue(
            RelaySignature.verify(
                signatureP1363B64: sp.signatureP1363B64,
                payload: payload,
                senderPublicKeyX963B64: sp.senderPublicKeyX963B64
            )
        )

        let (_, otherRecipientPub) = crypto.generateKeyPair()
        let substituted = SignedPayload(
            messageId: sp.payload.messageId,
            sentAtMs: sp.payload.sentAtMs,
            recipientPublicKeyX963B64: otherRecipientPub,
            body: sp.payload.body
        )
        XCTAssertFalse(
            RelaySignature.verify(
                signatureP1363B64: sp.signatureP1363B64,
                payload: substituted,
                senderPublicKeyX963B64: sp.senderPublicKeyX963B64
            )
        )
    }

    func testSignatureRoundTrip() throws {
        let (senderPriv, senderPub) = RelaySignature.generateSigningKeyPair()
        let (_, otherPub) = RelaySignature.generateSigningKeyPair()
        let (_, recipientPub) = crypto.generateKeyPair()
        let payload = SignedPayload(
            messageId: "swift-msg-1",
            sentAtMs: 1_767_123_456_789,
            recipientPublicKeyX963B64: recipientPub,
            body: "Signed with CryptoKit P-256."
        )
        let sig = try RelaySignature.sign(payload: payload, privateKey: senderPriv)
        XCTAssertEqual(Data(base64Encoded: sig)?.count, RelaySignature.rawSignatureBytes)
        XCTAssertTrue(RelaySignature.verify(signatureP1363B64: sig, payload: payload, senderPublicKeyX963B64: senderPub))
        XCTAssertFalse(RelaySignature.verify(signatureP1363B64: sig, payload: payload, senderPublicKeyX963B64: otherPub))
    }
}
