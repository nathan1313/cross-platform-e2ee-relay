import Foundation
import CryptoKit

public struct SignedPayload: Equatable, Sendable {
    public let messageId: String
    public let sentAtMs: Int64
    public let recipientPublicKeyX963B64: String
    public let body: String

    public init(
        messageId: String,
        sentAtMs: Int64,
        recipientPublicKeyX963B64: String,
        body: String
    ) {
        self.messageId = messageId
        self.sentAtMs = sentAtMs
        self.recipientPublicKeyX963B64 = recipientPublicKeyX963B64
        self.body = body
    }
}

/// Cross-platform ECDSA P-256 sender authentication using IEEE P1363 raw signatures (`r || s`, 64 bytes).
///
/// Byte-compatible with TypeScript WebCrypto (`ECDSA` / `P-256` / `SHA-256`) and
/// Kotlin/JVM JCA (`SHA256withECDSA` converted between DER and IEEE P1363).
public enum RelaySignature {
    public static let signedPayloadDomainV1 = "RELAY-E2EE-SIG-V1"
    public static let rawSignatureBytes = 64

    /// Generates a fresh P-256 ECDSA signing keypair.
    public static func generateSigningKeyPair() -> (privateKey: P256.Signing.PrivateKey, publicKeyX963B64: String) {
        let key = P256.Signing.PrivateKey()
        return (key, key.publicKey.x963Representation.base64EncodedString())
    }

    /// Canonical UTF-8 bytes binding message ID, timestamp, recipient public key, and body.
    public static func canonicalSignedPayload(_ payload: SignedPayload) -> Data {
        Data("\(signedPayloadDomainV1)\n\(payload.messageId)\n\(payload.sentAtMs)\n\(payload.recipientPublicKeyX963B64)\n\(payload.body)".utf8)
    }

    /// Signs arbitrary bytes with ECDSA P-256 + SHA-256, returning Base64 of the 64-byte IEEE P1363 `r || s` signature.
    public static func sign(bytes: Data, privateKey: P256.Signing.PrivateKey) throws -> String {
        let signature = try privateKey.signature(for: bytes)
        return signature.rawRepresentation.base64EncodedString()
    }

    /// Verifies a Base64 64-byte IEEE P1363 signature against a Base64 65-byte uncompressed X9.63 public key.
    public static func verify(
        signatureP1363B64: String,
        bytes: Data,
        publicKeyX963B64: String
    ) -> Bool {
        guard let pubData = Data(base64Encoded: publicKeyX963B64),
              pubData.count == RelayCrypto.publicKeyX963Bytes,
              pubData.first == 0x04,
              let sigData = Data(base64Encoded: signatureP1363B64),
              sigData.count == rawSignatureBytes,
              let publicKey = try? P256.Signing.PublicKey(x963Representation: pubData),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: sigData) else {
            return false
        }
        return publicKey.isValidSignature(signature, for: bytes)
    }

    /// Signs a canonical `SignedPayload`.
    public static func sign(payload: SignedPayload, privateKey: P256.Signing.PrivateKey) throws -> String {
        try sign(bytes: canonicalSignedPayload(payload), privateKey: privateKey)
    }

    /// Verifies a canonical `SignedPayload` against the sender's P-256 public key.
    public static func verify(
        signatureP1363B64: String,
        payload: SignedPayload,
        senderPublicKeyX963B64: String
    ) -> Bool {
        verify(
            signatureP1363B64: signatureP1363B64,
            bytes: canonicalSignedPayload(payload),
            publicKeyX963B64: senderPublicKeyX963B64
        )
    }
}
