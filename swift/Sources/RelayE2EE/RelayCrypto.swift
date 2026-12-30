import Foundation
import CryptoKit

public enum RelayCryptoError: Error, Equatable, Sendable {
    case malformedPublicKey
    case malformedEnvelope
    case invalidNonce
    case encryptionFailed
    case decryptionFailed
}

/// Cross-platform E2EE sealed envelope encryption using Apple CryptoKit.
///
/// Byte-compatible with the TypeScript (WebCrypto) and Kotlin (JVM/Android JCA)
/// implementations in this repository:
/// - Key agreement: Ephemeral-Static ECDH on NIST P-256 (uncompressed X9.63 public points, 65 bytes).
/// - Key derivation: HKDF-SHA256, empty salt, fixed info string (default `"relay-e2ee-v1"`), 32-byte key.
/// - AEAD: AES-256-GCM, 12-byte nonce, empty AAD, 16-byte tag appended.
/// - Wire format: `base64( ephemeralPubX963(65) || nonce(12) || ciphertext || tag(16) )`.
public struct RelayCrypto: Sendable {
    public static let defaultHKDFInfo = "relay-e2ee-v1"
    public static let publicKeyX963Bytes = 65
    public static let nonceBytes = 12
    public static let gcmTagBytes = 16
    public static let minEnvelopeBytes = publicKeyX963Bytes + nonceBytes + gcmTagBytes // 93

    public init() {}

    // MARK: - Keys

    /// Generates a fresh P-256 ECDH keypair and returns the private key plus Base64 uncompressed X9.63 public key.
    public func generateKeyPair() -> (privateKey: P256.KeyAgreement.PrivateKey, publicKeyX963B64: String) {
        let key = P256.KeyAgreement.PrivateKey()
        return (key, publicKeyX963B64(for: key))
    }

    /// Encodes a private key's public half as standard Base64 of the 65-byte uncompressed X9.63 point (`0x04 || X || Y`).
    public func publicKeyX963B64(for privateKey: P256.KeyAgreement.PrivateKey) -> String {
        privateKey.publicKey.x963Representation.base64EncodedString()
    }

    // MARK: - Encrypt

    /// Encrypts UTF-8 `plaintext` to `recipientPublicKeyX963B64` using a fresh ephemeral P-256 key and random 12-byte nonce.
    public func encrypt(
        plaintext: String,
        recipientPublicKeyX963B64: String,
        hkdfInfo: String = Self.defaultHKDFInfo
    ) throws -> String {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let nonce = AES.GCM.Nonce()
        return try encryptDeterministic(
            plaintext: plaintext,
            recipientPublicKeyX963B64: recipientPublicKeyX963B64,
            ephemeralPrivateKey: ephemeral,
            nonce: Data(nonce),
            hkdfInfo: hkdfInfo
        )
    }

    /// Deterministic encryption with caller-supplied ephemeral private key and 12-byte nonce.
    /// Intended ONLY for cross-platform test vector verification — never pass fixed values in production.
    public func encryptDeterministic(
        plaintext: String,
        recipientPublicKeyX963B64: String,
        ephemeralPrivateKey: P256.KeyAgreement.PrivateKey,
        nonce: Data,
        hkdfInfo: String = Self.defaultHKDFInfo
    ) throws -> String {
        guard let pubData = Data(base64Encoded: recipientPublicKeyX963B64),
              pubData.count == Self.publicKeyX963Bytes,
              pubData.first == 0x04,
              let recipientPub = try? P256.KeyAgreement.PublicKey(x963Representation: pubData) else {
            throw RelayCryptoError.malformedPublicKey
        }
        guard nonce.count == Self.nonceBytes, let gcmNonce = try? AES.GCM.Nonce(data: nonce) else {
            throw RelayCryptoError.invalidNonce
        }

        do {
            let shared = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: recipientPub)
            let key = shared.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: Data(),
                sharedInfo: Data(hkdfInfo.utf8),
                outputByteCount: 32
            )
            let sealed = try AES.GCM.seal(Data(plaintext.utf8), using: key, nonce: gcmNonce)
            var envelope = ephemeralPrivateKey.publicKey.x963Representation
            envelope.append(nonce)
            envelope.append(sealed.ciphertext)
            envelope.append(sealed.tag)
            return envelope.base64EncodedString()
        } catch {
            throw RelayCryptoError.encryptionFailed
        }
    }

    // MARK: - Decrypt

    /// Decrypts a Base64-encoded envelope with the recipient's P-256 private key.
    public func decrypt(
        envelopeB64: String,
        recipientPrivateKey: P256.KeyAgreement.PrivateKey,
        hkdfInfo: String = Self.defaultHKDFInfo
    ) throws -> String {
        guard let envelope = Data(base64Encoded: envelopeB64),
              envelope.count >= Self.minEnvelopeBytes else {
            throw RelayCryptoError.malformedEnvelope
        }

        let ephemeralPubData = envelope.prefix(Self.publicKeyX963Bytes)
        guard ephemeralPubData.first == 0x04 else {
            throw RelayCryptoError.malformedEnvelope
        }

        let nonceStart = Self.publicKeyX963Bytes
        let nonceEnd = nonceStart + Self.nonceBytes
        let nonce = envelope.subdata(in: nonceStart..<nonceEnd)
        let ciphertextAndTag = envelope.suffix(from: nonceEnd)

        do {
            let ephemeralPub = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPubData)
            let shared = try recipientPrivateKey.sharedSecretFromKeyAgreement(with: ephemeralPub)
            let key = shared.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: Data(),
                sharedInfo: Data(hkdfInfo.utf8),
                outputByteCount: 32
            )
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: ciphertextAndTag.dropLast(Self.gcmTagBytes),
                tag: ciphertextAndTag.suffix(Self.gcmTagBytes)
            )
            let plaintext = try AES.GCM.open(box, using: key)
            guard let decoded = String(data: plaintext, encoding: .utf8) else {
                throw RelayCryptoError.decryptionFailed
            }
            return decoded
        } catch {
            throw RelayCryptoError.decryptionFailed
        }
    }
}
