import Foundation
import CryptoKit

/// Out-of-band Safety Numbers for detecting relay key substitution (MITM).
///
/// Produces a symmetric 60-digit verification code (12 space-separated groups of 5 digits)
/// derived from both peers' public keys, ordered lexicographically so both parties see
/// the exact same number regardless of argument order.
public enum SafetyNumber {
    public static let domainV1 = "relay-e2ee-safety-number-v1"
    public static let domainV2 = "relay-e2ee-safety-number-v2"

    /// Computes a 60-digit safety number (12 groups of 5 decimal digits).
    ///
    /// - When both `localIdentityKeyB64` and `remoteIdentityKeyB64` are non-nil,
    ///   uses v2 (`relay-e2ee-safety-number-v2`) binding each peer's encryption and signing keys.
    /// - Otherwise uses v1 (`relay-e2ee-safety-number-v1`) over encryption keys only.
    public static func compute(
        localPublicKeyB64: String,
        remotePublicKeyB64: String,
        localIdentityKeyB64: String? = nil,
        remoteIdentityKeyB64: String? = nil
    ) -> String? {
        guard let localEnc = Data(base64Encoded: localPublicKeyB64),
              let remoteEnc = Data(base64Encoded: remotePublicKeyB64),
              !localEnc.isEmpty, !remoteEnc.isEmpty else {
            return nil
        }

        let withIdentity = localIdentityKeyB64 != nil && remoteIdentityKeyB64 != nil
        func combine(_ agreement: Data, _ identityB64: String?) -> Data? {
            guard withIdentity else { return agreement }
            guard let idB64 = identityB64,
                  let idData = Data(base64Encoded: idB64),
                  !idData.isEmpty else {
                return nil
            }
            return agreement + idData
        }

        guard let localFull = combine(localEnc, localIdentityKeyB64),
              let remoteFull = combine(remoteEnc, remoteIdentityKeyB64),
              localFull.count <= 0xFFFF,
              remoteFull.count <= 0xFFFF else {
            return nil
        }

        let ordered = [localFull, remoteFull].sorted { $0.lexicographicallyPrecedes($1) }
        var input = Data((withIdentity ? domainV2 : domainV1).utf8)
        for key in ordered {
            input.append(UInt8(truncatingIfNeeded: key.count >> 8))
            input.append(UInt8(truncatingIfNeeded: key.count))
            input.append(key)
        }

        let digest = Array(SHA256.hash(data: input))
        let groups = (0..<12).map { i -> String in
            let value = ((Int(digest[i * 2]) << 8) | Int(digest[i * 2 + 1])) % 100_000
            return String(format: "%05d", value)
        }
        return groups.joined(separator: " ")
    }
}
