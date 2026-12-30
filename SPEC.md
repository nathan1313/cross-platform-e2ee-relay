# Protocol Specification (`relay-e2ee-v1`)

This document pins every cryptographic parameter, byte layout, domain-separation string, and encoding rule shared across the **TypeScript (WebCrypto)**, **Swift (Apple CryptoKit)**, and **Kotlin (JVM / Android JCA)** implementations.

All three implementations are verified byte-for-byte against [`vectors/test-vectors.json`](vectors/test-vectors.json).

---

## 1. Key Encoding

### 1.1 Public Keys (ECDH & ECDSA)

- **Curve:** NIST P-256 (`secp256r1` / `prime256v1`).
- **Binary representation:** Uncompressed ANSI X9.63 point — exactly **65 bytes**:
  ```
  0x04 || X (32 bytes, big-endian unsigned) || Y (32 bytes, big-endian unsigned)
  ```
- **Wire representation:** Standard Base64 (RFC 4648 §4, `+` / `/` alphabet with `=` padding).
- **Platform mapping:**
  | Platform | Export | Import |
  | --- | --- | --- |
  | WebCrypto (TS) | `crypto.subtle.exportKey("raw", pubKey)` | `crypto.subtle.importKey("raw", bytes, { name: "ECDH" \| "ECDSA", namedCurve: "P-256" }, ...)` |
  | Apple CryptoKit (Swift) | `publicKey.x963Representation` | `P256.KeyAgreement.PublicKey(x963Representation:)` / `P256.Signing.PublicKey(x963Representation:)` |
  | JVM / Android JCA (Kotlin) | `0x04 \|\| unsigned32(w.affineX) \|\| unsigned32(w.affineY)` | `ECPublicKeySpec(ECPoint(x, y), secp256r1Params)` |

> **Pitfall:** `BigInteger.toByteArray()` in Java/Kotlin is signed two's complement and may return 33 bytes (leading `0x00` sign byte) or `< 32` bytes (leading zeros omitted). Always strip an extra leading zero byte or left-pad to exactly 32 bytes.

### 1.2 Private Key Scalar (Test Vectors & Storage)

- **Binary representation:** 32-byte big-endian unsigned scalar `d`.
- **Platform mapping:**
  - WebCrypto JWK: `jwk.d` is **base64url** (no padding, `-` / `_`), not standard Base64.
  - Apple CryptoKit: `P256.KeyAgreement.PrivateKey(rawRepresentation: scalar32)`.
  - JVM / Android JCA: `ECPrivateKeySpec(BigInteger(1, scalar32), secp256r1Params)`.
- **Production storage guidance:** Keep private keys hardware-bound and non-backupable (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` on Apple Keychain; `AndroidKeyStore` on Android).

---

## 2. Sealed Envelope Encryption (`RelayCrypto`)

Designed for zero-knowledge store-and-forward relays where a server or peer encrypts to a recipient's long-lived public key without ever holding the recipient's private key.

### 2.1 Primitives

1. **Ephemeral key generation:** Generate a fresh NIST P-256 keypair `(e_priv, e_pub)` per message. Never reuse an ephemeral key across messages.
2. **Key agreement (ECDH):**
   ```
   Z = ECDH(e_priv, recipient_pub)   // 32-byte big-endian x-coordinate
   ```
3. **Key derivation (HKDF-SHA256, RFC 5869):**
   - `IKM` = `Z` (32 bytes)
   - `salt` = empty byte sequence (0 bytes; per RFC 5869 §2.2, HKDF-Extract substitutes 32 zero bytes)
   - `info` = UTF-8 bytes of `"relay-e2ee-v1"` (default domain-separation tag)
   - `L` = 32 bytes (256-bit AES key)
   - Single-block derivation:
     ```
     PRK = HMAC-SHA256(key = 0x00^32, msg = Z)
     K   = HMAC-SHA256(key = PRK,     msg = info || 0x01)
     ```
4. **AEAD encryption (AES-256-GCM):**
   - Key: `K` (32 bytes)
   - Nonce: 12 bytes (96 bits) from CSPRNG
   - Associated data (AAD): empty (`""`, 0 bytes)
   - Authentication tag: 16 bytes (128 bits), appended to ciphertext (`ciphertext || tag`)

### 2.2 Wire Format

```
+---------------------------+-------------+-------------------------+------------------+
| ephemeralPubX963 (65 B)   | nonce (12B) | ciphertext (N B, N >= 0)| GCM tag (16 B)   |
+---------------------------+-------------+-------------------------+------------------+
|<---------------------------------- Base64 encoded ---------------------------------->|
```

- **Minimum valid envelope size:** `65 + 12 + 16 = 93` bytes (empty plaintext `""`).
- **Decryption validation:**
  1. Strict standard Base64 decoding.
  2. Length `>= 93` bytes.
  3. `envelope[0] == 0x04` (uncompressed point prefix).
  4. Valid point on NIST P-256 curve.
  5. AES-256-GCM tag verification MUST pass before any plaintext bytes are returned.

### 2.3 Platform Pitfalls Avoided

- **Why P-256 instead of X25519?** WebCrypto in Cloudflare Workers, browsers, and older Node builds historically lacked universal X25519 support, whereas NIST P-256 ECDH is universally hardware-accelerated across WebCrypto, Apple Secure Enclave / CryptoKit, and Android Keystore / JCA.
- **Ciphertext/tag split:** WebCrypto (`crypto.subtle.encrypt`) and JCA (`AES/GCM/NoPadding`) return `ciphertext || tag` concatenated, whereas Apple CryptoKit (`AES.GCM.SealedBox`) separates `.ciphertext` and `.tag`. Swift splits the trailing 16 bytes on decrypt and concatenates `sealed.ciphertext + sealed.tag` on encrypt.
- **Empty HKDF salt:** CryptoKit (`salt: Data()`) and WebCrypto (`salt: new Uint8Array(0)`) both follow RFC 5869 §2.2 and replace an empty salt with `HashLen` (32) zero bytes; JCA does not ship built-in HKDF across all API levels, so Kotlin implements RFC 5869 Extract + Expand directly over `HmacSHA256` with `ByteArray(32)`.

---

## 3. Out-of-Band Safety Numbers (`SafetyNumber`)

Because public keys exchanged through a relay server are initially Trust-On-First-Use (TOFU), an untrusted relay could substitute keys to perform a MITM attack. Both peers independently compute a symmetric **60-digit safety number** (12 space-separated 5-digit decimal groups) and compare it out of band.

### 3.1 Input Construction

- **Mode v1 (encryption keys only):** used when either identity key is omitted (`null` / `nil`).
  - `domain = UTF8("relay-e2ee-safety-number-v1")`
  - `peerA = base64Decode(localPublicKeyB64)`
  - `peerB = base64Decode(remotePublicKeyB64)`
- **Mode v2 (encryption + identity signing keys):** used when both identity keys are provided.
  - `domain = UTF8("relay-e2ee-safety-number-v2")`
  - `peerA = base64Decode(localPublicKeyB64) || base64Decode(localIdentityKeyB64)`
  - `peerB = base64Decode(remotePublicKeyB64) || base64Decode(remoteIdentityKeyB64)`

Each decoded key blob must be non-empty and `<= 65535` bytes.

### 3.2 Canonical Ordering & Formatting

1. Sort `[peerA, peerB]` in ascending **unsigned** byte-wise lexicographical order (shorter slice first on prefix tie). This guarantees `compute(A, B) == compute(B, A)`.
2. Hash with SHA-256:
   ```
   digest = SHA-256(
     domain ||
     uint16be(len(ordered[0])) || ordered[0] ||
     uint16be(len(ordered[1])) || ordered[1]
   )
   ```
3. Take the first 24 bytes of `digest` as 12 big-endian 16-bit unsigned integers:
   ```
   group[i] = ((digest[2*i] << 8) | digest[2*i + 1]) % 100_000   // for i in 0..11
   ```
4. Format each group as a 5-digit zero-padded decimal string (`%05d`) joined by a single ASCII space (`" "`).

---

## 4. Sender Authentication Signatures (`RelaySignature`)

Public-key encryption alone does not authenticate the sender — anyone holding the recipient's public key (including the relay server) can encrypt a forged envelope. For peer-to-peer messaging, senders sign a canonical payload with a long-term P-256 identity signing key **inside** the encrypted envelope.

### 4.1 Algorithm & Wire Format

- **Algorithm:** ECDSA over NIST P-256 with SHA-256.
- **Signature wire format:** Fixed **64-byte IEEE P1363** raw format (`r(32) || s(32)`), standard Base64 encoded.
  - WebCrypto (`ECDSA` + `SHA-256`): native 64-byte IEEE P1363.
  - Apple CryptoKit (`P256.Signing`): native 64-byte IEEE P1363 via `.rawRepresentation`.
  - JVM / Android JCA (`SHA256withECDSA`): outputs/expects ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`). The Kotlin implementation converts cleanly via `derToRaw` and `rawToDer`, handling both leading-zero coordinates (`< 32` bytes) and DER `0x00` high-bit sign padding (`33` bytes).

### 4.2 Canonical Signed Payload (`RELAY-E2EE-SIG-V1`)

```
RELAY-E2EE-SIG-V1\n
<messageId>\n
<sentAtMs>\n
<recipientPublicKeyX963B64>\n
<body>
```

Binding `recipientPublicKeyX963B64`, `messageId`, and `sentAtMs` inside the signature prevents:
- **Forwarding / unknown key-share attacks:** a malicious recipient or relay cannot re-encrypt Alice's signed message to Carol and claim Alice sent it to Carol.
- **Silent replay:** recipients can deduplicate on `messageId` and bound `sentAtMs`.
