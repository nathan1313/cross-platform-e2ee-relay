# cross-platform-e2ee-relay

Zero-dependency, byte-for-byte interoperable end-to-end encryption across **TypeScript (WebCrypto)**, **Swift (Apple CryptoKit)**, and **Kotlin (JVM / Android JCA)** — backed by shared deterministic JSON test vectors.

Built for zero-knowledge store-and-forward relays (e.g., Cloudflare Workers + iOS + Android) where servers route opaque ciphertext and never hold client private keys.

## Protocol Flow

```mermaid
sequenceDiagram
    participant S as Sender (Swift CryptoKit / Kotlin JCA / WebCrypto)
    participant R as Untrusted Store-and-Forward Relay
    participant D as Recipient (Swift CryptoKit / Kotlin JCA / WebCrypto)

    Note over S,D: Out-of-band verification via 60-digit SafetyNumber (SHA-256 over sorted X9.63 keys)
    S->>S: Sign canonical payload with ECDSA P-256 (64B IEEE P1363)
    S->>S: Ephemeral ECDH P-256 -> HKDF-SHA256 -> AES-256-GCM seal
    S->>R: base64(ephemeralPub[65] || nonce[12] || ciphertext || tag[16])
    Note over R: Relay sees opaque ciphertext only (zero private keys)
    R->>D: Deliver sealed envelope
    D->>D: ECDH + HKDF-SHA256 + AES-256-GCM open -> verify ECDSA P-256 signature
```

## What's Included

| Primitive | Algorithm & Wire Format | Purpose |
| --- | --- | --- |
| **Sealed Envelope** (`RelayCrypto`) | Ephemeral-Static ECDH (NIST P-256, 65-byte X9.63) → HKDF-SHA256 (`salt=""`, `info="relay-e2ee-v1"`, 32B) → AES-256-GCM (12B nonce, 16B tag) | Encrypt messages to a device public key so relays only store ciphertext |
| **Safety Numbers** (`SafetyNumber`) | Lexicographically ordered length-prefixed public keys → SHA-256 → 12 × 5-digit groups (60 digits) | Out-of-band MITM / key-substitution verification |
| **Sender Signatures** (`RelaySignature`) | ECDSA P-256 SHA-256 in 64-byte IEEE P1363 raw format (`r \|\| s`), with ASN.1 DER ↔ P1363 bridging on JVM/Android | Authenticate sender identity inside the encrypted envelope, bound to recipient key & message ID |

## Repository Layout

```text
cross-platform-e2ee-relay/
├── SPEC.md                     # Pinned wire formats, KDF parameters, & platform quirks
├── vectors/
│   └── test-vectors.json       # Shared deterministic JSON vectors verified by all 3 suites
├── typescript/                 # Zero-dep WebCrypto (Node 20+, Cloudflare Workers, browsers)
│   ├── src/
│   │   ├── relay-crypto.ts
│   │   ├── safety-number.ts
│   │   ├── signature.ts
│   │   └── index.ts
│   └── test/relay-crypto.test.ts
├── swift/                      # Zero-dep Swift Package (Apple CryptoKit, macOS 13+ / iOS 16+)
│   ├── Package.swift
│   ├── Sources/RelayE2EE/
│   │   ├── RelayCrypto.swift
│   │   ├── SafetyNumber.swift
│   │   └── RelaySignature.swift
│   └── Tests/RelayE2EETests/RelayE2EETests.swift
└── kotlin/                     # Zero-dep JVM / Android JCA library (Kotlin + JUnit)
    ├── build.gradle.kts
    └── src/
        ├── main/kotlin/io/github/nathan1313/relaye2ee/
        │   ├── RelayCrypto.kt
        │   ├── SafetyNumber.kt
        │   └── RelaySignature.kt
        └── test/kotlin/io/github/nathan1313/relaye2ee/RelayE2EETest.kt
```

## Quick Start

### TypeScript (WebCrypto — Node 20+, Cloudflare Workers, Deno, Bun)

```ts
import {
  generateKeyPair,
  encryptEnvelope,
  decryptEnvelope,
  computeSafetyNumber,
  generateSigningKeyPair,
  signPayload,
  verifyPayload,
} from "./typescript/src/index.js";

const recipient = await generateKeyPair();
const envelope = await encryptEnvelope(recipient.publicKeyX963B64, "Hello from edge worker");
const plaintext = await decryptEnvelope(recipient.privateKeyJwk, envelope);

const safetyNumber = await computeSafetyNumber(alicePubB64, bobPubB64);
```

### Swift (Apple CryptoKit — iOS 16+ / macOS 13+)

```swift
import RelayE2EE

let crypto = RelayCrypto()
let (privateKey, publicKeyB64) = crypto.generateKeyPair()

let envelope = try crypto.encrypt(plaintext: "Hello from iOS", recipientPublicKeyX963B64: publicKeyB64)
let plaintext = try crypto.decrypt(envelopeB64: envelope, recipientPrivateKey: privateKey)

let safetyNumber = SafetyNumber.compute(localPublicKeyB64: alicePubB64, remotePublicKeyB64: bobPubB64)
```

### Kotlin (JVM / Android JCA)

```kotlin
import io.github.nathan1313.relaye2ee.RelayCrypto
import io.github.nathan1313.relaye2ee.SafetyNumber
import java.security.interfaces.ECPublicKey

val keyPair = RelayCrypto.generateKeyPair()
val publicKeyB64 = RelayCrypto.publicKeyX963B64(keyPair.public as ECPublicKey)

val envelope = RelayCrypto.encrypt(publicKeyB64, "Hello from Android")
val plaintext = RelayCrypto.decrypt(envelope, keyPair.private)

val safetyNumber = SafetyNumber.compute(alicePubB64, bobPubB64)
```

## Shared Cross-Platform Verification

Every implementation loads [`vectors/test-vectors.json`](vectors/test-vectors.json) and asserts:

1. **Deterministic Encryption Match:** Given pinned ephemeral P-256 keys and 12-byte nonces, TypeScript, Swift, and Kotlin each produce the **exact same Base64 envelope byte-for-byte** across ASCII, multi-byte UTF-8/emoji, empty plaintext (93-byte minimum boundary), and nested JSON payloads.
2. **Cross-Platform Decryption Match:** Each implementation decrypts the pinned envelopes to the exact UTF-8 plaintext.
3. **Symmetric Safety Numbers:** Both v1 (encryption keys) and v2 (encryption + signing identity keys) match across all three platforms in both `(A, B)` and `(B, A)` orderings.
4. **ECDSA P-256 IEEE P1363 Signatures:** Signatures generated in WebCrypto verify identically in Apple CryptoKit and JVM/Android JCA, with tamper and recipient-key-substitution rejection tests.

### Running the Test Suites Locally

```bash
# 1. TypeScript (Node 20+)
cd typescript && npm install && npm run typecheck && npm test

# 2. Swift (macOS / Xcode toolchain)
cd swift && swift test

# 3. Kotlin (JVM 21 + Gradle)
cd kotlin && gradle test
```

## Platform Interop Gotchas Solved Here

Cross-platform crypto often passes single-platform round-trip tests while silently failing between clients. See [`SPEC.md`](SPEC.md) for the full wire spec and exact handling of:

- **JCA ASN.1 DER vs. IEEE P1363 ECDSA signatures** (`derToRaw` / `rawToDer` handling leading zero coordinates and `0x00` high-bit sign padding)
- **Java `BigInteger.toByteArray()` signed representation** when serializing 32-byte X/Y P-256 coordinates
- **WebCrypto / JCA concatenated `ciphertext || tag` vs. CryptoKit split `SealedBox(ciphertext:tag:)`**
- **RFC 5869 empty-salt HKDF-SHA256** (`0x00^32` Extract key) across CryptoKit, WebCrypto, and manual JCA `HmacSHA256`
- **Base64url JWK private scalar `d` vs. raw 32-byte scalar** in CryptoKit and JCA

## License

MIT — see [`LICENSE`](LICENSE).
