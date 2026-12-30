/**
 * Cross-platform E2EE sealed envelope encryption using standard WebCrypto.
 *
 * Byte-compatible with the sibling Swift (Apple CryptoKit) and Kotlin (JVM/Android JCA)
 * implementations in this repository. Runs natively in Node.js 20+, Cloudflare Workers,
 * Deno, Bun, and modern browsers with zero runtime dependencies.
 *
 * Protocol parameters (pinned):
 *   1. Key agreement: Ephemeral-Static ECDH on NIST P-256 (secp256r1).
 *      Public keys are raw uncompressed ANSI X9.63 points: 0x04 || X(32) || Y(32) (65 bytes), Base64.
 *   2. Key derivation: HKDF-SHA256 (RFC 5869), empty salt (0 bytes -> 32 zero bytes),
 *      info = UTF-8("relay-e2ee-v1") by default, 32-byte (256-bit) output key.
 *   3. AEAD: AES-256-GCM, 12-byte random nonce, empty AAD, 16-byte authentication tag appended.
 *   4. Wire envelope: base64( ephemeralPubX963(65) || nonce(12) || ciphertext || tag(16) ).
 */

const ECDH_PARAMS: EcKeyGenParams = { name: "ECDH", namedCurve: "P-256" };

export const DEFAULT_HKDF_INFO = "relay-e2ee-v1";
export const PUBLIC_KEY_X963_BYTES = 65;
export const NONCE_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const MIN_ENVELOPE_BYTES = PUBLIC_KEY_X963_BYTES + NONCE_BYTES + GCM_TAG_BYTES; // 93

export interface DeviceKeyPair {
  /** Base64 of the 65-byte raw uncompressed X9.63 point (0x04 || X || Y). */
  publicKeyX963B64: string;
  /** Extractable P-256 private key as JWK (for storage or tests). */
  privateKeyJwk: JsonWebKey;
}

/**
 * Deterministic overrides for cross-platform test vector generation/verification.
 * NEVER pass fixed ephemeral keys or nonces in production.
 */
export interface EncryptOverrides {
  ephemeralPrivateKey?: JsonWebKey | CryptoKey | Uint8Array;
  nonce?: Uint8Array;
  hkdfInfo?: string;
}

export interface DecryptOptions {
  hkdfInfo?: string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Invalid standard Base64 input");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const mod = padded.length % 4;
  const b64 = mod === 0 ? padded : padded + "=".repeat(4 - mod);
  return base64ToBytes(b64);
}

/** Generates a fresh P-256 ECDH keypair. */
export async function generateKeyPair(): Promise<DeviceKeyPair> {
  const pair = (await crypto.subtle.generateKey(ECDH_PARAMS, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return {
    publicKeyX963B64: bytesToBase64(raw),
    privateKeyJwk,
  };
}

/**
 * Exports a P-256 JWK private key's 32-byte raw big-endian scalar as standard Base64.
 * Matches Apple CryptoKit `P256.KeyAgreement.PrivateKey.rawRepresentation`.
 */
export function jwkPrivateScalarToBase64(jwk: JsonWebKey): string {
  if (!jwk.d) throw new Error("JWK is missing private scalar 'd'");
  const raw = base64UrlToBytes(jwk.d);
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte P-256 private scalar, got ${raw.length}`);
  }
  return bytesToBase64(raw);
}

/** Extracts the 65-byte uncompressed X9.63 public point from a P-256 JWK. */
export function jwkPublicKeyToX963Bytes(jwk: JsonWebKey): Uint8Array {
  if (!jwk.x || !jwk.y) throw new Error("JWK is missing EC coordinates 'x' or 'y'");
  const x = base64UrlToBytes(jwk.x);
  const y = base64UrlToBytes(jwk.y);
  if (x.length !== 32 || y.length !== 32) {
    throw new Error("P-256 JWK coordinates must each be 32 bytes");
  }
  const out = new Uint8Array(PUBLIC_KEY_X963_BYTES);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}

async function importRecipientPublicKey(publicKeyX963B64: string): Promise<CryptoKey> {
  const raw = base64ToBytes(publicKeyX963B64);
  if (raw.length !== PUBLIC_KEY_X963_BYTES || raw[0] !== 0x04) {
    throw new Error("Recipient public key must be a 65-byte uncompressed P-256 X9.63 point");
  }
  return crypto.subtle.importKey("raw", raw as BufferSource, ECDH_PARAMS, false, []);
}

async function importEcdhPrivateKey(
  key: JsonWebKey | CryptoKey | Uint8Array,
  extractable = false,
): Promise<CryptoKey> {
  if (key instanceof CryptoKey) return key;
  if (key instanceof Uint8Array) {
    return crypto.subtle.importKey("pkcs8", key as BufferSource, ECDH_PARAMS, extractable, [
      "deriveBits",
    ]);
  }
  return crypto.subtle.importKey("jwk", key, ECDH_PARAMS, extractable, ["deriveBits"]);
}

async function deriveAesGcmKey(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
  hkdfInfo: string,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: peerPublicKey },
    privateKey,
    256,
  );
  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0) as BufferSource,
      info: new TextEncoder().encode(hkdfInfo) as BufferSource,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

/**
 * Encrypts UTF-8 `plaintext` to a recipient's P-256 public key.
 * Returns `base64( ephemeralPubX963(65) || nonce(12) || ciphertext || tag(16) )`.
 */
export async function encryptEnvelope(
  recipientPublicKeyX963B64: string,
  plaintext: string,
  overrides?: EncryptOverrides,
): Promise<string> {
  const recipientPub = await importRecipientPublicKey(recipientPublicKeyX963B64);

  let ephemeralPrivate: CryptoKey;
  let ephemeralPublicRaw: Uint8Array;

  if (overrides?.ephemeralPrivateKey !== undefined) {
    ephemeralPrivate = await importEcdhPrivateKey(overrides.ephemeralPrivateKey, true);
    const jwk = await crypto.subtle.exportKey("jwk", ephemeralPrivate);
    ephemeralPublicRaw = jwkPublicKeyToX963Bytes(jwk);
  } else {
    const pair = (await crypto.subtle.generateKey(ECDH_PARAMS, true, [
      "deriveBits",
    ])) as CryptoKeyPair;
    ephemeralPrivate = pair.privateKey;
    ephemeralPublicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  }

  const nonce = overrides?.nonce ?? crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  if (nonce.length !== NONCE_BYTES) {
    throw new Error(`Nonce must be ${NONCE_BYTES} bytes`);
  }

  const hkdfInfo = overrides?.hkdfInfo ?? DEFAULT_HKDF_INFO;
  const key = await deriveAesGcmKey(ephemeralPrivate, recipientPub, hkdfInfo, ["encrypt"]);
  const ciphertextAndTag = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, tagLength: 128 },
      key,
      new TextEncoder().encode(plaintext) as BufferSource,
    ),
  );

  const envelope = new Uint8Array(
    ephemeralPublicRaw.length + nonce.length + ciphertextAndTag.length,
  );
  envelope.set(ephemeralPublicRaw, 0);
  envelope.set(nonce, ephemeralPublicRaw.length);
  envelope.set(ciphertextAndTag, ephemeralPublicRaw.length + nonce.length);
  return bytesToBase64(envelope);
}

/**
 * Decrypts a sealed envelope with the recipient's P-256 private key.
 * Throws if the envelope is malformed, the key is wrong, or any byte was tampered with.
 */
export async function decryptEnvelope(
  recipientPrivateKey: JsonWebKey | CryptoKey | Uint8Array,
  envelopeB64: string,
  options?: DecryptOptions,
): Promise<string> {
  const envelope = base64ToBytes(envelopeB64);
  if (envelope.length < MIN_ENVELOPE_BYTES) {
    throw new Error(`Envelope too short: expected at least ${MIN_ENVELOPE_BYTES} bytes`);
  }

  const ephemeralPublicRaw = envelope.subarray(0, PUBLIC_KEY_X963_BYTES);
  const nonce = envelope.subarray(PUBLIC_KEY_X963_BYTES, PUBLIC_KEY_X963_BYTES + NONCE_BYTES);
  const ciphertextAndTag = envelope.subarray(PUBLIC_KEY_X963_BYTES + NONCE_BYTES);

  if (ephemeralPublicRaw[0] !== 0x04) {
    throw new Error("Ephemeral public key must be an uncompressed P-256 X9.63 point");
  }

  const ephemeralPub = await crypto.subtle.importKey(
    "raw",
    ephemeralPublicRaw as BufferSource,
    ECDH_PARAMS,
    false,
    [],
  );
  const privateKey = await importEcdhPrivateKey(recipientPrivateKey);
  const hkdfInfo = options?.hkdfInfo ?? DEFAULT_HKDF_INFO;
  const key = await deriveAesGcmKey(privateKey, ephemeralPub, hkdfInfo, ["decrypt"]);

  const plaintextBytes = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, tagLength: 128 },
    key,
    ciphertextAndTag as BufferSource,
  );
  return new TextDecoder().decode(plaintextBytes);
}
