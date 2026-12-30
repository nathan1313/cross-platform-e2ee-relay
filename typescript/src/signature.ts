/**
 * Cross-platform ECDSA P-256 sender authentication using IEEE P1363 raw signatures (r || s, 64 bytes).
 *
 * Byte-compatible with Apple CryptoKit `P256.Signing` (`.rawRepresentation`) and
 * Kotlin/JVM JCA `SHA256withECDSA` (converted between ASN.1 DER and 64-byte IEEE P1363).
 */

import {
  PUBLIC_KEY_X963_BYTES,
  base64ToBytes,
  bytesToBase64,
} from "./relay-crypto.js";

const ECDSA_KEY_PARAMS: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
const ECDSA_SIGN_PARAMS: EcdsaParams = { name: "ECDSA", hash: "SHA-256" };

export const SIGNED_PAYLOAD_DOMAIN_V1 = "RELAY-E2EE-SIG-V1";
export const ECDSA_P256_RAW_SIG_BYTES = 64;

export interface SigningKeyPair {
  /** Base64 of the 65-byte raw uncompressed X9.63 public point (0x04 || X || Y). */
  publicKeyX963B64: string;
  /** Extractable P-256 ECDSA private key as JWK. */
  privateKeyJwk: JsonWebKey;
}

export interface SignedPayload {
  messageId: string;
  sentAtMs: number;
  recipientPublicKeyX963B64: string;
  body: string;
}

/** Generates a fresh P-256 ECDSA signing keypair. */
export async function generateSigningKeyPair(): Promise<SigningKeyPair> {
  const pair = (await crypto.subtle.generateKey(ECDSA_KEY_PARAMS, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return {
    publicKeyX963B64: bytesToBase64(raw),
    privateKeyJwk,
  };
}

/**
 * Builds the canonical signing input binding a message body to its message ID,
 * millisecond timestamp, and recipient public key (preventing relay forwarding/replay).
 */
export function canonicalSignedPayload(payload: SignedPayload): Uint8Array {
  const text = `${SIGNED_PAYLOAD_DOMAIN_V1}\n${payload.messageId}\n${payload.sentAtMs}\n${payload.recipientPublicKeyX963B64}\n${payload.body}`;
  return new TextEncoder().encode(text);
}

async function importSigningPrivateKey(
  key: JsonWebKey | CryptoKey | Uint8Array,
): Promise<CryptoKey> {
  if (key instanceof CryptoKey) return key;
  if (key instanceof Uint8Array) {
    return crypto.subtle.importKey("pkcs8", key as BufferSource, ECDSA_KEY_PARAMS, false, ["sign"]);
  }
  return crypto.subtle.importKey("jwk", key, ECDSA_KEY_PARAMS, false, ["sign"]);
}

/** Signs arbitrary bytes with P-256 ECDSA-SHA256, returning a 64-byte IEEE P1363 signature (Base64). */
export async function signBytes(
  privateKey: JsonWebKey | CryptoKey | Uint8Array,
  message: Uint8Array,
): Promise<string> {
  const key = await importSigningPrivateKey(privateKey);
  const sig = new Uint8Array(
    await crypto.subtle.sign(ECDSA_SIGN_PARAMS, key, message as BufferSource),
  );
  if (sig.length !== ECDSA_P256_RAW_SIG_BYTES) {
    throw new Error(`Expected ${ECDSA_P256_RAW_SIG_BYTES}-byte P1363 signature, got ${sig.length}`);
  }
  return bytesToBase64(sig);
}

/** Verifies a 64-byte IEEE P1363 ECDSA-SHA256 signature (Base64) against a 65-byte X9.63 public key. */
export async function verifyBytes(
  publicKeyX963B64: string,
  signatureP1363B64: string,
  message: Uint8Array,
): Promise<boolean> {
  try {
    const pubRaw = base64ToBytes(publicKeyX963B64);
    if (pubRaw.length !== PUBLIC_KEY_X963_BYTES || pubRaw[0] !== 0x04) return false;

    const sigRaw = base64ToBytes(signatureP1363B64);
    if (sigRaw.length !== ECDSA_P256_RAW_SIG_BYTES) return false;

    const pubKey = await crypto.subtle.importKey(
      "raw",
      pubRaw as BufferSource,
      ECDSA_KEY_PARAMS,
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      ECDSA_SIGN_PARAMS,
      pubKey,
      sigRaw as BufferSource,
      message as BufferSource,
    );
  } catch {
    return false;
  }
}

/** Signs a canonical `SignedPayload` and returns the Base64 64-byte IEEE P1363 signature. */
export async function signPayload(
  privateKey: JsonWebKey | CryptoKey | Uint8Array,
  payload: SignedPayload,
): Promise<string> {
  return signBytes(privateKey, canonicalSignedPayload(payload));
}

/** Verifies a `SignedPayload` against the sender's P-256 identity public key. */
export async function verifyPayload(
  senderPublicKeyX963B64: string,
  signatureP1363B64: string,
  payload: SignedPayload,
): Promise<boolean> {
  return verifyBytes(senderPublicKeyX963B64, signatureP1363B64, canonicalSignedPayload(payload));
}
