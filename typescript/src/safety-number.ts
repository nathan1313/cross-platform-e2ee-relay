/**
 * Out-of-band Safety Numbers for detecting relay key substitution (MITM).
 *
 * Produces a symmetric 60-digit verification code (12 space-separated 5-digit groups)
 * derived from both peers' public keys, ordered lexicographically so both parties
 * compute the exact same number regardless of argument order.
 *
 * Byte-compatible with Swift `SafetyNumber.compute` and Kotlin `SafetyNumber.compute`.
 */

import { base64ToBytes } from "./relay-crypto.js";

export const SAFETY_NUMBER_DOMAIN_V1 = "relay-e2ee-safety-number-v1";
export const SAFETY_NUMBER_DOMAIN_V2 = "relay-e2ee-safety-number-v2";

function compareUnsigned(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function decodeNonEmpty(b64: string): Uint8Array | null {
  try {
    const bytes = base64ToBytes(b64);
    return bytes.length > 0 ? bytes : null;
  } catch {
    return null;
  }
}

/**
 * Computes the 60-digit safety number (12 groups of 5 digits).
 *
 * - When both `localIdentityKeyB64` and `remoteIdentityKeyB64` are provided,
 *   uses v2 (`relay-e2ee-safety-number-v2`) and binds each peer's encryption key
 *   with their signing identity key (`encKey || idKey`).
 * - Otherwise uses v1 (`relay-e2ee-safety-number-v1`) over the encryption keys only.
 * - Returns `null` if any required key is invalid or empty Base64.
 */
export async function computeSafetyNumber(
  localPublicKeyB64: string,
  remotePublicKeyB64: string,
  localIdentityKeyB64?: string | null,
  remoteIdentityKeyB64?: string | null,
): Promise<string | null> {
  const localEnc = decodeNonEmpty(localPublicKeyB64);
  const remoteEnc = decodeNonEmpty(remotePublicKeyB64);
  if (!localEnc || !remoteEnc) return null;

  const withIdentity = localIdentityKeyB64 != null && remoteIdentityKeyB64 != null;
  let localFull: Uint8Array;
  let remoteFull: Uint8Array;

  if (withIdentity) {
    const localId = decodeNonEmpty(localIdentityKeyB64);
    const remoteId = decodeNonEmpty(remoteIdentityKeyB64);
    if (!localId || !remoteId) return null;
    localFull = concatBytes(localEnc, localId);
    remoteFull = concatBytes(remoteEnc, remoteId);
  } else {
    localFull = localEnc;
    remoteFull = remoteEnc;
  }

  if (localFull.length > 0xffff || remoteFull.length > 0xffff) {
    return null;
  }

  const ordered =
    compareUnsigned(localFull, remoteFull) <= 0
      ? [localFull, remoteFull]
      : [remoteFull, localFull];

  const domain = new TextEncoder().encode(
    withIdentity ? SAFETY_NUMBER_DOMAIN_V2 : SAFETY_NUMBER_DOMAIN_V1,
  );
  const totalLen = domain.length + 2 + ordered[0]!.length + 2 + ordered[1]!.length;
  const input = new Uint8Array(totalLen);

  let offset = 0;
  input.set(domain, offset);
  offset += domain.length;

  for (const key of ordered) {
    input[offset++] = (key.length >> 8) & 0xff;
    input[offset++] = key.length & 0xff;
    input.set(key, offset);
    offset += key.length;
  }

  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input as BufferSource));
  const groups: string[] = [];
  for (let i = 0; i < 12; i++) {
    const value = ((digest[i * 2]! << 8) | digest[i * 2 + 1]!) % 100_000;
    groups.push(String(value).padStart(5, "0"));
  }
  return groups.join(" ");
}
