import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MIN_ENVELOPE_BYTES,
  NONCE_BYTES,
  PUBLIC_KEY_X963_BYTES,
  base64ToBytes,
  bytesToBase64,
  canonicalSignedPayload,
  computeSafetyNumber,
  decryptEnvelope,
  encryptEnvelope,
  generateKeyPair,
  generateSigningKeyPair,
  signBytes,
  signPayload,
  verifyBytes,
  verifyPayload,
} from "../src/index.js";

interface EnvelopeVector {
  name: string;
  hkdfInfo: string;
  recipientPrivateKeyJwk: JsonWebKey;
  recipientPrivateScalarB64: string;
  recipientPublicKeyX963B64: string;
  ephemeralPrivateKeyJwk: JsonWebKey;
  ephemeralPrivateScalarB64: string;
  ephemeralPublicKeyX963B64: string;
  nonceB64: string;
  plaintext: string;
  expectedEnvelopeB64: string;
}

interface SafetyNumberVector {
  name: string;
  localPublicKeyB64: string;
  remotePublicKeyB64: string;
  localIdentityKeyB64: string | null;
  remoteIdentityKeyB64: string | null;
  expectedSafetyNumber: string;
}

interface TestVectors {
  schemaVersion: number;
  envelopeVectors: EnvelopeVector[];
  safetyNumberVectors: SafetyNumberVector[];
  signatureVectors: {
    rawEcdsaP256: {
      senderPublicKeyX963B64: string;
      messageUtf8: string;
      signatureP1363B64: string;
    };
    signedPayloadV1: {
      senderPublicKeyX963B64: string;
      payload: {
        messageId: string;
        sentAtMs: number;
        recipientPublicKeyX963B64: string;
        body: string;
      };
      canonicalUtf8: string;
      signatureP1363B64: string;
    };
  };
}

const vectorsPath = fileURLToPath(new URL("../../vectors/test-vectors.json", import.meta.url));
const vectors: TestVectors = JSON.parse(readFileSync(vectorsPath, "utf8"));

describe("RelayCrypto (WebCrypto)", () => {
  it("matches every shared deterministic envelope vector byte-for-byte", async () => {
    expect(vectors.envelopeVectors.length).toBeGreaterThanOrEqual(4);
    for (const v of vectors.envelopeVectors) {
      const envelope = await encryptEnvelope(v.recipientPublicKeyX963B64, v.plaintext, {
        ephemeralPrivateKey: v.ephemeralPrivateKeyJwk,
        nonce: base64ToBytes(v.nonceB64),
        hkdfInfo: v.hkdfInfo,
      });
      expect(envelope, `encrypt mismatch for ${v.name}`).toBe(v.expectedEnvelopeB64);

      const decrypted = await decryptEnvelope(v.recipientPrivateKeyJwk, v.expectedEnvelopeB64, {
        hkdfInfo: v.hkdfInfo,
      });
      expect(decrypted, `decrypt mismatch for ${v.name}`).toBe(v.plaintext);
    }
  });

  it("round-trips UTF-8 plaintexts including empty string and multi-byte emoji", async () => {
    const recipient = await generateKeyPair();
    for (const plaintext of ["", "hello world", "日本語テスト 🔐✨\nline two"]) {
      const envelope = await encryptEnvelope(recipient.publicKeyX963B64, plaintext);
      const raw = base64ToBytes(envelope);
      expect(raw[0]).toBe(0x04);
      expect(raw.length).toBe(
        MIN_ENVELOPE_BYTES + new TextEncoder().encode(plaintext).length,
      );
      expect(await decryptEnvelope(recipient.privateKeyJwk, envelope)).toBe(plaintext);
    }
  });

  it("uses a fresh ephemeral key and nonce per message", async () => {
    const recipient = await generateKeyPair();
    const a = await encryptEnvelope(recipient.publicKeyX963B64, "identical");
    const b = await encryptEnvelope(recipient.publicKeyX963B64, "identical");
    expect(a).not.toBe(b);
  });

  it("rejects tampering in ephemeral key, nonce, ciphertext, or GCM tag", async () => {
    const recipient = await generateKeyPair();
    const envelope = base64ToBytes(
      await encryptEnvelope(recipient.publicKeyX963B64, "integrity matters"),
    );
    const positions = [
      0,
      1,
      32,
      PUBLIC_KEY_X963_BYTES,
      PUBLIC_KEY_X963_BYTES + NONCE_BYTES,
      envelope.length - 1,
    ];
    for (const pos of positions) {
      const tampered = new Uint8Array(envelope);
      tampered[pos] = tampered[pos]! ^ 0xff;
      await expect(
        decryptEnvelope(recipient.privateKeyJwk, bytesToBase64(tampered)),
      ).rejects.toThrow();
    }
  });

  it("rejects decryption with wrong private key or mismatched HKDF info", async () => {
    const alice = await generateKeyPair();
    const bob = await generateKeyPair();
    const envelope = await encryptEnvelope(alice.publicKeyX963B64, "for alice only");

    await expect(decryptEnvelope(bob.privateKeyJwk, envelope)).rejects.toThrow();
    await expect(
      decryptEnvelope(alice.privateKeyJwk, envelope, { hkdfInfo: "different-domain-v1" }),
    ).rejects.toThrow();
  });

  it("rejects malformed public keys and truncated/non-base64 envelopes", async () => {
    const recipient = await generateKeyPair();
    await expect(encryptEnvelope("AAAA", "hi")).rejects.toThrow();
    await expect(encryptEnvelope("not!base64!", "hi")).rejects.toThrow();
    await expect(decryptEnvelope(recipient.privateKeyJwk, "AAAA")).rejects.toThrow();
    await expect(
      decryptEnvelope(recipient.privateKeyJwk, bytesToBase64(new Uint8Array(MIN_ENVELOPE_BYTES - 1))),
    ).rejects.toThrow();
  });
});

describe("SafetyNumber (WebCrypto)", () => {
  it("matches every shared safety number vector in both key orders", async () => {
    for (const v of vectors.safetyNumberVectors) {
      const forward = await computeSafetyNumber(
        v.localPublicKeyB64,
        v.remotePublicKeyB64,
        v.localIdentityKeyB64,
        v.remoteIdentityKeyB64,
      );
      const reversed = await computeSafetyNumber(
        v.remotePublicKeyB64,
        v.localPublicKeyB64,
        v.remoteIdentityKeyB64,
        v.localIdentityKeyB64,
      );
      expect(forward, `forward mismatch for ${v.name}`).toBe(v.expectedSafetyNumber);
      expect(reversed, `symmetry mismatch for ${v.name}`).toBe(v.expectedSafetyNumber);
      expect(forward).toMatch(/^(\d{5} ){11}\d{5}$/);
    }
  });

  it("changes whenever any encryption or identity key changes", async () => {
    const v2 = vectors.safetyNumberVectors.find((v) => v.name === "v2_with_identity_keys")!;
    const attacker = await generateSigningKeyPair();
    const swappedIdentity = await computeSafetyNumber(
      v2.localPublicKeyB64,
      v2.remotePublicKeyB64,
      v2.localIdentityKeyB64,
      attacker.publicKeyX963B64,
    );
    expect(swappedIdentity).not.toBe(v2.expectedSafetyNumber);
  });

  it("returns null on invalid or empty keys", async () => {
    expect(await computeSafetyNumber("", "AAAA")).toBeNull();
    expect(await computeSafetyNumber("not!base64", "AAAA")).toBeNull();
  });
});

describe("RelaySignature (WebCrypto ECDSA P-256 IEEE P1363)", () => {
  it("verifies shared raw ECDSA P-256 vector and rejects tampering", async () => {
    const raw = vectors.signatureVectors.rawEcdsaP256;
    const msg = new TextEncoder().encode(raw.messageUtf8);
    expect(await verifyBytes(raw.senderPublicKeyX963B64, raw.signatureP1363B64, msg)).toBe(true);
    expect(
      await verifyBytes(
        raw.senderPublicKeyX963B64,
        raw.signatureP1363B64,
        new TextEncoder().encode(raw.messageUtf8 + "!"),
      ),
    ).toBe(false);
  });

  it("verifies shared signed payload vector and rejects recipient-key substitution", async () => {
    const sp = vectors.signatureVectors.signedPayloadV1;
    expect(new TextDecoder().decode(canonicalSignedPayload(sp.payload))).toBe(sp.canonicalUtf8);
    expect(await verifyPayload(sp.senderPublicKeyX963B64, sp.signatureP1363B64, sp.payload)).toBe(
      true,
    );

    const otherRecipient = await generateKeyPair();
    expect(
      await verifyPayload(sp.senderPublicKeyX963B64, sp.signatureP1363B64, {
        ...sp.payload,
        recipientPublicKeyX963B64: otherRecipient.publicKeyX963B64,
      }),
    ).toBe(false);
  });

  it("round-trips fresh signing keys and rejects wrong keys", async () => {
    const sender = await generateSigningKeyPair();
    const other = await generateSigningKeyPair();
    const recipient = await generateKeyPair();
    const payload = {
      messageId: "msg-roundtrip-1",
      sentAtMs: 1767123456789,
      recipientPublicKeyX963B64: recipient.publicKeyX963B64,
      body: "Signed inside the encrypted envelope.",
    };
    const sig = await signPayload(sender.privateKeyJwk, payload);
    expect(base64ToBytes(sig).length).toBe(64);
    expect(await verifyPayload(sender.publicKeyX963B64, sig, payload)).toBe(true);
    expect(await verifyPayload(other.publicKeyX963B64, sig, payload)).toBe(false);
  });
});
