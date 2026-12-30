package io.github.nathan1313.relaye2ee

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.util.Base64

class RelayE2EETest {
    private fun loadVectors(): JSONObject {
        val candidates = listOf(
            File("../vectors/test-vectors.json"),
            File("vectors/test-vectors.json"),
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate vectors/test-vectors.json from ${File(".").absolutePath}")
        return JSONObject(file.readText(StandardCharsets.UTF_8))
    }

    @Test
    fun matchesEverySharedEnvelopeVectorByteForByte() {
        val vectors = loadVectors().getJSONArray("envelopeVectors")
        assertTrue(vectors.length() >= 4)

        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val name = v.getString("name")
            val hkdfInfo = v.getString("hkdfInfo")
            val recipientPubB64 = v.getString("recipientPublicKeyX963B64")
            val recipientPriv = RelayCrypto.privateKeyFromRawScalar(
                Base64.getDecoder().decode(v.getString("recipientPrivateScalarB64")),
            )
            val ephemeralPub = RelayCrypto.publicKeyFromX963(
                Base64.getDecoder().decode(v.getString("ephemeralPublicKeyX963B64")),
            )
            val ephemeralPriv = RelayCrypto.privateKeyFromRawScalar(
                Base64.getDecoder().decode(v.getString("ephemeralPrivateScalarB64")),
            )
            val nonce = Base64.getDecoder().decode(v.getString("nonceB64"))
            val plaintext = v.getString("plaintext")
            val expectedEnvelope = v.getString("expectedEnvelopeB64")

            // Verify X9.63 public key serialization round-trip.
            assertEquals(
                "ephemeral public key encoding mismatch for $name",
                v.getString("ephemeralPublicKeyX963B64"),
                RelayCrypto.publicKeyX963B64(ephemeralPub),
            )

            // Encrypt deterministically and assert exact byte-for-byte match with WebCrypto.
            val produced = RelayCrypto.encryptDeterministic(
                recipientPublicKeyX963B64 = recipientPubB64,
                plaintext = plaintext,
                ephemeral = KeyPair(ephemeralPub, ephemeralPriv),
                nonce = nonce,
                hkdfInfo = hkdfInfo,
            )
            assertEquals("encrypt mismatch for $name", expectedEnvelope, produced)

            // Decrypt the pinned WebCrypto envelope and assert exact plaintext match.
            val decrypted = RelayCrypto.decrypt(expectedEnvelope, recipientPriv, hkdfInfo)
            assertEquals("decrypt mismatch for $name", plaintext, decrypted)
        }
    }

    @Test
    fun roundTripsEmptyAsciiAndUnicodePlaintexts() {
        val kp = RelayCrypto.generateKeyPair()
        val pubB64 = RelayCrypto.publicKeyX963B64(kp.public as ECPublicKey)

        for (text in listOf("", "hello world", "日本語テスト 🔐✨\nline two")) {
            val env = RelayCrypto.encrypt(pubB64, text)
            val raw = Base64.getDecoder().decode(env)
            assertEquals(0x04, raw[0].toInt())
            assertEquals(
                RelayCrypto.MIN_ENVELOPE_BYTES + text.toByteArray(StandardCharsets.UTF_8).size,
                raw.size,
            )
            assertEquals(text, RelayCrypto.decrypt(env, kp.private))
        }
    }

    @Test
    fun generatesFreshEphemeralKeyAndNoncePerMessage() {
        val kp = RelayCrypto.generateKeyPair()
        val pubB64 = RelayCrypto.publicKeyX963B64(kp.public as ECPublicKey)
        assertNotEquals(
            RelayCrypto.encrypt(pubB64, "identical"),
            RelayCrypto.encrypt(pubB64, "identical"),
        )
    }

    @Test
    fun rejectsTamperingWrongKeyAndMalformedInputs() {
        val kp = RelayCrypto.generateKeyPair()
        val wrong = RelayCrypto.generateKeyPair()
        val pubB64 = RelayCrypto.publicKeyX963B64(kp.public as ECPublicKey)
        val env = RelayCrypto.encrypt(pubB64, "integrity matters")
        val raw = Base64.getDecoder().decode(env)

        val positions = listOf(
            0,
            1,
            32,
            RelayCrypto.PUBLIC_KEY_X963_BYTES,
            RelayCrypto.PUBLIC_KEY_X963_BYTES + RelayCrypto.NONCE_BYTES,
            raw.size - 1,
        )
        for (pos in positions) {
            val tampered = raw.copyOf()
            tampered[pos] = (tampered[pos].toInt() xor 0xFF).toByte()
            assertThrows(RelayCrypto.RelayCryptoException::class.java) {
                RelayCrypto.decrypt(Base64.getEncoder().encodeToString(tampered), kp.private)
            }
        }

        assertThrows(RelayCrypto.RelayCryptoException::class.java) {
            RelayCrypto.decrypt(env, wrong.private)
        }
        assertThrows(RelayCrypto.RelayCryptoException::class.java) {
            RelayCrypto.decrypt(env, kp.private, hkdfInfo = "wrong-domain")
        }
        assertThrows(RelayCrypto.RelayCryptoException::class.java) {
            RelayCrypto.decrypt("AAAA", kp.private)
        }
        assertThrows(RelayCrypto.RelayCryptoException::class.java) {
            RelayCrypto.encrypt("AAAA", "hi")
        }
    }

    @Test
    fun matchesEverySharedSafetyNumberVectorInBothOrders() {
        val vectors = loadVectors().getJSONArray("safetyNumberVectors")
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val name = v.getString("name")
            val localPub = v.getString("localPublicKeyB64")
            val remotePub = v.getString("remotePublicKeyB64")
            val localId = if (v.isNull("localIdentityKeyB64")) null else v.getString("localIdentityKeyB64")
            val remoteId = if (v.isNull("remoteIdentityKeyB64")) null else v.getString("remoteIdentityKeyB64")
            val expected = v.getString("expectedSafetyNumber")

            assertEquals(
                "safety number forward mismatch for $name",
                expected,
                SafetyNumber.compute(localPub, remotePub, localId, remoteId),
            )
            assertEquals(
                "safety number reversed mismatch for $name",
                expected,
                SafetyNumber.compute(remotePub, localPub, remoteId, localId),
            )
        }

        assertNull(SafetyNumber.compute("", "AAAA"))
        assertNull(SafetyNumber.compute("not!base64", "AAAA"))
    }

    @Test
    fun verifiesSharedEcdsaP256SignatureVectors() {
        val sigVectors = loadVectors().getJSONObject("signatureVectors")
        val raw = sigVectors.getJSONObject("rawEcdsaP256")
        val senderPub = raw.getString("senderPublicKeyX963B64")
        val msgBytes = raw.getString("messageUtf8").toByteArray(StandardCharsets.UTF_8)
        val rawSig = raw.getString("signatureP1363B64")

        assertTrue(RelaySignature.verifyBytes(senderPub, rawSig, msgBytes))
        assertFalse(RelaySignature.verifyBytes(senderPub, rawSig, msgBytes + '!'.code.toByte()))

        val sp = sigVectors.getJSONObject("signedPayloadV1")
        val payloadObj = sp.getJSONObject("payload")
        val payload = SignedPayload(
            messageId = payloadObj.getString("messageId"),
            sentAtMs = payloadObj.getLong("sentAtMs"),
            recipientPublicKeyX963B64 = payloadObj.getString("recipientPublicKeyX963B64"),
            body = payloadObj.getString("body"),
        )
        assertEquals(
            sp.getString("canonicalUtf8"),
            String(RelaySignature.canonicalSignedPayload(payload), StandardCharsets.UTF_8),
        )
        assertTrue(
            RelaySignature.verifyPayload(
                sp.getString("senderPublicKeyX963B64"),
                sp.getString("signatureP1363B64"),
                payload,
            ),
        )

        val otherRecipient = RelayCrypto.publicKeyX963B64(RelayCrypto.generateKeyPair().public as ECPublicKey)
        assertFalse(
            RelaySignature.verifyPayload(
                sp.getString("senderPublicKeyX963B64"),
                sp.getString("signatureP1363B64"),
                payload.copy(recipientPublicKeyX963B64 = otherRecipient),
            ),
        )
    }

    @Test
    fun signsAndVerifiesRoundTripAndHandlesDerP1363EdgeCases() {
        val sender = RelaySignature.generateSigningKeyPair()
        val other = RelaySignature.generateSigningKeyPair()
        val senderPub = RelayCrypto.publicKeyX963B64(sender.public as ECPublicKey)
        val otherPub = RelayCrypto.publicKeyX963B64(other.public as ECPublicKey)
        val recipientPub = RelayCrypto.publicKeyX963B64(RelayCrypto.generateKeyPair().public as ECPublicKey)

        val payload = SignedPayload(
            messageId = "kotlin-msg-1",
            sentAtMs = 1_767_123_456_789L,
            recipientPublicKeyX963B64 = recipientPub,
            body = "Signed with JVM JCA SHA256withECDSA -> IEEE P1363.",
        )
        val sig = RelaySignature.signPayload(sender.private, payload)
        assertEquals(RelaySignature.RAW_SIGNATURE_BYTES, Base64.getDecoder().decode(sig).size)
        assertTrue(RelaySignature.verifyPayload(senderPub, sig, payload))
        assertFalse(RelaySignature.verifyPayload(otherPub, sig, payload))

        // Edge cases for DER <-> IEEE P1363 conversion:
        // 1) Leading zero bytes in r, high-bit set in s (triggers 0x00 DER sign pad).
        val rawEdge = ByteArray(64)
        rawEdge[31] = 0x01 // r = 1 (31 leading zero bytes)
        rawEdge[32] = 0x80.toByte() // s starts with 0x80 (requires 0x00 sign pad in DER -> 33 bytes)
        rawEdge[63] = 0x7F
        val derEdge = RelaySignature.rawToDer(rawEdge)
        assertArrayEquals(rawEdge, RelaySignature.derToRaw(derEdge))

        // 2) Both r and s have high bit set (both require 0x00 sign pad -> 33 bytes each).
        val rawBothHigh = ByteArray(64) { 0xFF.toByte() }
        assertArrayEquals(rawBothHigh, RelaySignature.derToRaw(RelaySignature.rawToDer(rawBothHigh)))
    }
}
