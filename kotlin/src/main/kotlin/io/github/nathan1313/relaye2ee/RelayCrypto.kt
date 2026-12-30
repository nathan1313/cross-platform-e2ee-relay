package io.github.nathan1313.relaye2ee

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform E2EE sealed envelope encryption using standard JVM / Android JCA.
 *
 * Byte-compatible with the TypeScript (WebCrypto) and Swift (Apple CryptoKit)
 * implementations in this repository:
 * - Key agreement: Ephemeral-Static ECDH on NIST P-256 (secp256r1), uncompressed X9.63 public points (65 bytes).
 * - Key derivation: HKDF-SHA256 (RFC 5869), empty salt (32 zero bytes), info `"relay-e2ee-v1"`, 32-byte key.
 * - AEAD: AES-256-GCM, 12-byte nonce, empty AAD, 16-byte tag appended.
 * - Wire envelope: `base64( ephemeralPubX963(65) || nonce(12) || ciphertext || tag(16) )`.
 */
object RelayCrypto {
    const val DEFAULT_HKDF_INFO = "relay-e2ee-v1"
    const val PUBLIC_KEY_X963_BYTES = 65
    const val NONCE_BYTES = 12
    const val GCM_TAG_BYTES = 16
    const val GCM_TAG_BITS = GCM_TAG_BYTES * 8
    const val MIN_ENVELOPE_BYTES = PUBLIC_KEY_X963_BYTES + NONCE_BYTES + GCM_TAG_BYTES // 93

    private val secureRandom = SecureRandom()

    class RelayCryptoException(message: String, cause: Throwable? = null) : Exception(message, cause)

    internal fun p256Params(): ECParameterSpec =
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }

    /** Generates a fresh P-256 ECDH keypair. */
    fun generateKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    /** Encodes a P-256 public key as standard Base64 of the 65-byte uncompressed X9.63 point (`0x04 || X || Y`). */
    fun publicKeyX963B64(pub: ECPublicKey): String =
        Base64.getEncoder().encodeToString(publicKeyToX963Bytes(pub))

    /** Encodes a P-256 public key as a 65-byte uncompressed X9.63 point (`0x04 || X || Y`). */
    fun publicKeyToX963Bytes(pub: ECPublicKey): ByteArray {
        val x = unsigned32(pub.w.affineX)
        val y = unsigned32(pub.w.affineY)
        return byteArrayOf(0x04) + x + y
    }

    /** Parses a 65-byte uncompressed X9.63 point (`0x04 || X || Y`) into a JCA [ECPublicKey]. */
    fun publicKeyFromX963(point: ByteArray): ECPublicKey {
        if (point.size != PUBLIC_KEY_X963_BYTES || point[0] != 0x04.toByte()) {
            throw RelayCryptoException("Public key must be a 65-byte uncompressed P-256 X9.63 point")
        }
        val w = ECPoint(
            BigInteger(1, point.copyOfRange(1, 33)),
            BigInteger(1, point.copyOfRange(33, 65)),
        )
        return try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(w, p256Params())) as ECPublicKey
        } catch (e: Exception) {
            throw RelayCryptoException("Invalid P-256 public key point", e)
        }
    }

    /** Imports a 32-byte big-endian unsigned private scalar `d` as a JCA P-256 [ECPrivateKey]. */
    fun privateKeyFromRawScalar(scalar: ByteArray): ECPrivateKey {
        if (scalar.size != 32) {
            throw RelayCryptoException("P-256 private scalar must be 32 bytes, got ${scalar.size}")
        }
        return KeyFactory.getInstance("EC").generatePrivate(
            ECPrivateKeySpec(BigInteger(1, scalar), p256Params()),
        ) as ECPrivateKey
    }

    /** Encrypts UTF-8 [plaintext] to [recipientPublicKeyX963B64] with a fresh ephemeral key and random nonce. */
    fun encrypt(
        recipientPublicKeyX963B64: String,
        plaintext: String,
        hkdfInfo: String = DEFAULT_HKDF_INFO,
    ): String {
        val nonce = ByteArray(NONCE_BYTES).also { secureRandom.nextBytes(it) }
        return encryptDeterministic(
            recipientPublicKeyX963B64 = recipientPublicKeyX963B64,
            plaintext = plaintext,
            ephemeral = generateKeyPair(),
            nonce = nonce,
            hkdfInfo = hkdfInfo,
        )
    }

    /**
     * Deterministic encryption with caller-supplied ephemeral keypair and 12-byte nonce.
     * Intended ONLY for cross-platform test vector verification — never pass fixed values in production.
     */
    fun encryptDeterministic(
        recipientPublicKeyX963B64: String,
        plaintext: String,
        ephemeral: KeyPair,
        nonce: ByteArray,
        hkdfInfo: String = DEFAULT_HKDF_INFO,
    ): String {
        if (nonce.size != NONCE_BYTES) {
            throw RelayCryptoException("Nonce must be $NONCE_BYTES bytes")
        }
        val recipientPubBytes = decodeBase64Strict(recipientPublicKeyX963B64, "recipient public key")
        val recipientPub = publicKeyFromX963(recipientPubBytes)
        return try {
            val shared = ecdhSharedSecret(ephemeral.private, recipientPub)
            val key = hkdfSha256(shared, hkdfInfo.toByteArray(StandardCharsets.UTF_8))
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            val ciphertextAndTag = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
            val ephemeralPubBytes = publicKeyToX963Bytes(ephemeral.public as ECPublicKey)
            Base64.getEncoder().encodeToString(ephemeralPubBytes + nonce + ciphertextAndTag)
        } catch (e: RelayCryptoException) {
            throw e
        } catch (e: Exception) {
            throw RelayCryptoException("Encryption failed", e)
        }
    }

    /** Decrypts a Base64-encoded sealed envelope with the recipient's P-256 private key. */
    fun decrypt(
        envelopeB64: String,
        recipientPrivateKey: PrivateKey,
        hkdfInfo: String = DEFAULT_HKDF_INFO,
    ): String {
        val envelope = decodeBase64Strict(envelopeB64, "envelope")
        if (envelope.size < MIN_ENVELOPE_BYTES) {
            throw RelayCryptoException("Envelope too short: ${envelope.size} bytes")
        }
        val ephemeralBytes = envelope.copyOfRange(0, PUBLIC_KEY_X963_BYTES)
        val nonce = envelope.copyOfRange(PUBLIC_KEY_X963_BYTES, PUBLIC_KEY_X963_BYTES + NONCE_BYTES)
        val ciphertextAndTag = envelope.copyOfRange(PUBLIC_KEY_X963_BYTES + NONCE_BYTES, envelope.size)
        if (ephemeralBytes[0] != 0x04.toByte()) {
            throw RelayCryptoException("Ephemeral public key is not an uncompressed X9.63 point")
        }
        return try {
            val ephemeralPub = publicKeyFromX963(ephemeralBytes)
            val shared = ecdhSharedSecret(recipientPrivateKey, ephemeralPub)
            val key = hkdfSha256(shared, hkdfInfo.toByteArray(StandardCharsets.UTF_8))
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            String(cipher.doFinal(ciphertextAndTag), StandardCharsets.UTF_8)
        } catch (e: RelayCryptoException) {
            throw e
        } catch (e: Exception) {
            throw RelayCryptoException("Decryption failed", e)
        }
    }

    private fun ecdhSharedSecret(privateKey: PrivateKey, peerPublicKey: ECPublicKey): ByteArray {
        val raw = KeyAgreement.getInstance("ECDH").run {
            init(privateKey)
            doPhase(peerPublicKey, true)
            generateSecret()
        }
        // Standard JCA returns 32 bytes for P-256; left-pad defensively if a provider trims leading zeros.
        return if (raw.size == 32) raw else ByteArray(32 - raw.size) + raw
    }

    /** RFC 5869 HKDF-SHA256 with empty salt (32 zero bytes) and single 32-byte output block. */
    private fun hkdfSha256(ikm: ByteArray, info: ByteArray): ByteArray {
        val prk = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
            doFinal(ikm)
        }
        return Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(prk, "HmacSHA256"))
            doFinal(info + byteArrayOf(0x01))
        }
    }

    private fun decodeBase64Strict(input: String, label: String): ByteArray =
        try {
            Base64.getDecoder().decode(input)
        } catch (e: IllegalArgumentException) {
            throw RelayCryptoException("Invalid Base64 $label", e)
        }

    internal fun unsigned32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        val trimmed = if (raw.size > 32) raw.copyOfRange(raw.size - 32, raw.size) else raw
        return ByteArray(32 - trimmed.size) + trimmed
    }
}
