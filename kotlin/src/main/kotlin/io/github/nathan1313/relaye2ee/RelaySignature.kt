package io.github.nathan1313.relaye2ee

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

data class SignedPayload(
    val messageId: String,
    val sentAtMs: Long,
    val recipientPublicKeyX963B64: String,
    val body: String,
)

/**
 * Cross-platform ECDSA P-256 sender authentication using IEEE P1363 raw signatures (`r || s`, 64 bytes).
 *
 * JCA's `SHA256withECDSA` speaks ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`), whereas
 * WebCrypto and Apple CryptoKit speak 64-byte IEEE P1363 `r || s`. [derToRaw] and [rawToDer]
 * bridge the wire format cleanly so signatures produced on any platform verify on all three.
 */
object RelaySignature {
    const val SIGNED_PAYLOAD_DOMAIN_V1 = "RELAY-E2EE-SIG-V1"
    const val RAW_SIGNATURE_BYTES = 64

    fun generateSigningKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    fun canonicalSignedPayload(payload: SignedPayload): ByteArray =
        "$SIGNED_PAYLOAD_DOMAIN_V1\n${payload.messageId}\n${payload.sentAtMs}\n${payload.recipientPublicKeyX963B64}\n${payload.body}"
            .toByteArray(StandardCharsets.UTF_8)

    /** Signs arbitrary bytes with ECDSA P-256 + SHA-256, returning Base64 of the 64-byte IEEE P1363 `r || s` signature. */
    fun signBytes(privateKey: PrivateKey, message: ByteArray): String {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(message)
            sign()
        }
        return Base64.getEncoder().encodeToString(derToRaw(der))
    }

    /** Verifies a Base64 64-byte IEEE P1363 signature against a Base64 65-byte uncompressed X9.63 public key. */
    fun verifyBytes(
        publicKeyX963B64: String,
        signatureP1363B64: String,
        message: ByteArray,
    ): Boolean = try {
        val sigRaw = Base64.getDecoder().decode(signatureP1363B64)
        if (sigRaw.size != RAW_SIGNATURE_BYTES) {
            false
        } else {
            val pubBytes = Base64.getDecoder().decode(publicKeyX963B64)
            val pub = RelayCrypto.publicKeyFromX963(pubBytes)
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(pub)
                update(message)
                verify(rawToDer(sigRaw))
            }
        }
    } catch (_: Exception) {
        false
    }

    fun signPayload(privateKey: PrivateKey, payload: SignedPayload): String =
        signBytes(privateKey, canonicalSignedPayload(payload))

    fun verifyPayload(
        senderPublicKeyX963B64: String,
        signatureP1363B64: String,
        payload: SignedPayload,
    ): Boolean = verifyBytes(senderPublicKeyX963B64, signatureP1363B64, canonicalSignedPayload(payload))

    /** Converts an ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) to 64-byte IEEE P1363 `r || s`. */
    fun derToRaw(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
        var offset = 1
        val seqLenByte = der[offset++].toInt() and 0xFF
        val seqLen = if ((seqLenByte and 0x80) == 0) {
            seqLenByte
        } else {
            val count = seqLenByte and 0x7F
            require(count in 1..2 && offset + count <= der.size) { "Invalid DER sequence length" }
            var len = 0
            repeat(count) { len = (len shl 8) or (der[offset++].toInt() and 0xFF) }
            len
        }
        require(offset + seqLen == der.size) { "DER length mismatch" }

        fun readInteger(): ByteArray {
            require(offset + 2 <= der.size && der[offset++] == 0x02.toByte()) { "Expected ASN.1 INTEGER" }
            val len = der[offset++].toInt() and 0xFF
            require(len > 0 && offset + len <= der.size) { "Invalid INTEGER length" }
            val bytes = der.copyOfRange(offset, offset + len)
            offset += len
            // Strip a single DER sign-padding zero byte if present, then check <= 32 bytes.
            val stripped = if (bytes.size > 1 && bytes[0] == 0x00.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
            require(stripped.size <= 32) { "ECDSA coordinate exceeds 32 bytes" }
            return ByteArray(32 - stripped.size) + stripped
        }

        val r = readInteger()
        val s = readInteger()
        require(offset == der.size) { "Unexpected trailing bytes in DER signature" }
        return r + s
    }

    /** Converts a 64-byte IEEE P1363 `r || s` signature to canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`. */
    fun rawToDer(raw: ByteArray): ByteArray {
        require(raw.size == RAW_SIGNATURE_BYTES) { "Expected $RAW_SIGNATURE_BYTES-byte IEEE P1363 signature" }
        fun encodeInteger(coord: ByteArray): ByteArray {
            val minimal = BigInteger(1, coord).toByteArray()
            return byteArrayOf(0x02, minimal.size.toByte()) + minimal
        }
        val body = encodeInteger(raw.copyOfRange(0, 32)) + encodeInteger(raw.copyOfRange(32, 64))
        return if (body.size < 128) {
            byteArrayOf(0x30, body.size.toByte()) + body
        } else {
            byteArrayOf(0x30, 0x81.toByte(), body.size.toByte()) + body
        }
    }
}
