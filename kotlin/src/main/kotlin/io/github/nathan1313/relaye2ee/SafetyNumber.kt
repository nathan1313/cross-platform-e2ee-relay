package io.github.nathan1313.relaye2ee

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale

/**
 * Out-of-band Safety Numbers for detecting relay key substitution (MITM).
 *
 * Produces a symmetric 60-digit verification code (12 space-separated groups of 5 digits)
 * derived from both peers' public keys, ordered lexicographically so both parties compute
 * the exact same number regardless of argument order.
 *
 * Byte-compatible with TypeScript `computeSafetyNumber` and Swift `SafetyNumber.compute`.
 */
object SafetyNumber {
    const val DOMAIN_V1 = "relay-e2ee-safety-number-v1"
    const val DOMAIN_V2 = "relay-e2ee-safety-number-v2"

    fun compute(
        localPublicKeyB64: String,
        remotePublicKeyB64: String,
        localIdentityKeyB64: String? = null,
        remoteIdentityKeyB64: String? = null,
    ): String? {
        val dec = Base64.getDecoder()
        val localEnc = runCatching { dec.decode(localPublicKeyB64) }.getOrNull()?.takeIf { it.isNotEmpty() } ?: return null
        val remoteEnc = runCatching { dec.decode(remotePublicKeyB64) }.getOrNull()?.takeIf { it.isNotEmpty() } ?: return null

        val withIdentity = localIdentityKeyB64 != null && remoteIdentityKeyB64 != null
        fun combine(agreement: ByteArray, identityB64: String?): ByteArray? {
            if (!withIdentity) return agreement
            val id = identityB64?.let { runCatching { dec.decode(it) }.getOrNull() }?.takeIf { it.isNotEmpty() } ?: return null
            return agreement + id
        }

        val localFull = combine(localEnc, localIdentityKeyB64) ?: return null
        val remoteFull = combine(remoteEnc, remoteIdentityKeyB64) ?: return null
        if (localFull.size > 0xFFFF || remoteFull.size > 0xFFFF) return null

        val ordered = listOf(localFull, remoteFull).sortedWith(::compareUnsigned)
        val md = MessageDigest.getInstance("SHA-256")
        val domain = if (withIdentity) DOMAIN_V2 else DOMAIN_V1
        md.update(domain.toByteArray(StandardCharsets.UTF_8))
        for (key in ordered) {
            md.update((key.size ushr 8).toByte())
            md.update(key.size.toByte())
            md.update(key)
        }
        val digest = md.digest()
        return (0 until 12).joinToString(" ") { i ->
            val value = (((digest[i * 2].toInt() and 0xFF) shl 8) or (digest[i * 2 + 1].toInt() and 0xFF)) % 100_000
            String.format(Locale.US, "%05d", value)
        }
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val diff = (a[i].toInt() and 0xFF).compareTo(b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size.compareTo(b.size)
    }
}
