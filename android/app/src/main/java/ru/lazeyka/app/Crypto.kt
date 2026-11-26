package ru.lazeyka.app

import org.bouncycastle.crypto.macs.Poly1305
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.security.SecureRandom

object Crypto {
    private val rng = SecureRandom()
    val ready: Boolean = selfTest()

    fun random(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    fun hkdfSha3(ikm: ByteArray, info: String): ByteArray {
        val sha3 = org.bouncycastle.crypto.digests.SHA3Digest(256)
        val mac = org.bouncycastle.crypto.macs.HMac(sha3)
        mac.init(KeyParameter(ByteArray(32)))
        mac.update(ikm, 0, ikm.size)
        val prk = ByteArray(mac.macSize)
        mac.doFinal(prk, 0)
        val mac2 = org.bouncycastle.crypto.macs.HMac(org.bouncycastle.crypto.digests.SHA3Digest(256))
        mac2.init(KeyParameter(prk))
        val infoBytes = info.toByteArray(Charsets.UTF_8)
        mac2.update(infoBytes, 0, infoBytes.size)
        mac2.update(byteArrayOf(1), 0, 1)
        val out = ByteArray(32)
        mac2.doFinal(out, 0)
        return out
    }

    fun seal(key: ByteArray, ad: ByteArray, plain: ByteArray): ByteArray {
        val nonce = random(12)
        val body = aead(true, key, nonce, ad, plain)
        return nonce + body
    }

    fun open(key: ByteArray, ad: ByteArray, blob: ByteArray): ByteArray? {
        if (blob.size < 28) return null
        val nonce = blob.copyOfRange(0, 12)
        val body = blob.copyOfRange(12, blob.size)
        return try {
            aead(false, key, nonce, ad, body)
        } catch (_: Exception) {
            null
        }
    }

    private fun aead(encrypt: Boolean, key: ByteArray, nonce: ByteArray, ad: ByteArray, input: ByteArray): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, ad))
        val out = ByteArray(c.getOutputSize(input.size))
        var n = c.processBytes(input, 0, input.size, out, 0)
        n += c.doFinal(out, n)
        return out.copyOf(n)
    }

    fun b32decode(text: String): ByteArray {
        val out = ArrayList<Byte>()
        var buf = 0
        var bits = 0
        for (ch0 in text) {
            if (ch0 == '=' || ch0 == ' ' || ch0 == '\n' || ch0 == '\r') continue
            val ch = ch0.lowercaseChar()
            val v = when (ch) {
                in 'a'..'z' -> ch - 'a'
                in '2'..'7' -> ch - '2' + 26
                else -> continue
            }
            buf = (buf shl 5) or v
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((buf shr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }

    fun decodeKey(text: String): ByteArray? {
        val s = text.trim()
        if (!s.startsWith("mpk1.")) return null
        val raw = b32decode(s.substring(5))
        return if (raw.size == 32) raw else null
    }

    private fun selfTest(): Boolean {
        val key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        val msg = "Cryptographic Forum Research Group".toByteArray(Charsets.US_ASCII)
        val mac = Poly1305()
        mac.init(KeyParameter(key))
        mac.update(msg, 0, msg.size)
        val tag = ByteArray(16)
        mac.doFinal(tag, 0)
        return hex(tag) == "a8061dc1305136c6c22b8baf0c0127a9"
    }

    private fun hex(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        return out
    }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
