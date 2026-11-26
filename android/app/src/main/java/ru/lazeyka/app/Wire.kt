package ru.lazeyka.app

import android.util.Base64

object Wire {
    const val ANNOUNCE: Byte = 1
    const val ACK: Byte = 2
    const val DATA: Byte = 3
    const val ERROR: Byte = 5
    const val CONTROL: Byte = 6
    const val PAD: Byte = 7

    data class Frame(val type: Byte, val chain: ByteArray, val payload: ByteArray)

    fun frame(type: Byte, chain: ByteArray, payload: ByteArray): ByteArray {
        val n = payload.size
        val out = ByteArray(26 + n)
        out[0] = 'M'.code.toByte(); out[1] = 'P'.code.toByte(); out[2] = 'X'.code.toByte(); out[3] = '1'.code.toByte()
        out[4] = 1
        out[5] = type
        chain.copyInto(out, 6, 0, 16)
        out[22] = (n shr 24).toByte()
        out[23] = (n shr 16).toByte()
        out[24] = (n shr 8).toByte()
        out[25] = n.toByte()
        payload.copyInto(out, 26)
        return out
    }

    fun pad(body: ByteArray, chain: ByteArray, profile: String): ByteArray {
        val target = when (profile) {
            "video" -> 1350
            "api_chat" -> 240
            "background_sync" -> 520
            else -> 980
        }
        if (body.size + 26 >= target) return body
        val filler = ByteArray(target - body.size - 26)
        return body + frame(PAD, chain, filler)
    }

    /** Returns the frame and how many bytes it consumed, or null if incomplete or broken. */
    fun take(buf: ByteArray, off: Int, len: Int): Pair<Frame, Int>? {
        if (len - off < 26) return null
        if (buf[off] != 'M'.code.toByte() || buf[off + 1] != 'P'.code.toByte() ||
            buf[off + 2] != 'X'.code.toByte() || buf[off + 3] != '1'.code.toByte() || buf[off + 4] != 1.toByte()
        ) return Pair(Frame(0, ByteArray(16), ByteArray(0)), -1)
        val n = ((buf[off + 22].toInt() and 0xff) shl 24) or ((buf[off + 23].toInt() and 0xff) shl 16) or
            ((buf[off + 24].toInt() and 0xff) shl 8) or (buf[off + 25].toInt() and 0xff)
        if (n > 8 shl 20) return Pair(Frame(0, ByteArray(16), ByteArray(0)), -1)
        if (len - off < 26 + n) return null
        val chain = buf.copyOfRange(off + 6, off + 22)
        val payload = buf.copyOfRange(off + 26, off + 26 + n)
        return Pair(Frame(buf[off + 5], chain, payload), 26 + n)
    }

    fun b64(data: ByteArray, pad: Boolean): String {
        var flags = Base64.NO_WRAP
        if (!pad) flags = flags or Base64.NO_PADDING
        return Base64.encodeToString(data, flags)
    }

    fun b64dec(s: String): ByteArray = try {
        Base64.decode(s, Base64.DEFAULT)
    } catch (_: Exception) {
        ByteArray(0)
    }

    fun hex(data: ByteArray): String = data.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
