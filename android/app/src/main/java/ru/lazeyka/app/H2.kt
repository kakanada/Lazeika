package ru.lazeyka.app

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * One long POST over HTTP/2. The request body stays open so frames can be
 * written while the response is read.
 */
class H2Post(
    private val host: String,
    private val port: Int,
    private val path: String,
    private val contentType: String,
    private val protect: (Socket) -> Boolean,
    // Куда идти по TCP. Обычно совпадает с host, но у узла без домена в DNS
    // это IP, а TLS-имя и сертификат остаются от домена.
    private val connectHost: String = host
) {
    private var ssl: SSLSocket? = null
    private var output: OutputStream? = null
    @Volatile var failed = false
    private val writeLock = Any()
    private var streamOpen = false

    fun open(): Boolean {
        return try {
            val raw = Socket()
            protect(raw)
            raw.connect(InetSocketAddress(connectHost, port), 8000)
            raw.tcpNoDelay = true
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val s = factory.createSocket(raw, host, port, true) as SSLSocket
            val params = s.sslParameters
            params.applicationProtocols = arrayOf("h2")
            params.serverNames = listOf(SNIHostName(host))
            s.sslParameters = params
            s.startHandshake()
            if (s.applicationProtocol != "h2") {
                s.close()
                return false
            }
            ssl = s
            output = s.outputStream
            s.soTimeout = 0
            synchronized(writeLock) {
                val o = output ?: return false
                o.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
                o.write(frame(4, 0, 0, settings(4, 16 shl 20)))
                o.write(frame(8, 0, 0, window(16 shl 20)))
                val hdrs = headerBlock()
                o.write(frame(1, 0x4, 1, hdrs))
                o.write(frame(8, 0, 1, window(16 shl 20)))
                o.flush()
            }
            streamOpen = true
            true
        } catch (_: Exception) {
            failed = true
            close()
            false
        }
    }

    fun write(data: ByteArray) {
        if (!streamOpen || failed) return
        try {
            synchronized(writeLock) {
                val o = output ?: return
                var off = 0
                while (off < data.size) {
                    val n = minOf(16384, data.size - off)
                    o.write(frame(0, 0, 1, data.copyOfRange(off, off + n)))
                    off += n
                }
                o.flush()
            }
        } catch (_: Exception) {
            failed = true
        }
    }

    fun readLoop(onData: (ByteArray) -> Unit) {
        val input = try {
            ssl?.inputStream
        } catch (_: Exception) {
            null
        } ?: return
        try {
            while (!failed) {
                val head = readFully(input, 9) ?: break
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val payload = if (len == 0) ByteArray(0) else readFully(input, len) ?: break
                when (type) {
                    4 -> if (flags and 0x1 == 0) {
                        synchronized(writeLock) { output?.write(frame(4, 0x1, 0, ByteArray(0))); output?.flush() }
                    }
                    6 -> synchronized(writeLock) { output?.write(frame(6, 0x1, 0, payload)); output?.flush() }
                    0 -> if (payload.isNotEmpty()) {
                        onData(payload)
                        // Окно потока пополняется по мере чтения, иначе большая
                        // загрузка встанет на исчерпании 32 МиБ.
                        synchronized(writeLock) {
                            val o = output
                            if (o != null) {
                                o.write(frame(8, 0, 0, window(payload.size)))
                                o.write(frame(8, 0, 1, window(payload.size)))
                                o.flush()
                            }
                        }
                    }
                    3 -> { failed = true; break }
                    7 -> { failed = true; break }
                }
            }
        } catch (_: Exception) {
            failed = true
        }
    }

    fun close() {
        streamOpen = false
        try { ssl?.close() } catch (_: Exception) {}
        ssl = null
        output = null
    }

    private fun headerBlock(): ByteArray {
        val out = ArrayList<Byte>()
        fun add(name: String, value: String) {
            out.add(0)
            out.addAll(hpackString(name).toList())
            out.addAll(hpackString(value).toList())
        }
        add(":method", "POST")
        add(":scheme", "https")
        add(":authority", host)
        add(":path", path)
        add("content-type", contentType)
        add("user-agent", "Mozilla/5.0")
        return ByteArray(out.size) { out[it] }
    }

    private fun hpackString(s: String): ByteArray {
        val b = s.toByteArray(Charsets.US_ASCII)
        return hpackInt(0, 7, b.size) + b
    }

    private fun hpackInt(first: Int, bits: Int, value: Int): ByteArray {
        val max = (1 shl bits) - 1
        if (value < max) return byteArrayOf((first or value).toByte())
        val out = ArrayList<Byte>()
        out.add((first or max).toByte())
        var v = value - max
        while (v >= 128) {
            out.add(((v and 0x7f) or 0x80).toByte())
            v = v shr 7
        }
        out.add(v.toByte())
        return ByteArray(out.size) { out[it] }
    }

    private fun settings(id: Int, value: Int): ByteArray {
        val b = ByteArray(6)
        b[0] = (id shr 8).toByte(); b[1] = id.toByte()
        b[2] = (value shr 24).toByte(); b[3] = (value shr 16).toByte()
        b[4] = (value shr 8).toByte(); b[5] = value.toByte()
        return b
    }

    private fun window(inc: Int): ByteArray = byteArrayOf(
        (inc shr 24).toByte(), (inc shr 16).toByte(), (inc shr 8).toByte(), inc.toByte()
    )

    private fun frame(type: Int, flags: Int, stream: Int, payload: ByteArray): ByteArray {
        val out = ByteArray(9 + payload.size)
        val n = payload.size
        out[0] = (n shr 16).toByte(); out[1] = (n shr 8).toByte(); out[2] = n.toByte()
        out[3] = type.toByte(); out[4] = flags.toByte()
        out[5] = ((stream shr 24) and 0x7f).toByte()
        out[6] = (stream shr 16).toByte(); out[7] = (stream shr 8).toByte(); out[8] = stream.toByte()
        payload.copyInto(out, 9)
        return out
    }

    private fun readFully(input: InputStream, n: Int): ByteArray? {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) return null
            off += r
        }
        return b
    }
}
