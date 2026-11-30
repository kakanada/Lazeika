package ru.lazeyka.app

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * Минимальный HTTP/2 поверх TLS. Два транспорта:
 *
 *  - [H2Post] — один POST на соединение, как в версии 1: серверы 0.4.x и
 *    запасной путь, если узел не подтвердил v2;
 *  - [H2Mux] — долгоживущее соединение на цепочку: каждый проксируемый поток
 *    становится отдельным H2-потоком (stream), объявление и переобъявление
 *    тоже идут потоками того же соединения.
 *
 * Протокол MPX1 и кадры не меняются, отличается только транспорт.
 */

private const val H2_INITIAL_WINDOW = 16 shl 20
private const val H2_MAX_FRAME = 16384
private const val H2_MAGIC = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

private fun h2Frame(type: Int, flags: Int, stream: Int, payload: ByteArray): ByteArray {
    val out = ByteArray(9 + payload.size)
    val n = payload.size
    out[0] = (n shr 16).toByte(); out[1] = (n shr 8).toByte(); out[2] = n.toByte()
    out[3] = type.toByte(); out[4] = flags.toByte()
    out[5] = ((stream shr 24) and 0x7f).toByte()
    out[6] = (stream shr 16).toByte(); out[7] = (stream shr 8).toByte(); out[8] = stream.toByte()
    payload.copyInto(out, 9)
    return out
}

private fun h2Settings(id: Int, value: Int): ByteArray {
    val b = ByteArray(6)
    b[0] = (id shr 8).toByte(); b[1] = id.toByte()
    b[2] = (value shr 24).toByte(); b[3] = (value shr 16).toByte()
    b[4] = (value shr 8).toByte(); b[5] = value.toByte()
    return b
}

private fun h2Window(inc: Int): ByteArray = byteArrayOf(
    (inc shr 24).toByte(), (inc shr 16).toByte(), (inc shr 8).toByte(), inc.toByte()
)

private fun h2HpackInt(first: Int, bits: Int, value: Int): ByteArray {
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

private fun h2HpackString(s: String): ByteArray {
    val b = s.toByteArray(Charsets.US_ASCII)
    return h2HpackInt(0, 7, b.size) + b
}

/** Заголовки запроса. Literal without indexing, новые имена — без HPACK-таблицы. */
private fun h2HeaderBlock(authority: String, path: String, contentType: String): ByteArray {
    val out = ArrayList<Byte>()
    fun add(name: String, value: String) {
        out.add(0)
        out.addAll(h2HpackString(name).toList())
        out.addAll(h2HpackString(value).toList())
    }
    add(":method", "POST")
    add(":scheme", "https")
    add(":authority", authority)
    add(":path", path)
    add("content-type", contentType)
    add("user-agent", "Mozilla/5.0")
    return ByteArray(out.size) { out[it] }
}

private fun h2ReadFully(input: InputStream, n: Int): ByteArray? {
    val b = ByteArray(n)
    var off = 0
    while (off < n) {
        val r = input.read(b, off, n - off)
        if (r < 0) return null
        off += r
    }
    return b
}

private fun h2Tls(raw: Socket, host: String, port: Int): SSLSocket {
    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
    val s = factory.createSocket(raw, host, port, true) as SSLSocket
    val params = s.sslParameters
    params.applicationProtocols = arrayOf("h2")
    params.serverNames = listOf(SNIHostName(host))
    s.sslParameters = params
    // Провайдер может молча съесть ClientHello (блокировка по SNI): без таймаута
    // рукопожатие висело бы и задерживало объявление цепочки.
    s.soTimeout = 8000
    s.startHandshake()
    return s
}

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
            val s = h2Tls(raw, host, port)
            if (s.applicationProtocol != "h2") {
                s.close()
                return false
            }
            ssl = s
            output = s.outputStream
            s.soTimeout = 0
            synchronized(writeLock) {
                val o = output ?: return false
                o.write(H2_MAGIC.toByteArray(Charsets.US_ASCII))
                o.write(h2Frame(4, 0, 0, h2Settings(4, H2_INITIAL_WINDOW)))
                o.write(h2Frame(8, 0, 0, h2Window(H2_INITIAL_WINDOW)))
                o.write(h2Frame(1, 0x4, 1, h2HeaderBlock(host, path, contentType)))
                o.write(h2Frame(8, 0, 1, h2Window(H2_INITIAL_WINDOW)))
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
                    o.write(h2Frame(0, 0, 1, data.copyOfRange(off, off + n)))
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
                val head = h2ReadFully(input, 9) ?: break
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val payload = if (len == 0) ByteArray(0) else h2ReadFully(input, len) ?: break
                when (type) {
                    4 -> if (flags and 0x1 == 0) {
                        synchronized(writeLock) { output?.write(h2Frame(4, 0x1, 0, ByteArray(0))); output?.flush() }
                    }
                    6 -> synchronized(writeLock) { output?.write(h2Frame(6, 0x1, 0, payload)); output?.flush() }
                    0 -> if (payload.isNotEmpty()) {
                        onData(payload)
                        // Окно потока пополняется по мере чтения, иначе большая
                        // загрузка встанет на исчерпании 32 МиБ.
                        synchronized(writeLock) {
                            val o = output
                            if (o != null) {
                                o.write(h2Frame(8, 0, 0, h2Window(payload.size)))
                                o.write(h2Frame(8, 0, 1, h2Window(payload.size)))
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
}

/**
 * Долгоживущее TLS/HTTP2-соединение версии 2: одна сессия на цепочку,
 * произвольное число H2-потоков. Сокет читает отдельный поток-насос, поэтому
 * вызывающие потоки не блокируют друг друга и не трогают сокет напрямую.
 */
class H2Mux(
    private val host: String,
    private val port: Int,
    private val protect: (Socket) -> Boolean,
    private val connectHost: String = host
) {
    private class Stream(val id: Int) {
        val queue = LinkedBlockingQueue<ByteArray>()
        @Volatile var closed = false
        @Volatile var remoteEnded = false
        /** Сколько байт ещё можно записать в поток по окну сервера. */
        @Volatile var sendWindow = 65535L
    }

    private var ssl: SSLSocket? = null
    private var output: OutputStream? = null
    private val outLock = Any()
    private val winLock = Any()
    private var connWindow = 65535L
    @Volatile private var initialWindow = 65535L
    private val streams = ConcurrentHashMap<Int, Stream>()
    private val nextStream = AtomicInteger(1)
    private var pump: Thread? = null

    @Volatile var alive = false
        private set
    @Volatile var lastError = ""
        private set

    fun open(): Boolean {
        return try {
            val raw = Socket()
            protect(raw)
            raw.connect(InetSocketAddress(connectHost, port), 8000)
            raw.tcpNoDelay = true
            val s = h2Tls(raw, host, port)
            if (s.applicationProtocol != "h2") {
                s.close()
                lastError = "сервер не выбрал HTTP/2"
                return false
            }
            ssl = s
            output = s.outputStream
            s.soTimeout = 0
            if (!writeRaw(H2_MAGIC.toByteArray(Charsets.US_ASCII)) ||
                !writeRaw(h2Frame(4, 0, 0, h2Settings(4, H2_INITIAL_WINDOW))) ||
                !writeRaw(h2Frame(8, 0, 0, h2Window(H2_INITIAL_WINDOW)))
            ) {
                close()
                return false
            }
            alive = true
            android.util.Log.i("Lazeyka", "mux: общее соединение открыто ($host:$port)")
            pump = thread(name = "h2mux-read", isDaemon = true) {
                pumpLoop()
            }
            true
        } catch (_: Exception) {
            lastError = "нет связи с первым сервером"
            close()
            false
        }
    }

    /** Новый POST-поток. Возвращает id потока или -1. */
    fun openStream(path: String, contentType: String): Int {
        if (!alive) return -1
        val id = nextStream.getAndAdd(2)
        if (id <= 0 || id > 0x3fffffff) return -1
        val st = Stream(id)
        st.sendWindow = synchronized(winLock) { initialWindow }
        streams[id] = st
        if (!writeRaw(h2Frame(1, 0x4, id, h2HeaderBlock(host, path, contentType)))) {
            streams.remove(id)
            return -1
        }
        android.util.Log.d("Lazeyka", "mux: поток $id открыт")
        return id
    }

    /** Дописать байты в тело потока. false — соединение или поток сломались. */
    fun writeStream(id: Int, data: ByteArray): Boolean {
        val st = streams[id] ?: return false
        var off = 0
        var waited = 0
        while (off < data.size) {
            if (!alive) return false
            var take = 0
            while (take <= 0) {
                synchronized(winLock) {
                    val room = minOf(connWindow, st.sendWindow)
                    if (room > 0L) take = minOf(H2_MAX_FRAME.toLong(), (data.size - off).toLong(), room).toInt()
                }
                if (take > 0) break
                if (!alive) return false
                if (waited >= 15000) {
                    lastError = "окно отправки не пополняется"
                    return false
                }
                Thread.sleep(5)
                waited += 5
            }
            synchronized(winLock) {
                connWindow -= take
                st.sendWindow -= take
            }
            if (!writeRaw(h2Frame(0, 0, id, data.copyOfRange(off, off + take)))) return false
            off += take
        }
        return true
    }

    /**
     * Байты ответа. Пустой массив — за waitMs ничего не пришло, null — поток
     * закрыт (сервер закончил ответ или сбросил его).
     */
    fun readStream(id: Int, waitMs: Long): ByteArray? {
        val st = streams[id] ?: return null
        val got = try {
            st.queue.poll(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            null
        } ?: return ByteArray(0)
        if (got.isEmpty()) {
            if (st.closed) {
                streams.remove(id)
                return null
            }
            return ByteArray(0)
        }
        return got
    }

    /** Закрыть один поток; остальные продолжают работать. */
    fun closeStream(id: Int) {
        val st = streams.remove(id) ?: return
        st.closed = true
        st.queue.offer(ByteArray(0))
        if (!st.remoteEnded && alive) {
            writeRaw(h2Frame(3, 0, id, byteArrayOf(0, 0, 0, 0x08)))
        }
    }

    fun close() {
        alive = false
        android.util.Log.i("Lazeyka", "mux: общее соединение закрыто")
        val s = ssl
        ssl = null
        output = null
        try { s?.close() } catch (_: Exception) {}
        for (st in streams.values) {
            st.closed = true
            st.queue.offer(ByteArray(0))
        }
        streams.clear()
    }

    /** Сколько потоков ещё открыто (для журнала/диагностики). */
    fun streamCount(): Int = streams.size

    private fun writeRaw(data: ByteArray): Boolean {
        return try {
            synchronized(outLock) {
                val o = output ?: return false
                o.write(data)
                o.flush()
            }
            true
        } catch (_: Exception) {
            alive = false
            false
        }
    }

    private fun pumpLoop() {
        val input = try {
            ssl?.inputStream
        } catch (_: Exception) {
            null
        }
        try {
            if (input == null) return
            while (alive) {
                val head = h2ReadFully(input, 9) ?: break
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val sid = (((head[5].toInt() and 0x7f) shl 24) or ((head[6].toInt() and 0xff) shl 16) or
                    ((head[7].toInt() and 0xff) shl 8) or (head[8].toInt() and 0xff))
                val payload = if (len == 0) ByteArray(0) else h2ReadFully(input, len) ?: break
                when (type) {
                    0 -> onData(sid, flags, payload)
                    1 -> if (flags and 0x1 != 0) markEnded(sid)
                    3 -> markEnded(sid)
                    4 -> if (flags and 0x1 == 0) {
                        applySettings(payload)
                        writeRaw(h2Frame(4, 0x1, 0, ByteArray(0)))
                    }
                    6 -> if (flags and 0x1 == 0) writeRaw(h2Frame(6, 0x1, 0, payload))
                    7 -> {
                        lastError = "сервер закрыл соединение"
                        break
                    }
                    8 -> applyWindowUpdate(sid, payload)
                }
            }
        } catch (_: Exception) {
        } finally {
            alive = false
            for (st in streams.values) {
                st.closed = true
                st.queue.offer(ByteArray(0))
            }
        }
    }

    private fun onData(sid: Int, flags: Int, payload: ByteArray) {
        val st = streams[sid]
        if (st != null && payload.isNotEmpty()) st.queue.offer(payload)
        if (flags and 0x1 != 0) markEnded(sid)
        if (payload.isNotEmpty()) {
            // Окно приёма пополняем по мере чтения: иначе большая загрузка
            // встанет, когда сервер выберет стартовые 16 МиБ. Для потока,
            // закрытого флагом END_STREAM, WINDOW_UPDATE слать нельзя.
            writeRaw(h2Frame(8, 0, 0, h2Window(payload.size)))
            if (st != null && flags and 0x1 == 0) writeRaw(h2Frame(8, 0, sid, h2Window(payload.size)))
        }
    }

    private fun markEnded(sid: Int) {
        val st = streams[sid] ?: return
        st.remoteEnded = true
        st.closed = true
        st.queue.offer(ByteArray(0))
    }

    private fun applySettings(payload: ByteArray) {
        var i = 0
        while (i + 6 <= payload.size) {
            val id = ((payload[i].toInt() and 0xff) shl 8) or (payload[i + 1].toInt() and 0xff)
            val v = ((payload[i + 2].toLong() and 0xff) shl 24) or
                ((payload[i + 3].toLong() and 0xff) shl 16) or
                ((payload[i + 4].toLong() and 0xff) shl 8) or (payload[i + 5].toLong() and 0xff)
            if (id == 4) {
                synchronized(winLock) {
                    val delta = v - initialWindow
                    initialWindow = v
                    for (st in streams.values) st.sendWindow += delta
                }
            }
            i += 6
        }
    }

    private fun applyWindowUpdate(sid: Int, payload: ByteArray) {
        if (payload.size < 4) return
        val inc = (((payload[0].toInt() and 0x7f) shl 24) or ((payload[1].toInt() and 0xff) shl 16) or
            ((payload[2].toInt() and 0xff) shl 8) or (payload[3].toInt() and 0xff)).toLong()
        synchronized(winLock) {
            if (sid == 0) connWindow += inc else streams[sid]?.let { it.sendWindow += inc }
        }
    }
}
