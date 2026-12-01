package ru.lazeyka.app

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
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
 *
 * Маскировка: все соединения идут через один и тот же [Tls.open] — SNI домена
 * узла, ALPN h2, только TLS 1.3/1.2 и браузерный порядок шифров. Сессии
 * возобновляются одним общим кэшем. Пополнение окна HTTP/2 копится и уходит
 * одной записью раз в [WIN_UPDATE_THRESHOLD] байт, а не отдельными 30-байтными
 * записями на каждый кадр DATA.
 */

private const val H2_INITIAL_WINDOW = 16 shl 20
private const val H2_MAX_FRAME = 16384
private const val H2_MAGIC = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

/** Через сколько принятых байт отправлять накопленное пополнение окна. */
private const val WIN_UPDATE_THRESHOLD = 1 shl 20

/** После стольких байт в одном потоке считаем нагрузку крупной (видео). */
private const val BULK_BYTES = 512L * 1024

/** Общий TLS для всех соединений к узлам: один профиль, один кэш сессий. */
internal object Tls {
    // Как у Chrome: сначала TLS 1.3, затем ECDHE, только современные шифры.
    private val browserCiphers = arrayOf(
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA"
    )

    private val context: SSLContext by lazy {
        SSLContext.getInstance("TLS").apply {
            init(null, null, null)
            // Один кэш на процесс: повторные соединения к тому же узлу
            // возобновляют сессию (session ticket) вместо полного рукопожатия.
            clientSessionContext.setSessionTimeout(24 * 60 * 60)
            clientSessionContext.setSessionCacheSize(256)
        }
    }

    /** TLS-сокет с единым профилем. host — домен для SNI и сертификата. */
    fun open(raw: Socket, host: String, port: Int): SSLSocket {
        val s = context.socketFactory.createSocket(raw, host, port, true) as SSLSocket
        val p = s.sslParameters
        // Только TLS 1.3 и 1.2: без устаревших 1.0/1.1.
        p.protocols = arrayOf("TLSv1.3", "TLSv1.2")
        val supported = s.supportedCipherSuites.toHashSet()
        val suites = browserCiphers.filter { supported.contains(it) }
        if (suites.isNotEmpty()) p.cipherSuites = suites.toTypedArray()
        p.useCipherSuitesOrder = true
        p.applicationProtocols = arrayOf("h2")
        p.serverNames = listOf(SNIHostName(host))
        s.sslParameters = p
        return s
    }

    /** Сколько миллисекунд заняло рукопожатие до узла; -1 — не вышло. */
    fun handshake(connectHost: String, host: String, port: Int, protect: (Socket) -> Boolean): Long {
        val t0 = System.nanoTime()
        return try {
            val raw = Socket()
            protect(raw)
            raw.connect(InetSocketAddress(connectHost, port), 4000)
            raw.tcpNoDelay = true
            raw.receiveBufferSize = 256 * 1024
            raw.sendBufferSize = 256 * 1024
            val s = open(raw, host, port)
            s.soTimeout = 6000
            s.startHandshake()
            val ms = (System.nanoTime() - t0) / 1_000_000L
            try { s.session } catch (_: Exception) {}
            try { s.close() } catch (_: Exception) {}
            ms
        } catch (_: Exception) {
            -1
        }
    }
}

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

private fun h2Window(inc: Long): ByteArray {
    val v = inc.toInt()
    return byteArrayOf(
        (v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte()
    )
}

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
    raw.tcpNoDelay = true
    // Большие буферы сокета: на длинной загрузке меньше системных вызовов и
    // лучше работает окно. На задержку коротких запросов не влияет.
    try { raw.receiveBufferSize = 1 shl 20 } catch (_: Exception) {}
    try { raw.sendBufferSize = 1 shl 20 } catch (_: Exception) {}
    val s = Tls.open(raw, host, port)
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
            val s = h2Tls(raw, host, port)
            if (s.applicationProtocol != "h2") {
                s.close()
                return false
            }
            ssl = s
            output = BufferedOutputStream(s.outputStream, 32768)
            s.soTimeout = 0
            synchronized(writeLock) {
                val o = output ?: return false
                o.write(H2_MAGIC.toByteArray(Charsets.US_ASCII))
                o.write(h2Frame(4, 0, 0, h2Settings(4, H2_INITIAL_WINDOW)))
                o.write(h2Frame(8, 0, 0, h2Window(H2_INITIAL_WINDOW.toLong())))
                o.write(h2Frame(1, 0x4, 1, h2HeaderBlock(host, path, contentType)))
                o.write(h2Frame(8, 0, 1, h2Window(H2_INITIAL_WINDOW.toLong())))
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
                val out = ByteArrayOutputStream(9 + 16384)
                while (off < data.size) {
                    val n = minOf(16384, data.size - off)
                    out.write(h2Frame(0, 0, 1, data.copyOfRange(off, off + n)))
                    off += n
                }
                o.write(out.toByteArray())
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
        val buffered = BufferedInputStream(input, 65536)
        var pendingWindow = 0L
        try {
            while (!failed) {
                val head = h2ReadFully(buffered, 9) ?: break
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val payload = if (len == 0) ByteArray(0) else h2ReadFully(buffered, len) ?: break
                when (type) {
                    4 -> if (flags and 0x1 == 0) {
                        synchronized(writeLock) {
                            output?.write(h2Frame(4, 0x1, 0, ByteArray(0))); output?.flush()
                        }
                    }
                    6 -> synchronized(writeLock) {
                        output?.write(h2Frame(6, 0x1, 0, payload)); output?.flush()
                    }
                    0 -> if (payload.isNotEmpty()) {
                        onData(payload)
                        // Окно пополняем пачками: одна запись на мегабайт
                        // вместо двух 30-байтных записей на каждый кадр.
                        pendingWindow += payload.size
                        if (pendingWindow >= WIN_UPDATE_THRESHOLD) {
                            synchronized(writeLock) {
                                val o = output
                                if (o != null) {
                                    val buf = ByteArrayOutputStream(32)
                                    buf.write(h2Frame(8, 0, 0, h2Window(pendingWindow)))
                                    buf.write(h2Frame(8, 0, 1, h2Window(pendingWindow)))
                                    o.write(buf.toByteArray())
                                    o.flush()
                                }
                            }
                            pendingWindow = 0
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
        /** Сколько байт пришло в этот поток: крупный поток — это видео. */
        @Volatile var received = 0L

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

    // Накопленное пополнение окна: соединение и отдельные потоки.
    private var winConnPending = 0L
    private val winStreamPending = HashMap<Int, Long>()

    @Volatile var alive = false
        private set
    @Volatile var lastError = ""
        private set

    /** Когда последний раз что-то отправляли: объявление можно отложить. */
    @Volatile var lastWrite = 0L
        private set
    @Volatile var openedAt = 0L
        private set

    fun open(): Boolean {
        return try {
            val raw = Socket()
            protect(raw)
            raw.connect(InetSocketAddress(connectHost, port), 8000)
            val s = h2Tls(raw, host, port)
            if (s.applicationProtocol != "h2") {
                s.close()
                lastError = "сервер не выбрал HTTP/2"
                return false
            }
            ssl = s
            output = BufferedOutputStream(s.outputStream, 65536)
            s.soTimeout = 0
            if (!writeRaw(H2_MAGIC.toByteArray(Charsets.US_ASCII)) ||
                !writeRaw(h2Frame(4, 0, 0, h2Settings(4, H2_INITIAL_WINDOW))) ||
                !writeRaw(h2Frame(8, 0, 0, h2Window(H2_INITIAL_WINDOW.toLong())))
            ) {
                close()
                return false
            }
            openedAt = System.currentTimeMillis()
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
    fun openStream(path: String, contentType: String): Int =
        openStream(path, contentType, null)

    /**
     * Новый POST-поток, в котором сразу же отправляется [initial] (kControl):
     * заголовки и первые данные уходят одной TLS-записью, без лишнего круга.
     */
    fun openStream(path: String, contentType: String, initial: ByteArray?): Int {
        if (!alive) return -1
        val id = nextStream.getAndAdd(2)
        if (id <= 0 || id > 0x3fffffff) return -1
        val st = Stream(id)
        st.sendWindow = synchronized(winLock) { initialWindow }
        streams[id] = st
        val head = h2Frame(1, 0x4, id, h2HeaderBlock(host, path, contentType))
        val payload = if (initial == null || initial.isEmpty()) head else {
            head + h2Frame(0, 0, id, initial)
        }
        if (!writeRaw(payload)) {
            streams.remove(id)
            return -1
        }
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
                Thread.sleep(2)
                waited += 2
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
        synchronized(winLock) { winStreamPending.remove(id) }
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
                lastWrite = System.currentTimeMillis()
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
        } ?: return
        val buffered = BufferedInputStream(input, 65536)
        try {
            while (alive) {
                val head = h2ReadFully(buffered, 9) ?: break
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val sid = (((head[5].toInt() and 0x7f) shl 24) or ((head[6].toInt() and 0xff) shl 16) or
                    ((head[7].toInt() and 0xff) shl 8) or (head[8].toInt() and 0xff))
                val payload = if (len == 0) ByteArray(0) else h2ReadFully(buffered, len) ?: break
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
        val ended = flags and 0x1 != 0
        if (st != null && payload.isNotEmpty()) st.queue.offer(payload)
        if (payload.isNotEmpty()) {
            try {
                Engine.noteDown(payload.size)
                if (st != null) {
                    st.received += payload.size
                    if (st.received > BULK_BYTES) Engine.noteBulk()
                }
            } catch (_: Exception) {
            }
        }
        if (ended) markEnded(sid)
        if (payload.isEmpty()) return
        // Пополнение окна копим: отдельные WINDOW_UPDATE на каждый кадр DATA
        // давали машинные пачки 30-байтных записей. Для мелких ответов
        // (до порога) не отправляется вообще ничего — задержка не растёт.
        var connInc = 0L
        var streamInc = 0L
        synchronized(winLock) {
            winConnPending += payload.size
            if (!ended) winStreamPending[sid] = (winStreamPending[sid] ?: 0L) + payload.size
            else winStreamPending.remove(sid)
            val connReady = winConnPending >= WIN_UPDATE_THRESHOLD
            val streamReady = !ended && (winStreamPending[sid] ?: 0L) >= WIN_UPDATE_THRESHOLD
            if (connReady || streamReady) {
                // Оба окна — одной записью: одна TLS-запись на мегабайт, а не
                // две 30-байтные на каждый кадр DATA.
                connInc = winConnPending
                winConnPending = 0
                if (!ended) {
                    streamInc = winStreamPending[sid] ?: 0L
                    winStreamPending.remove(sid)
                }
            }
        }
        if (connInc == 0L && streamInc == 0L) return
        val buf = ByteArrayOutputStream(32)
        if (connInc > 0) buf.write(h2Frame(8, 0, 0, h2Window(connInc)))
        if (streamInc > 0) buf.write(h2Frame(8, 0, sid, h2Window(streamInc)))
        writeRaw(buf.toByteArray())
    }

    private fun markEnded(sid: Int) {
        val st = streams[sid] ?: return
        st.remoteEnded = true
        st.closed = true
        st.queue.offer(ByteArray(0))
        synchronized(winLock) { winStreamPending.remove(sid) }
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


