package ru.lazeyka.app

import org.json.JSONArray
import org.json.JSONObject
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/** Транспорт одного проксируемого потока: одиночный POST (v1) или H2-поток общего соединения (v2). */
interface FlowIo {
    val alive: Boolean
    fun writeRaw(data: ByteArray): Boolean
    fun readLoop(onData: (ByteArray) -> Unit)
    fun close()
}

class Flow internal constructor(
    private val io: FlowIo,
    private val chain: ByteArray,
    private val session: ByteArray,
    private val onError: (String) -> Unit = {}
) {
    private val incoming = LinkedBlockingQueue<ByteArray>()
    private var cur: ByteArray = EMPTY
    private var curOff = 0
    private var acc = ByteArray(16384)
    private var accLen = 0
    @Volatile var alive = true

    init {
        thread(name = "flow-read", isDaemon = true) {
            try {
                readFrames()
            } catch (_: Exception) {
            } finally {
                alive = false
                incoming.offer(EMPTY)
            }
        }
    }

    /**
     * Разбор кадров MPX1. Буфер наращивается и разбирается индексами: раньше
     * `buf += chunk` и `copyOfRange` на каждый кадр на больших скоростях
     * давали заметную нагрузку.
     */
    private fun readFrames() {
        var stopped = false
        io.readLoop { chunk ->
            if (stopped) return@readLoop
            feed(chunk)
            var consumed = 0
            while (true) {
                val got = Wire.take(acc, consumed, accLen) ?: break
                if (got.second < 0) {
                    consumed = accLen
                    stopped = true
                    break
                }
                val frame = got.first
                consumed += got.second
                if (frame.type == Wire.ERROR) {
                    // Сервер отказал в целом потоке (истёкшая цепочка и т. п.).
                    // Сообщаем движку, чтобы он переобъявил цепочку.
                    val text = try {
                        JSONObject(String(frame.payload, Charsets.UTF_8)).optString("error")
                    } catch (_: Exception) {
                        ""
                    }
                    onError(text)
                    stopped = true
                    consumed = accLen
                    break
                }
                if (frame.type == Wire.DATA || frame.type == Wire.CONTROL) {
                    val plain = Crypto.open(session, chain, frame.payload)
                    if (plain != null && plain.isNotEmpty()) incoming.offer(plain)
                }
            }
            if (consumed > 0) {
                if (consumed >= accLen) {
                    accLen = 0
                } else {
                    acc.copyInto(acc, 0, consumed, accLen)
                    accLen -= consumed
                }
            }
            if (stopped) return@readLoop
        }
    }

    private fun feed(chunk: ByteArray) {
        if (chunk.isEmpty()) return
        if (accLen + chunk.size > acc.size) {
            var n = acc.size
            while (n < accLen + chunk.size) n = n shl 1
            acc = acc.copyOf(n)
        }
        chunk.copyInto(acc, accLen)
        accLen += chunk.size
    }

    fun sendControl(host: String, port: Int) {
        io.writeRaw(controlFrame(host, port))
    }

    fun send(data: ByteArray) {
        if (data.isEmpty() || !alive) return
        val ct = Crypto.seal(session, chain, data)
        io.writeRaw(Wire.frame(Wire.DATA, chain, ct))
    }

    /** Кадр kControl для цели host:port — готовим заранее, чтобы открыть
     *  H2-поток и kControl одной записью. */
    internal fun controlFrame(host: String, port: Int): ByteArray {
        val json = "{\"proto\":\"tcp\",\"target\":\"$host:$port\"}".toByteArray(Charsets.UTF_8)
        val ct = Crypto.seal(session, chain, json)
        return Wire.frame(Wire.CONTROL, chain, ct)
    }

    fun read(max: Int, waitMs: Long): ByteArray {
        if (curOff >= cur.size) {
            val next = incoming.poll(waitMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            if (next == null) return EMPTY
            if (next.isEmpty()) {
                if (!alive) {
                    cur = EMPTY
                    curOff = 0
                }
                return EMPTY
            }
            cur = next
            curOff = 0
        }
        val n = minOf(max, cur.size - curOff)
        val out = cur.copyOfRange(curOff, curOff + n)
        curOff += n
        if (curOff >= cur.size) {
            cur = EMPTY
            curOff = 0
        }
        return out
    }

    fun close() {
        alive = false
        io.close()
    }

    companion object {
        internal val EMPTY = ByteArray(0)
    }
}

object Engine {
    private val faces = arrayOf(
        "http2_site" to ("/static/js/chunk-2400.js" to "application/javascript"),
        "video" to ("/video/segment-2400.m4s" to "video/mp4"),
        "background_sync" to ("/api/v1/sync" to "application/json"),
        "api_chat" to ("/api/v1/messages?cursor=3" to "application/json")
    )
    private var faceI = 0
    private val live = HashMap<Int, Live>()
    private val lock = Any()

    /** Прежнее общее соединение после смены цепочки: живые потоки должны дожить. */
    private class Retired(val mux: H2Mux, val born: Long)

    private val retired = ArrayList<Retired>()

    private class Live(
        var id: ByteArray = Crypto.random(16),
        var session: ByteArray = ByteArray(0),
        var ready: Boolean = false,
        var sig: String = "",
        var lastAdvance: Long = 0L,
        var host: String = "",
        var port: String = "",
        var sni: String = "",
        var path: String = "",
        var exit: String = "",
        // 0 — способ ещё не выбран, 1 — одиночный POST, 2 — общее соединение.
        var proto: Int = 0,
        // Пул общих соединений: при всплеске параллельных потоков (Shorts,
        // много коротких сегментов) открываем ещё одно-два TLS-соединения,
        // чтобы потоки не ждали друг друга в одном TCP-окне.
        val muxes: MutableList<H2Mux> = mutableListOf()
    )

    fun protect(socket: Socket): Boolean = TunnelService.protect(socket)

    fun tick() {
        if (!AppState.enabled) return
        if (heavyLoad && System.currentTimeMillis() - lastDownAt > 10000) {
            heavyLoad = false
        }
        pruneRetired()
        val snapshot = synchronized(AppState) { AppState.chains.toList() }
        for (c in snapshot) {
            if (!c.enabled) {
                // Выключенная цепочка не объявляется и не держит подключение.
                c.ready = false
                c.phase = "выключена"
                continue
            }
            try {
                announce(c)
            } catch (e: Exception) {
                val cur = synchronized(lock) { live[c.uid] }
                c.ready = cur?.ready == true
                c.phase = if (c.ready) "меняет цепочку" else "ошибка подключения"
                AppState.warn("Цепочка «${c.name}» не подключилась.")
                fastRetry = true
            }
        }
    }

    /**
     * Ошибка объявления не должна обрывать уже работающую цепочку: пока новая
     * не объявлена и не проверена, данные продолжают идти по прежней.
     */
    private fun failed(c: Chain, keep: Boolean, why: String) {
        c.ready = keep
        c.phase = if (keep) "меняет цепочку" else "ошибка подключения"
        AppState.warn("Цепочка «${c.name}» не подключилась: $why" + if (keep) " Прежняя цепочка продолжает работать." else "")
    }

    @Volatile private var fastRetry = false

    // --- адаптивный профиль маскировки ---
    // Сервер по профилю цепочки выбирает вид TLS-записей: у «видео» —
    // крупные 12–16 КиБ (пропускная способность), у «сайта» — 1–4 КиБ
    // (минимальная задержка коротких ответов). Раньше профиль выбирал узел
    // случайно, и скорость скачивания «прыгала» в разы. Теперь клиент сам
    // просит профиль: пока нагрузка мелкая — «сайт», при устойчивом крупном
    // скачивании — «видео». Переключение идёт ближайшим объявлением.
    @Volatile private var heavyLoad = false
    private val loadLock = Any()
    private var lastDownAt = 0L

    /** Учёт принятых из цепочки байт: если данные идут — профиль не меняем. */
    fun noteDown(@Suppress("UNUSED_PARAMETER") bytes: Int) {
        lastDownAt = System.currentTimeMillis()
    }

    /**
     * Из цепочки идёт крупный поток (видео): просим профиль «video» —
     * узел начнёт отдавать записи 12–16 КиБ и скорость вырастет в разы.
     */
    fun noteBulk() {
        lastDownAt = System.currentTimeMillis()
        if (!heavyLoad) {
            heavyLoad = true
            // Переключение профиля — ближайшим объявлением, не ждём минуту.
            fastRetry = true
        }
    }

    /** Профиль, который просим у узла следующим объявлением. */
    private fun wantedProfile(): String = if (heavyLoad) "video" else "http2_site"

    /** Неудачное объявление стоит повторить быстро, а не через минуту. */
    fun consumeFastRetry(): Boolean {
        val was = fastRetry
        fastRetry = false
        return was
    }

    /**
     * Сервер ответил «unknown chain» на поток данных: цепочка истекла или
     * потерялась. Просим ближайший круг объявить её заново на том же
     * соединении, не дожидаясь обычного интервала.
     */
    fun reannounceSoon() {
        fastRetry = true
    }

    private fun pruneRetired() {
        val now = System.currentTimeMillis()
        val closeNow = ArrayList<H2Mux>()
        synchronized(lock) {
            val it = retired.iterator()
            while (it.hasNext()) {
                val r = it.next()
                val age = now - r.born
                // Как в ПК-клиенте: рвём, когда потоки кончились, но не раньше
                // 10 секунд, и в любом случае через 150 — срок жизни цепочки.
                val empty = age >= 10000 && r.mux.streamCount() == 0
                if (age >= 150000 || empty) {
                    closeNow.add(r.mux)
                    it.remove()
                }
            }
        }
        for (m in closeNow) m.close()
    }

    private fun announce(c: Chain) {
        if (c.hops.isEmpty()) {
            c.phase = "не подключена"
            c.ready = false
            return
        }
        val now = System.currentTimeMillis()
        var advanced: IntArray? = null
        synchronized(AppState) {
            val multi = c.hops.any { it.choices.size > 1 }
            val live0 = synchronized(lock) { live[c.uid] }
            val due = c.ready && multi && live0 != null && live0.lastAdvance != 0L &&
                now - live0.lastAdvance >= AppState.reannounce.coerceAtLeast(5) * 1000L
            if (due) {
                advanced = IntArray(c.hops.size) { c.hops[it].pick }
                for (h in c.hops) h.advance()
                live0?.lastAdvance = now
                AppState.touch()
            }
        }
        val sig = c.hops.joinToString("|") { it.sync(); it.serverId + "@" + it.domain }
        val cur = synchronized(lock) { live.getOrPut(c.uid) { Live() } }
        val rotate = !cur.ready || cur.sig != sig
        val keep = cur.ready
        // Новый chain_id живёт только в объявлении: рабочая цепочка получает
        // его, когда узел ответил и проба прошла.
        val chainId = if (rotate) Crypto.random(16) else cur.id
        if (!keep) c.phase = "ожидает инициализации"
        // Любая неудача возвращает прежний выбор в звеньях, чтобы следующий
        // круг объявил рабочую цепочку и не дал узлу её забыть.
        val fail = { why: String ->
            val adv = advanced
            if (adv != null) {
                // Неудачная плановая смена сервера: возвращаем прежний выбор.
                for (i in adv.indices) {
                    if (i < c.hops.size) {
                        c.hops[i].pick = adv[i]
                        c.hops[i].sync()
                    }
                }
            } else if (!keep) {
                // Цепочка ещё не поднималась: если в звене есть варианты, пробуем
                // следующий сервер. Иначе при недоступном первом входе (например,
                // из-за SNI-блокировки у провайдера) клиент застревал на нём.
                var moved = false
                synchronized(AppState) {
                    for (h in c.hops) {
                        if (h.choices.size > 1) {
                            h.advance()
                            moved = true
                        }
                    }
                    if (moved) AppState.touch()
                }
                if (moved) AppState.debug("Вход не ответил, пробую следующий сервер звена.")
            }
            failed(c, keep, why)
            fastRetry = true
        }
        val hops = JSONArray()
        var first: ServerInfo? = null
        var index = 0
        val pathParts = ArrayList<String>()
        var lastTitle = ""
        for (hop in c.hops) {
            hop.sync()
            val srv = AppState.servers.firstOrNull { it.id == hop.serverId && (hop.slot.isEmpty() || it.slot == hop.slot) }
            if (srv == null) {
                fail("сервер звена не добавлен.")
                return
            }
            val sec = Crypto.decodeKey(srv.key)
            if (sec == null) {
                fail("ключ сервера не подошёл.")
                return
            }
            val domain = hop.domain.ifBlank { srv.host() }
            if (domain.isEmpty()) {
                fail("у звена нет домена.")
                return
            }
            if (index == 0) first = srv
            pathParts.add(
                listOf(Probe.flag(AppState.country[Probe.key(srv)]), srv.title())
                    .filter { it.isNotBlank() }
                    .joinToString(" ")
            )
            lastTitle = srv.title()
            val mode = if (AppState.bypass) hop.skipMode else "off"
            val hopJson = JSONObject()
                .put("server_id", srv.id)
                .put("domain", domain)
                .put("port", srv.portOr())
                .put("auth", authTicket(sec, srv.slot, chainId, index))
                .apply { if (srv.ip.isNotBlank()) put("ip", srv.ip) }
                .put("skip", JSONObject().put("mode", mode).put("max_skip_n", hop.maxN).put("max_skip_m", hop.maxM))
            hops.put(hopJson)
            index++
        }
        val head = c.hops.first()
        val topMode = if (AppState.bypass) head.skipMode else "off"
        // Просим профиль явно: от него зависит вид TLS-записей узла и
        // скорость. Путь и Content-Type объявления берём из того же профиля.
        val wantProfile = wantedProfile()
        val face = faces.firstOrNull { it.first == wantProfile }
            ?: faces[faceI++ % faces.size]
        faceI++
        val an = JSONObject()
            .put("hops", hops)
            .put("hop_index", 0)
            .put("prev_chain", "")
            .put("skip", JSONObject().put("mode", topMode).put("max_skip_n", head.maxN).put("max_skip_m", head.maxM))
            // Версия 2: одно TLS/HTTP2-соединение на цепочку. Узел 0.5.1+
            // отвечает "v":2,"mux":1; старый узел поля игнорирует и отвечает
            // как в версии 1 — тогда работаем по v1.
            .put("v", 2)
            // Профиль маскировки: узел учтёт, если он разрешён в настройках.
            .put("profile", wantProfile)
            .put("client_tag", "")
        var body = Wire.frame(Wire.ANNOUNCE, chainId, an.toString().toByteArray(Charsets.UTF_8))
        body = Wire.pad(body, chainId, face.first)
        val srv = first ?: return
        val host = srv.connectHost()
        val sni = srv.host()
        val port = srv.portOr().toIntOrNull() ?: 18443

        var pool: H2Mux? = null
        var viaPool = false
        var createdPool = false
        // Штатное переобъявление идёт по уже открытому соединению цепочки, а не
        // поднимает новое: иначе каждое объявление рвало бы живые потоки.
        if (cur.proto == 2 && !rotate) {
            val m = synchronized(lock) { cur.muxes.firstOrNull { it.alive } }
            if (m != null && cur.host == host && cur.sni == sni && cur.port == srv.portOr()) pool = m
        }

        fun ensurePool(): Boolean {
            val existing = pool
            if (existing != null && existing.alive) return true
            val m = H2Mux(sni, port, Engine::protect, host)
            if (!m.open()) {
                m.close()
                return false
            }
            pool = m
            createdPool = true
            return true
        }

        // Зарегистрированное рабочее соединение не рвём из-за неудачного
        // объявления: им ещё пользуются открытые потоки.
        fun dropLocalPool(force: Boolean) {
            val p = pool ?: return
            pool = null
            if (!force && !createdPool) return
            p.close()
        }

        fun abort(why: String) {
            fail(why)
            dropLocalPool(force = false)
        }

        // --- транспорт: v2 по уже поднятому соединению, иначе v1 ------------
        var ack: JSONObject? = null
        var why = ""
        if (cur.proto == 2 && !rotate) {
            if (ensurePool()) {
                val m = pool
                if (m != null) {
                    val r = exchangeMux(m, face.second.first, face.second.second, body, 8000)
                    if (r.first != null) {
                        ack = r.first
                        viaPool = true
                    } else why = r.second
                }
                if (ack == null) dropLocalPool(force = false)
            } else why = "не удалось установить соединение"
        }
        if (ack == null) {
            val r = exchangePost(sni, port, host, face.second.first, face.second.second, body, 8000)
            if (r.first == null) {
                abort(if (why.isNotBlank()) "$why ${r.second}" else r.second)
                return
            }
            ack = r.first
        }
        val ack0 = ack!!
        if (ack0.optString("error").isNotEmpty()) {
            abort(ack0.optString("error"))
            return
        }

        // Мультиплекс включаем, только если сервер прямо подтвердил версию 2.
        var finalAck = ack0
        val ackV = ack0.optInt("v", 1)
        var muxAck = ackV >= 2 && ack0.optInt("mux", if (ackV >= 2) 1 else 0) >= 1
        if (muxAck && !viaPool) {
            // Узел умеет v2, а объявились одиночным POST: поднимаем общее
            // соединение и повторяем объявление уже в нём.
            if (ensurePool()) {
                val m = pool
                val r = if (m != null) exchangeMux(m, face.second.first, face.second.second, body, 8000)
                else Pair(null, "нет соединения")
                val j = r.first
                if (j != null && j.optString("error").isEmpty()) {
                    finalAck = j
                    viaPool = true
                } else muxAck = false
            } else muxAck = false
        }
        var proto = 1
        if (muxAck && viaPool && pool != null) proto = 2 else muxAck = false
        if (!muxAck) {
            dropLocalPool(force = true)
            proto = 1
        }

        val sec = Crypto.decodeKey(srv.key) ?: return
        val wrapped = Wire.b64dec(finalAck.optString("session"))
        val wrap = Crypto.hkdfSha3(sec, "sess:" + Wire.hex(chainId))
        val sess = Crypto.open(wrap, chainId, wrapped)
        if (sess == null || sess.size != 32) {
            abort("не удалось получить ключ подключения.")
            return
        }
        if (rotate) {
            // Проба новой цепочки идёт по тому же транспорту, что и данные:
            // в v2 — отдельным потоком общего соединения.
            var probed = false
            if (proto == 2) {
                val m = pool
                if (m != null && m.alive) {
                    val sid = m.openStream("/api/v1/sync", "application/json")
                    if (sid > 0) {
                        val meta = "{\"proto\":\"tcp\",\"target\":\"example.com:443\"}".toByteArray(Charsets.UTF_8)
                        val ct = Crypto.seal(wrap, chainId, meta)
                        if (m.writeStream(sid, Wire.frame(Wire.CONTROL, chainId, ct))) {
                            val r = m.readStream(sid, 400)
                            if (r != null) probed = true
                        }
                        m.closeStream(sid)
                    }
                }
            } else {
                val probe = H2Post(sni, port, "/api/v1/sync", "application/json", Engine::protect, host)
                val ok = probe.open()
                if (ok) {
                    val meta = "{\"proto\":\"tcp\",\"target\":\"example.com:443\"}".toByteArray(Charsets.UTF_8)
                    val ct = Crypto.seal(wrap, chainId, meta)
                    probe.write(Wire.frame(Wire.CONTROL, chainId, ct))
                    Thread.sleep(400)
                }
                probe.close()
                probed = ok
            }
            if (!probed) {
                abort("проверка не прошла, остаётся прежняя цепочка.")
                return
            }
        }
        val installed = if (proto == 2 && viaPool) pool else null
        val retireNow = ArrayList<H2Mux>()
        synchronized(lock) {
            if (rotate || !cur.ready || installed == null) {
                // Смена цепочки или откат на v1: прежние соединения доживают
                // свои потоки и потом закрываются.
                for (old in cur.muxes) if (old !== installed) retireNow.add(old)
                cur.muxes.clear()
                if (installed != null) cur.muxes.add(installed)
            } else {
                // Штатное переобъявление: пул остаётся, рабочее соединение —
                // первым, дополнительные соединения не теряем.
                val extras = cur.muxes.filter { it !== installed }
                cur.muxes.clear()
                cur.muxes.add(installed)
                cur.muxes.addAll(extras)
            }
            cur.proto = proto
            cur.id = chainId
            cur.session = sess
            cur.sig = sig
            cur.ready = true
            cur.host = host
            cur.port = srv.portOr()
            cur.sni = sni
            cur.path = pathParts.joinToString(" → ")
            cur.exit = lastTitle
            if (cur.lastAdvance == 0L) cur.lastAdvance = now
        }
        for (old in retireNow) {
            // Смена цепочки: прежнее соединение доживает свои потоки.
            if (old.alive) synchronized(lock) { retired.add(Retired(old, now)) } else old.close()
        }
        c.ready = true
        c.phase = "работает"
        android.util.Log.i("Lazeyka", "цепочка «${c.name}»: протокол v$proto")
        AppState.debug("Цепочка «${c.name}»: протокол v$proto, путь ${cur.path}, TLS $sni:$port")
        AppState.info("Цепочка «${c.name}» подключена через ${srv.title()}.")
    }

    private class LiveView(
        val host: String,
        val port: String,
        val sni: String,
        val id: ByteArray,
        val session: ByteArray,
        val proto: Int,
        val muxes: List<H2Mux>
    )

    private fun view(uid: Int): LiveView? = synchronized(lock) {
        val cur = live[uid] ?: return@synchronized null
        if (!cur.ready || cur.session.size != 32 || cur.host.isBlank()) return@synchronized null
        LiveView(cur.host, cur.port, cur.sni, cur.id.copyOf(), cur.session.copyOf(), cur.proto, cur.muxes.toList())
    }

    private class PostIo(private val post: H2Post) : FlowIo {
        override val alive: Boolean get() = !post.failed
        override fun writeRaw(data: ByteArray): Boolean {
            post.write(data)
            return !post.failed
        }
        override fun readLoop(onData: (ByteArray) -> Unit) = post.readLoop(onData)
        override fun close() = post.close()
    }

    private class MuxIo(private val mux: H2Mux, private val sid: Int) : FlowIo {
        override val alive: Boolean get() = mux.alive
        override fun writeRaw(data: ByteArray): Boolean = mux.writeStream(sid, data)
        override fun readLoop(onData: (ByteArray) -> Unit) {
            while (mux.alive) {
                val chunk = mux.readStream(sid, 300) ?: return
                if (chunk.isNotEmpty()) onData(chunk)
            }
        }
        override fun close() = mux.closeStream(sid)
    }

    /** Сколько потоков на одном общем соединении считается «много». */
    private const val MUX_BUSY_STREAMS = 6

    /** Верхняя граница пула общих соединений на цепочку. */
    private const val MUX_POOL_MAX = 3

    /**
     * Выбрать общее соединение для нового потока и, если все заняты, поднять
     * ещё одно. Для коротких параллельных запросов это снижает ожидание в
     * одном TCP-окне; для одиночной длинной загрузки всё идёт как раньше.
     */
    private fun pickMux(uid: Int): H2Mux? {
        val picked: H2Mux?
        var needExtra = false
        var sni = ""
        var connectHost = ""
        var port = 0
        synchronized(lock) {
            val cur = live[uid] ?: return null
            if (!cur.ready || cur.proto != 2) return null
            val alive = cur.muxes.filter { it.alive }
            if (alive.isEmpty()) {
                cur.muxes.clear()
                return null
            }
            picked = alive.minByOrNull { it.streamCount() }
            if (picked != null && picked.streamCount() >= MUX_BUSY_STREAMS && cur.muxes.size < MUX_POOL_MAX) {
                needExtra = true
                sni = cur.sni.ifBlank { cur.host }
                connectHost = cur.host
                port = cur.port.toIntOrNull() ?: 18443
            }
        }
        val best = picked ?: return null
        if (needExtra) {
            // Открываем в фоне, чтобы не задерживать текущий поток: он уже
            // пошёл по выбранному соединению.
            thread(name = "mux-extra", isDaemon = true) {
                val m = H2Mux(sni, port, Engine::protect, connectHost)
                if (!m.open()) {
                    m.close()
                    return@thread
                }
                var added = false
                synchronized(lock) {
                    val cur = live[uid]
                    if (cur != null && cur.ready && cur.proto == 2 && cur.muxes.size < MUX_POOL_MAX) {
                        cur.muxes.add(m)
                        added = true
                    }
                }
                if (added) {
                    android.util.Log.i("Lazeyka", "mux: добавлено соединение пула (${m.streamCount()} потоков)")
                } else {
                    m.close()
                }
            }
        }
        return best
    }

    fun openFlow(c: Chain, host: String, port: Int): Flow? {
        // Пока объявляется и проверяется новая цепочка, данные идут по той,
        // что уже работает: её сервер и ключи помнятся в Live.
        val cur = view(c.uid) ?: return null
        if (cur.proto == 2) {
            val m = pickMux(c.uid)
            if (m != null && m.alive) {
                // kControl уходит вместе с заголовками потока одной записью.
                val control = controlFrame(cur.id, cur.session, host, port)
                val sid = m.openStream("/api/v1/sync", "application/json", control)
                if (sid > 0) {
                    return Flow(MuxIo(m, sid), cur.id, cur.session) { reannounceSoon() }
                }
            }
            reannounceSoon()
        }
        val post = H2Post(cur.sni.ifBlank { cur.host }, cur.port.toIntOrNull() ?: 18443, "/api/v1/sync", "application/json", Engine::protect, cur.host)
        if (!post.open()) {
            post.close()
            reannounceSoon()
            return null
        }
        val flow = Flow(PostIo(post), cur.id, cur.session) { reannounceSoon() }
        flow.sendControl(host, port)
        return flow
    }

    private fun controlFrame(chainId: ByteArray, session: ByteArray, host: String, port: Int): ByteArray {
        val json = "{\"proto\":\"tcp\",\"target\":\"$host:$port\"}".toByteArray(Charsets.UTF_8)
        val ct = Crypto.seal(session, chainId, json)
        return Wire.frame(Wire.CONTROL, chainId, ct)
    }

    private fun parseJson(payload: ByteArray): JSONObject? = try {
        JSONObject(String(payload, Charsets.UTF_8))
    } catch (_: Exception) {
        null
    }

    /** Один POST одиночного соединения (версия 1 и запасной путь). */
    private fun exchangePost(
        sni: String,
        port: Int,
        connectHost: String,
        path: String,
        type: String,
        body: ByteArray,
        timeoutMs: Int
    ): Pair<JSONObject?, String> {
        val post = H2Post(sni, port, path, type, Engine::protect, connectHost)
        if (!post.open()) {
            post.close()
            return Pair(null, "нет связи с первым сервером.")
        }
        val inbox = ArrayList<Byte>()
        val readerDone = AtomicBoolean(false)
        thread(name = "announce-read", isDaemon = true) {
            try {
                post.readLoop { chunk ->
                    synchronized(inbox) { for (b in chunk) inbox.add(b) }
                }
            } catch (_: Exception) {
            } finally {
                readerDone.set(true)
            }
        }
        post.write(body)
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val frame = synchronized(inbox) {
                val arr = ByteArray(inbox.size) { inbox[it] }
                val got = Wire.take(arr, 0, arr.size)
                if (got == null) null
                else if (got.second < 0) {
                    inbox.clear(); null
                } else {
                    repeat(got.second) { if (inbox.isNotEmpty()) inbox.removeAt(0) }
                    got.first
                }
            }
            if (frame == null) {
                if (post.failed && readerDone.get()) break
                Thread.sleep(30)
                continue
            }
            if (frame.type == Wire.ACK || frame.type == Wire.ERROR || frame.type == Wire.ANNOUNCE) {
                post.close()
                return Pair(parseJson(frame.payload), "")
            }
        }
        post.close()
        return Pair(null, "сервер не ответил.")
    }

    /** Объявление потоком уже поднятого общего соединения (версия 2). */
    private fun exchangeMux(
        mux: H2Mux,
        path: String,
        type: String,
        body: ByteArray,
        timeoutMs: Int
    ): Pair<JSONObject?, String> {
        val sid = mux.openStream(path, type)
        if (sid <= 0) return Pair(null, "не удалось открыть соединение.")
        if (!mux.writeStream(sid, body)) {
            mux.closeStream(sid)
            return Pair(null, "сервер не принял подключение.")
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        var acc = ByteArray(0)
        while (System.currentTimeMillis() < deadline) {
            if (!mux.alive) break
            val chunk = mux.readStream(sid, 100) ?: break
            if (chunk.isNotEmpty()) acc += chunk
            while (true) {
                val got = Wire.take(acc, 0, acc.size) ?: break
                if (got.second < 0) {
                    acc = ByteArray(0)
                    break
                }
                val frame = got.first
                acc = acc.copyOfRange(got.second, acc.size)
                if (frame.type == Wire.ACK || frame.type == Wire.ERROR || frame.type == Wire.ANNOUNCE) {
                    mux.closeStream(sid)
                    return Pair(parseJson(frame.payload), "")
                }
            }
        }
        mux.closeStream(sid)
        return Pair(null, mux.lastError.ifBlank { "соединение не ответило." })
    }

    private fun authTicket(sec: ByteArray, slot: String, chain: ByteArray, hop: Int): String {
        val nonce = Crypto.random(12)
        val blob = JSONObject()
            .put("chain_id", Wire.b64(chain, true))
            .put("hop_index", hop)
            .put("ts", System.currentTimeMillis() / 1000)
            .put("nonce", Wire.b64(nonce, true))
            .put("slot", slot)
        val key = Crypto.hkdfSha3(sec, "auth")
        val ct = Crypto.seal(key, chain, blob.toString().toByteArray(Charsets.UTF_8))
        return slot + "." + Wire.b64(ct, false)
    }

    fun reconnect(c: Chain) {
        val had = synchronized(lock) { live[c.uid] }
        if (had != null && had.ready) {
            // Мягкий перезапуск: пока новая цепочка не проверена, данные
            // продолжают идти по текущей.
            synchronized(lock) { had.sig = "" }
        } else {
            synchronized(lock) {
                val old = live.remove(c.uid)?.muxes.orEmpty()
                val now = System.currentTimeMillis()
                for (m in old) if (m.alive) retired.add(Retired(m, now)) else m.close()
            }
            c.ready = false
            c.phase = "ожидает инициализации"
        }
        AppState.info("Цепочка «${c.name}» подключается заново.")
        if (!AppState.enabled) return
        thread(name = "reannounce", isDaemon = true) {
            try {
                announce(c)
            } catch (_: Exception) {
                val cur = synchronized(lock) { live[c.uid] }
                c.ready = cur?.ready == true
                c.phase = if (c.ready) "меняет цепочку" else "ошибка подключения"
                AppState.warn("Цепочка «${c.name}» не подключилась.")
            }
        }
    }

    fun linkState(): String {
        if (!AppState.enabled) return "Не подключено"
        val list = AppState.activeChains()
        if (list.isEmpty()) {
            return if (AppState.chains.any { it.hops.isNotEmpty() }) "Все цепочки выключены" else "Нет цепочек"
        }
        val ready = list.count { it.ready }
        val errors = list.count { it.phase.contains("ошибка") }
        val waiting = list.count { it.phase == "ожидает инициализации" || it.phase == "меняет цепочку" }
        return when {
            ready == list.size -> "Подключено"
            ready > 0 && errors > 0 -> "Подключено частично"
            ready > 0 -> "Подключено"
            errors > 0 && waiting == 0 -> "Ошибка подключения"
            errors > 0 || waiting > 0 -> "Подключается…"
            else -> "Ожидание"
        }
    }

    fun linkDetail(): String {
        if (!AppState.enabled) return "Подключение выключено. Телефон работает в обычной сети."
        val list = AppState.activeChains()
        if (list.isEmpty()) {
            return if (AppState.chains.any { it.hops.isNotEmpty() })
                "Все цепочки выключены. Включите хотя бы одну в меню «Цепочки»."
            else "Цепочек пока нет. Добавьте цепочку и звено в меню «Цепочки»."
        }
        val ready = list.count { it.ready }
        val errors = list.count { it.phase.contains("ошибка") }
        val waiting = list.size - ready - errors
        val parts = mutableListOf("Цепочек: ${list.size}", "работают: $ready")
        if (errors > 0) parts.add("с ошибкой: $errors")
        if (waiting > 0) parts.add("ждут: $waiting")
        val bad = list.filter { it.phase.contains("ошибка") }.map { it.name }
        return buildString {
            append(parts.joinToString(" · "))
            if (bad.isNotEmpty()) append("\nНе отвечают: ").append(bad.joinToString(", "))
            when {
                ready == 0 && errors > 0 ->
                    append("\nПока цепочка не работает, её трафик не проходит. «Отключить» вернёт обычную сеть.")
                ready == 0 && waiting > 0 ->
                    append("\nИдёт подключение к серверам.")
            }
        }
    }

    /** Путь работающей цепочки для главной страницы: «🇳🇱 VPS 1 → 🇸🇪 VPS 3». */
    fun routeLine(): String {
        if (!AppState.enabled) return ""
        val list = AppState.activeChains().filter { it.ready }
        val c = list.firstOrNull() ?: return ""
        // Показываем фактический путь рабочей цепочки, а не текущий выбор звеньев.
        val livePath = synchronized(lock) { live[c.uid]?.path }.orEmpty()
        val parts = if (livePath.isNotBlank()) {
            listOf(livePath)
        } else {
            c.hops.map { h ->
                h.sync()
                val srv = AppState.servers.firstOrNull { it.id == h.serverId && (h.slot.isEmpty() || it.slot == h.slot) }
                val flag = if (srv == null) "" else Probe.flag(AppState.country[Probe.key(srv)])
                listOf(flag, srv?.title() ?: h.domain).filter { it.isNotBlank() }.joinToString(" ")
            }
        }
        val extra = if (list.size > 1) "  и ещё ${list.size - 1}" else ""
        return parts.joinToString(" → ") + extra
    }

    data class ChainCheck(
        val name: String,
        val state: String,
        val exit: String,
        val ping: Int,
        val ip: String,
        val country: String,
        val region: String,
        val note: String
    )

    /**
     * Настоящая проверка цепочки: пинг до 8.8.8.8 и выходной адрес со страной
     * и регионом, всё через саму цепочку, а не с телефона напрямую.
     */
    fun checkChain(c: Chain): ChainCheck {
        val servers = synchronized(AppState) { AppState.servers.toList() }
        val liveExit = synchronized(lock) { live[c.uid]?.exit }.orEmpty()
        val lastHop = c.hops.lastOrNull()
        val exit = liveExit.ifBlank {
            lastHop?.let { h ->
                h.sync()
                servers.firstOrNull { it.id == h.serverId && (h.slot.isEmpty() || it.slot == h.slot) }?.title() ?: h.domain
            } ?: ""
        }
        if (!AppState.enabled) {
            return ChainCheck(c.name, "не подключена", exit, -1, "", "", "", "Сначала нажмите «Подключить».")
        }
        if (!c.enabled) {
            return ChainCheck(c.name, "выключена", exit, -1, "", "", "", "Цепочка выключена, проверять нечего.")
        }
        if (!c.ready) {
            return ChainCheck(c.name, c.phase, exit, -1, "", "", "", "Цепочка не готова, проверять пока нечего.")
        }
        val ping = ping8(c, 6000)
        val geo = httpGet(c, "ipwho.is", "/?lang=ru", 8000)
        var ip = ""
        var country = ""
        var region = ""
        val body = geo?.second?.let { httpBody(it) }
        if (body != null && body.isNotEmpty()) {
            try {
                val j = JSONObject(String(body, Charsets.UTF_8))
                if (j.optBoolean("success", false)) {
                    ip = j.optString("ip")
                    country = j.optString("country")
                    val area = j.optString("region")
                    val city = j.optString("city")
                    region = if (city.isBlank() || city.equals(area, true)) area
                    else listOf(area, city).filter { it.isNotBlank() }.joinToString(", ")
                }
            } catch (_: Exception) {
            }
        }
        val note = when {
            ip.isEmpty() -> "Выходной адрес узнать не удалось"
            ping < 0 -> "8.8.8.8 не ответил"
            else -> ""
        }
        return ChainCheck(c.name, c.phase, exit, ping, ip, country, region, note)
    }

    /** Пинг до 8.8.8.8: DNS-запрос по TCP, время до первого ответа. */
    private fun ping8(c: Chain, timeoutMs: Long): Int {
        val flow = openFlow(c, "8.8.8.8", 53) ?: return -1
        val started = System.currentTimeMillis()
        return try {
            flow.send(dnsProbe)
            val buf = ByteArray(512)
            var result = -1
            while (System.currentTimeMillis() - started < timeoutMs) {
                val n = flow.read(buf.size, 150)
                if (n.isNotEmpty()) {
                    result = (System.currentTimeMillis() - started).toInt()
                    break
                }
                if (!flow.alive) break
            }
            result
        } catch (_: Exception) {
            -1
        } finally {
            flow.close()
        }
    }

    private val dnsProbe: ByteArray = run {
        val head = byteArrayOf(
            0x00, 0x1d,                          // длина DNS-сообщения по TCP
            0x12, 0x34, 0x01, 0x00,              // id, флаги: обычный запрос
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val name = byteArrayOf(7) + "example".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(3) + "com".toByteArray(Charsets.US_ASCII) + byteArrayOf(0)
        head + name + byteArrayOf(0x00, 0x01, 0x00, 0x01)
    }

    private fun httpGet(c: Chain, host: String, path: String, timeoutMs: Long): Pair<Long, ByteArray>? {
        val flow = openFlow(c, host, 80) ?: return null
        val started = System.currentTimeMillis()
        return try {
            flow.send(("GET $path HTTP/1.0\r\nHost: $host\r\nUser-Agent: Lazeyka/1.0\r\n\r\n").toByteArray(Charsets.US_ASCII))
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var first = -1L
            while (System.currentTimeMillis() - started < timeoutMs) {
                val n = flow.read(buf.size, 200)
                if (n.isEmpty()) {
                    if (!flow.alive) break
                    continue
                }
                if (first < 0) first = System.currentTimeMillis() - started
                out.write(n)
                if (out.size() > 65536) break
                val want = contentEnd(out.toByteArray())
                if (want > 0 && out.size() >= want) break
            }
            Pair(first, out.toByteArray())
        } catch (_: Exception) {
            Pair(-1L, ByteArray(0))
        } finally {
            flow.close()
        }
    }

    private fun contentEnd(raw: ByteArray): Int {
        val text = String(raw, Charsets.ISO_8859_1)
        val at = text.indexOf("\r\n\r\n")
        if (at < 0) return -1
        val len = Regex("(?i)content-length:\\s*(\\d+)")
            .find(text.substring(0, at))?.groupValues?.get(1)?.toIntOrNull() ?: return -1
        return at + 4 + len
    }

    private fun httpBody(raw: ByteArray): ByteArray? {
        val text = String(raw, Charsets.ISO_8859_1)
        val at = text.indexOf("\r\n\r\n")
        if (at < 0) return null
        return raw.copyOfRange(at + 4, raw.size)
    }

    fun reset() {
        val closeMux = ArrayList<H2Mux>()
        synchronized(lock) {
            for (l in live.values) closeMux.addAll(l.muxes)
            for (r in retired) closeMux.add(r.mux)
            retired.clear()
            live.clear()
        }
        for (m in closeMux) m.close()
        for (c in AppState.chains) {
            c.ready = false
            c.phase = "не подключена"
        }
    }
}
