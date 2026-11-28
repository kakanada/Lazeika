package ru.lazeyka.app

import org.json.JSONArray
import org.json.JSONObject
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import kotlin.concurrent.thread

class Flow internal constructor(
    private val post: H2Post,
    private val chain: ByteArray,
    private val session: ByteArray
) {
    private val incoming = LinkedBlockingQueue<ByteArray>()
    private val pending = ArrayList<Byte>()
    @Volatile var alive = true

    init {
        thread(name = "flow-read", isDaemon = true) {
            try {
                var buf = ByteArray(0)
                post.readLoop { chunk ->
                    buf += chunk
                    while (true) {
                        val got = Wire.take(buf, 0, buf.size) ?: break
                        if (got.second < 0) { buf = ByteArray(0); break }
                        val frame = got.first
                        buf = buf.copyOfRange(got.second, buf.size)
                        if (frame.type != Wire.DATA && frame.type != Wire.CONTROL) continue
                        val plain = Crypto.open(session, chain, frame.payload) ?: continue
                        if (plain.isNotEmpty()) incoming.offer(plain)
                    }
                }
            } catch (_: Exception) {
            } finally {
                alive = false
                incoming.offer(ByteArray(0))
            }
        }
    }

    fun sendControl(host: String, port: Int) {
        val json = "{\"proto\":\"tcp\",\"target\":\"$host:$port\"}".toByteArray(Charsets.UTF_8)
        val ct = Crypto.seal(session, chain, json)
        post.write(Wire.frame(Wire.CONTROL, chain, ct))
    }

    fun send(data: ByteArray) {
        if (data.isEmpty() || !alive) return
        val ct = Crypto.seal(session, chain, data)
        post.write(Wire.frame(Wire.DATA, chain, ct))
    }

    fun read(max: Int, waitMs: Long): ByteArray {
        if (pending.isEmpty()) {
            val next = incoming.poll(waitMs, java.util.concurrent.TimeUnit.MILLISECONDS) ?: return ByteArray(0)
            if (next.isEmpty() && !alive) return ByteArray(0)
            pending.addAll(next.toList())
        }
        if (pending.isEmpty()) return ByteArray(0)
        val n = minOf(max, pending.size)
        val out = ByteArray(n)
        for (i in 0 until n) out[i] = pending.removeAt(0)
        return out
    }

    fun close() {
        alive = false
        post.close()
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
        var exit: String = ""
    )

    fun protect(socket: Socket): Boolean = TunnelService.protect(socket)

    fun tick() {
        if (!AppState.enabled) return
        val snapshot = synchronized(AppState) { AppState.chains.toList() }
        for (c in snapshot) {
            try {
                announce(c)
            } catch (e: Exception) {
                val cur = synchronized(lock) { live[c.uid] }
                c.ready = cur?.ready == true
                c.phase = if (c.ready) "меняет цепочку" else "ошибка подключения"
                AppState.note("«${c.name}» не подключилась.")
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
        AppState.note("«${c.name}»: $why" + if (keep) " Прежняя цепочка продолжает работать." else "")
    }

    @Volatile private var fastRetry = false

    /** Неудачное объявление стоит повторить быстро, а не через минуту. */
    fun consumeFastRetry(): Boolean {
        val was = fastRetry
        fastRetry = false
        return was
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
            advanced?.let { picks ->
                for (i in picks.indices) {
                    if (i < c.hops.size) {
                        c.hops[i].pick = picks[i]
                        c.hops[i].sync()
                    }
                }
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
        val an = JSONObject()
            .put("hops", hops)
            .put("hop_index", 0)
            .put("prev_chain", "")
            .put("skip", JSONObject().put("mode", topMode).put("max_skip_n", head.maxN).put("max_skip_m", head.maxM))
            .put("client_tag", "")
        val face = faces[faceI++ % faces.size]
        var body = Wire.frame(Wire.ANNOUNCE, chainId, an.toString().toByteArray(Charsets.UTF_8))
        body = Wire.pad(body, chainId, face.first)
        val srv = first ?: return
        val post = H2Post(srv.host(), srv.portOr().toIntOrNull() ?: 18443, face.second.first, face.second.second, Engine::protect, srv.connectHost())
        if (!post.open()) {
            fail("нет связи с первым сервером.")
            post.close()
            return
        }
        val inbox = ArrayList<Byte>()
        val deadline = System.currentTimeMillis() + 8000
        var ack: JSONObject? = null
        val readerDone = java.util.concurrent.atomic.AtomicBoolean(false)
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
        while (System.currentTimeMillis() < deadline && ack == null) {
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
                ack = try { JSONObject(String(frame.payload, Charsets.UTF_8)) } catch (_: Exception) { null }
            }
        }
        post.close()
        val got = ack
        if (got == null) {
            fail("сервер не ответил.")
            return
        }
        if (got.optString("error").isNotEmpty()) {
            fail(got.optString("error"))
            return
        }
        val sec = Crypto.decodeKey(srv.key) ?: return
        val wrapped = Wire.b64dec(got.optString("session"))
        val wrap = Crypto.hkdfSha3(sec, "sess:" + Wire.hex(chainId))
        val sess = Crypto.open(wrap, chainId, wrapped)
        if (sess == null || sess.size != 32) {
            fail("не удалось получить ключ соединения.")
            return
        }
        if (rotate) {
            val probe = H2Post(srv.host(), srv.portOr().toIntOrNull() ?: 18443, "/api/v1/sync", "application/json", Engine::protect, srv.connectHost())
            val ok = probe.open()
            if (ok) {
                val meta = "{\"proto\":\"tcp\",\"target\":\"example.com:443\"}".toByteArray(Charsets.UTF_8)
                val ct = Crypto.seal(wrap, chainId, meta)
                probe.write(Wire.frame(Wire.CONTROL, chainId, ct))
                Thread.sleep(400)
            }
            probe.close()
            if (!ok) {
                fail("проверка не прошла, прежняя цепочка остаётся.")
                return
            }
        }
        synchronized(lock) {
            cur.id = chainId
            cur.session = sess
            cur.sig = sig
            cur.ready = true
            cur.host = srv.connectHost()
            cur.port = srv.portOr()
            cur.sni = srv.host()
            cur.path = pathParts.joinToString(" → ")
            cur.exit = lastTitle
            if (cur.lastAdvance == 0L) cur.lastAdvance = now
        }
        c.ready = true
        c.phase = "работает"
        AppState.note("«${c.name}» работает через ${srv.host()}.")
    }

    private class LiveView(val host: String, val port: String, val sni: String, val id: ByteArray, val session: ByteArray)

    private fun view(uid: Int): LiveView? = synchronized(lock) {
        val cur = live[uid] ?: return@synchronized null
        if (!cur.ready || cur.session.size != 32 || cur.host.isBlank()) return@synchronized null
        LiveView(cur.host, cur.port, cur.sni, cur.id.copyOf(), cur.session.copyOf())
    }

    fun openFlow(c: Chain, host: String, port: Int): Flow? {
        // Пока объявляется и проверяется новая цепочка, данные идут по той,
        // что уже работает: её сервер и ключи помнятся в Live.
        val cur = view(c.uid) ?: return null
        val post = H2Post(cur.sni.ifBlank { cur.host }, cur.port.toIntOrNull() ?: 18443, "/api/v1/sync", "application/json", Engine::protect, cur.host)
        if (!post.open()) {
            post.close()
            return null
        }
        val flow = Flow(post, cur.id, cur.session)
        flow.sendControl(host, port)
        return flow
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
            synchronized(lock) { live.remove(c.uid) }
            c.ready = false
            c.phase = "ожидает инициализации"
        }
        AppState.note("«${c.name}» переподключается.")
        if (!AppState.enabled) return
        thread(name = "reannounce", isDaemon = true) {
            try {
                announce(c)
            } catch (_: Exception) {
                val cur = synchronized(lock) { live[c.uid] }
                c.ready = cur?.ready == true
                c.phase = if (c.ready) "меняет цепочку" else "ошибка подключения"
                AppState.note("«${c.name}» не подключилась.")
            }
        }
    }

    fun linkState(): String {
        if (!AppState.enabled) return "не подключена"
        val list = synchronized(AppState) { AppState.chains.toList() }.filter { it.hops.isNotEmpty() }
        if (list.isEmpty()) return "нет цепочек"
        val ready = list.count { it.ready }
        val errors = list.count { it.phase.contains("ошибка") }
        val waiting = list.count { it.phase == "ожидает инициализации" || it.phase == "меняет цепочку" }
        return when {
            ready == list.size -> "работает"
            ready > 0 && errors > 0 -> "работает частично"
            ready > 0 -> "работает"
            errors > 0 && waiting == 0 -> "ошибка подключения"
            errors > 0 || waiting > 0 -> "подключается…"
            else -> "ожидает инициализации"
        }
    }

    fun linkDetail(): String {
        if (!AppState.enabled) return "Туннель выключен. Телефон в обычной сети."
        val list = synchronized(AppState) { AppState.chains.toList() }.filter { it.hops.isNotEmpty() }
        if (list.isEmpty()) return "Нет цепочек с звеньями. Добавьте цепочку и звено."
        val ready = list.count { it.ready }
        val errors = list.count { it.phase.contains("ошибка") }
        val waiting = list.size - ready - errors
        val parts = mutableListOf("цепочек ${list.size}", "работают $ready")
        if (errors > 0) parts.add("ошибки $errors")
        if (waiting > 0) parts.add("ждут $waiting")
        val bad = list.filter { it.phase.contains("ошибка") }.map { it.name }
        return buildString {
            append(parts.joinToString(" · "))
            if (bad.isNotEmpty()) append("\nНе отвечают: ").append(bad.joinToString(", "))
            when {
                ready == 0 && errors > 0 ->
                    append("\nПока цепочка не работает, её трафик не проходит. «Отключить» вернёт обычную сеть.")
                ready == 0 && waiting > 0 ->
                    append("\nИдёт объявление цепочки на узле.")
            }
        }
    }

    /** Путь работающей цепочки для главной страницы: «🇳🇱 VPS 1 → 🇸🇪 VPS 3». */
    fun routeLine(): String {
        if (!AppState.enabled) return ""
        val list = synchronized(AppState) { AppState.chains.toList() }.filter { it.ready && it.hops.isNotEmpty() }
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
        if (!c.ready) {
            return ChainCheck(c.name, c.phase, exit, -1, "", "", "", "Цепочка не готова, проверять нечего.")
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
            ip.isEmpty() -> "выходной адрес узнать не удалось"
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
        synchronized(lock) { live.clear() }
        for (c in AppState.chains) {
            c.ready = false
            c.phase = "не подключена"
        }
    }
}
