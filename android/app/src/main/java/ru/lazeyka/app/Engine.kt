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
        var lastAdvance: Long = 0L
    )

    fun protect(socket: Socket): Boolean = TunnelService.protect(socket)

    fun tick() {
        if (!AppState.enabled) return
        val snapshot = synchronized(AppState) { AppState.chains.toList() }
        for (c in snapshot) {
            try {
                announce(c)
            } catch (e: Exception) {
                c.phase = "ошибка подключения"
                c.ready = false
                AppState.note("«${c.name}» не подключилась.")
            }
        }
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
        val oldId = cur.id.copyOf()
        val oldSess = cur.session.copyOf()
        val oldSig = cur.sig
        val oldReady = cur.ready
        if (rotate) {
            cur.sig = sig
            cur.id = Crypto.random(16)
            cur.session = ByteArray(0)
            cur.ready = false
        }
        c.phase = "ожидает инициализации"
        val hops = JSONArray()
        var first: ServerInfo? = null
        var index = 0
        for (hop in c.hops) {
            hop.sync()
            val srv = AppState.servers.firstOrNull { it.id == hop.serverId && (hop.slot.isEmpty() || it.slot == hop.slot) }
            if (srv == null) {
                c.phase = "ошибка подключения"
                c.ready = false
                cur.ready = false
                AppState.note("«${c.name}»: сервер звена не добавлен.")
                return
            }
            val sec = Crypto.decodeKey(srv.key)
            if (sec == null) {
                c.phase = "ошибка подключения"
                c.ready = false
                cur.ready = false
                AppState.note("«${c.name}»: ключ сервера не подошёл.")
                return
            }
            val domain = hop.domain.ifBlank { srv.host() }
            if (domain.isEmpty()) {
                c.phase = "ошибка подключения"
                c.ready = false
                cur.ready = false
                return
            }
            if (index == 0) first = srv
            val mode = if (AppState.bypass) hop.skipMode else "off"
            val hopJson = JSONObject()
                .put("server_id", srv.id)
                .put("domain", domain)
                .put("port", srv.portOr())
                .put("auth", authTicket(sec, srv.slot, cur.id, index))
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
        var body = Wire.frame(Wire.ANNOUNCE, cur.id, an.toString().toByteArray(Charsets.UTF_8))
        body = Wire.pad(body, cur.id, face.first)
        val srv = first ?: return
        val post = H2Post(srv.host(), srv.portOr().toIntOrNull() ?: 18443, face.second.first, face.second.second, Engine::protect)
        if (!post.open()) {
            c.phase = "ошибка подключения"
            c.ready = false
            cur.ready = false
            AppState.note("«${c.name}»: нет связи с первым сервером.")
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
            c.phase = "ошибка подключения"
            c.ready = false
            cur.ready = false
            AppState.note("«${c.name}»: сервер не ответил.")
            return
        }
        if (got.optString("error").isNotEmpty()) {
            c.phase = "ошибка подключения"
            c.ready = false
            cur.ready = false
            AppState.note("«${c.name}»: ${got.optString("error")}")
            return
        }
        val sec = Crypto.decodeKey(srv.key) ?: return
        val wrapped = Wire.b64dec(got.optString("session"))
        val wrap = Crypto.hkdfSha3(sec, "sess:" + Wire.hex(cur.id))
        val sess = Crypto.open(wrap, cur.id, wrapped)
        if (sess == null || sess.size != 32) {
            c.phase = "ошибка подключения"
            c.ready = false
            cur.ready = false
            AppState.note("«${c.name}»: не удалось получить ключ соединения.")
            return
        }
        if (rotate) {
            val probe = H2Post(srv.host(), srv.portOr().toIntOrNull() ?: 18443, "/api/v1/sync", "application/json", Engine::protect)
            val ok = probe.open()
            if (ok) {
                val meta = "{\"proto\":\"tcp\",\"target\":\"example.com:443\"}".toByteArray(Charsets.UTF_8)
                val ct = Crypto.seal(wrap, cur.id, meta)
                probe.write(Wire.frame(Wire.CONTROL, cur.id, ct))
                Thread.sleep(400)
            }
            probe.close()
            if (!ok) {
                cur.id = oldId
                cur.session = oldSess
                cur.sig = oldSig
                cur.ready = oldReady
                c.ready = oldReady
                // Возвращаем и выбор серверов в звеньях, иначе openFlow()
                // пойдёт на новый сервер со старым chain_id.
                advanced?.let { picks ->
                    for (i in picks.indices) {
                        if (i < c.hops.size) {
                            c.hops[i].pick = picks[i]
                            c.hops[i].sync()
                        }
                    }
                }
                c.phase = if (oldReady) "меняет цепочку" else "ошибка подключения"
                AppState.note("«${c.name}»: проверка не прошла, прежняя цепочка остаётся.")
                return
            }
        }
        cur.session = sess
        cur.ready = true
        if (cur.lastAdvance == 0L) cur.lastAdvance = now
        c.ready = true
        c.phase = "работает"
        AppState.note("«${c.name}» работает через ${srv.host()}.")
    }

    fun openFlow(c: Chain, host: String, port: Int): Flow? {
        val cur = synchronized(lock) { live[c.uid] } ?: return null
        if (!cur.ready || cur.session.size != 32) return null
        val hop = c.hops.firstOrNull() ?: return null
        hop.sync()
        val srv = AppState.servers.firstOrNull { it.id == hop.serverId && (hop.slot.isEmpty() || it.slot == hop.slot) } ?: return null
        val post = H2Post(srv.host(), srv.portOr().toIntOrNull() ?: 18443, "/api/v1/sync", "application/json", Engine::protect)
        if (!post.open()) {
            post.close()
            return null
        }
        val flow = Flow(post, cur.id.copyOf(), cur.session.copyOf())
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
        synchronized(lock) { live.remove(c.uid) }
        c.ready = false
        c.phase = "ожидает инициализации"
        AppState.note("«${c.name}» переподключается.")
        if (!AppState.enabled) return
        thread(name = "reannounce", isDaemon = true) {
            try {
                announce(c)
            } catch (_: Exception) {
                c.phase = "ошибка подключения"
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
        val parts = c.hops.map { h ->
            h.sync()
            val srv = AppState.servers.firstOrNull { it.id == h.serverId && (h.slot.isEmpty() || it.slot == h.slot) }
            val flag = if (srv == null) "" else Probe.flag(AppState.country[Probe.key(srv)])
            listOf(flag, srv?.title() ?: h.domain).filter { it.isNotBlank() }.joinToString(" ")
        }
        val extra = if (list.size > 1) "  и ещё ${list.size - 1}" else ""
        return parts.joinToString(" → ") + extra
    }

    fun reset() {
        synchronized(lock) { live.clear() }
        for (c in AppState.chains) {
            c.ready = false
            c.phase = "не подключена"
        }
    }
}
