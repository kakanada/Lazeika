package ru.lazeyka.app

import android.net.VpnService
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Userspace IPv4. Traffic that matches a chain goes through the server.
 * Everything else is forwarded directly, so the phone keeps its network
 * while the tunnel is up. Closing the tun device returns the phone to
 * the ordinary network; Android does that itself if this process dies.
 *
 * TCP-стек упрощён, но отправка в локальное приложение теперь уважает окно
 * приёма клиента и его подтверждения: раньше приложение швыряло данные в tun,
 * не глядя на окно, ядро лишнее выбрасывало, и большие загрузки вставали на
 * размере буфера (около 185 КиБ). Теперь данные лежат в буфере соединения и
 * уходят ровно в пределах окна; потерю подтверждения закрывает повторная
 * передача, а закрытие клиентом одной стороны не рвёт поток (half-close).
 */
class TunNat(private val vpn: VpnService, private val input: java.io.FileInputStream, private val output: java.io.OutputStream) {
    @Volatile var running = true
    private val conns = ConcurrentHashMap<String, Conn>()
    private val names = ConcurrentHashMap<String, MutableList<String>>()
    private val dnsSock = DatagramSocket().also { vpn.protect(it); it.soTimeout = 2000 }
    private val dnsWait = ConcurrentHashMap<Int, DnsWait>()
    private var dnsId = 1

    private class DnsWait(val src: ByteArray, val srcPort: Int, val origId: Int, val name: String)

    /** Очередь байт из цепочки в локальное приложение: от sndUna до хвоста. */
    private class SendQueue {
        private var buf = ByteArray(16384)
        private var start = 0
        private var end = 0

        fun size(): Int = end - start

        private fun ensure(n: Int) {
            if (end + n <= buf.size) return
            if (start > 0) {
                buf.copyInto(buf, 0, start, end)
                end -= start
                start = 0
            }
            val need = size() + n
            if (need > buf.size) {
                var cap = buf.size
                while (cap < need) cap = cap shl 1
                buf = buf.copyOf(cap)
            }
        }

        fun append(data: ByteArray, len: Int) {
            if (len <= 0) return
            ensure(len)
            data.copyInto(buf, end, 0, len)
            end += len
        }

        fun view(off: Int, n: Int): ByteArray = buf.copyOfRange(start + off, start + off + n)

        fun ack(n: Int) {
            if (n <= 0) return
            start += n
            if (start >= end) {
                start = 0
                end = 0
            }
        }

        fun clear() {
            start = 0
            end = 0
        }
    }

    private class Conn(
        val key: String,
        val clientIp: ByteArray,
        val clientPort: Int,
        val dstIp: String,
        val dstPort: Int,
        val host: String,
        val proxied: Boolean
    ) {
        val sendLock = Any()
        // Порядковые номера: ourSeq — следующий байт для отправки (sndNxt),
        // sndUna — самый старый неподтверждённый.
        var ourSeq = System.nanoTime() and 0xffffffffL
        var sndUna = ourSeq
        var clientSeq = 0L
        /** Окно приёма клиента; масштаб окна не согласован, поэтому ≤ 65535. */
        var rcvWnd = 65535L
        var lastProgress = System.currentTimeMillis()
        var lastActivity = System.currentTimeMillis()
        var dupAcks = 0
        var clientFin = false
        var remoteEnded = false
        var finSent = false
        var closeAt = 0L
        var established = false
        val sendBuf = SendQueue()
        @Volatile var flow: Flow? = null
        @Volatile var direct: Socket? = null
        @Volatile var closed = false
    }

    fun start() {
        thread(name = "dns", isDaemon = true) { dnsLoop() }
        thread(name = "rtt", isDaemon = true) {
            while (running) {
                Thread.sleep(100)
                try {
                    tickSends()
                } catch (_: Exception) {
                }
            }
        }
        thread(name = "tun", isDaemon = true) {
            val buf = ByteArray(32767)
            try {
                while (running) {
                    val n = input.read(buf)
                    if (n <= 0) continue
                    try {
                        onPacket(buf, n)
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
                running = false
            }
        }
    }

    fun stop() {
        running = false
        for (c in conns.values) closeConn(c)
        try { dnsSock.close() } catch (_: Exception) {}
    }

    private fun onPacket(buf: ByteArray, n: Int) {
        if (n < 20) return
        val ver = (buf[0].toInt() ushr 4) and 0xf
        if (ver != 4) return
        val ihl = (buf[0].toInt() and 0xf) * 4
        if (n < ihl) return
        val proto = buf[9].toInt() and 0xff
        val src = buf.copyOfRange(12, 16)
        val dst = buf.copyOfRange(16, 20)
        when (proto) {
            6 -> if (n >= ihl + 20) onTcp(buf, n, ihl, src, dst)
            17 -> if (n >= ihl + 8) onUdp(buf, n, ihl, src, dst)
        }
    }

    private fun onUdp(buf: ByteArray, n: Int, ihl: Int, src: ByteArray, dst: ByteArray) {
        val sport = u16(buf, ihl)
        val dport = u16(buf, ihl + 2)
        val ulen = u16(buf, ihl + 4)
        val payloadOff = ihl + 8
        val payloadLen = minOf(ulen - 8, n - payloadOff)
        if (payloadLen < 0) return
        val payload = buf.copyOfRange(payloadOff, payloadOff + payloadLen)
        if (dport == 53) {
            handleDns(src, sport, payload)
            return
        }
        val ip = ipStr(dst)
        val decision = route(ip, dport, src, sport, ip, 17)
        if (decision.chain != null || decision.hold) return
        relayUdp(src, sport, dst, dport, payload)
    }

    private val udpSocks = ConcurrentHashMap<String, DatagramSocket>()

    private fun relayUdp(src: ByteArray, sport: Int, dst: ByteArray, dport: Int, payload: ByteArray) {
        val key = "${ipStr(src)}:$sport-${ipStr(dst)}:$dport"
        val sock = udpSocks.getOrPut(key) {
            DatagramSocket().also {
                vpn.protect(it)
                thread(name = "udp", isDaemon = true) {
                    val b = ByteArray(2048)
                    while (running && !it.isClosed) {
                        try {
                            val p = DatagramPacket(b, b.size)
                            it.receive(p)
                            sendUdp(dst, dport, src, sport, b.copyOf(p.length))
                        } catch (_: Exception) {
                            break
                        }
                    }
                }
            }
        }
        try {
            sock.send(DatagramPacket(payload, payload.size, InetAddress.getByAddress(dst), dport))
        } catch (_: Exception) {
        }
    }

    private fun handleDns(src: ByteArray, sport: Int, payload: ByteArray) {
        if (payload.size < 12) return
        val q = dnsQuestion(payload) ?: return
        if (q.second == 28) {
            val resp = payload.copyOf()
            val flags = ((resp[2].toInt() and 0xff) shl 8) or (resp[3].toInt() and 0xff)
            val nf = (flags or 0x8080) and 0xfff0
            resp[2] = (nf shr 8).toByte(); resp[3] = nf.toByte()
            resp[6] = 0; resp[7] = 0; resp[8] = 0; resp[9] = 0; resp[10] = 0; resp[11] = 0
            sendUdp(byteArrayOf(10, 77, 0, 1), 53, src, sport, resp.copyOf(q.third))
            return
        }
        val id = dnsId++ and 0xffff
        dnsWait[id] = DnsWait(src, sport, u16(payload, 0), q.first)
        payload[0] = (id shr 8).toByte(); payload[1] = id.toByte()
        try {
            dnsSock.send(DatagramPacket(payload, payload.size, InetAddress.getByName("1.1.1.1"), 53))
        } catch (_: Exception) {
            dnsWait.remove(id)
        }
    }

    private fun dnsLoop() {
        val b = ByteArray(2048)
        while (running) {
            try {
                val p = DatagramPacket(b, b.size)
                dnsSock.receive(p)
                val data = b.copyOf(p.length)
                if (data.size < 12) continue
                val id = u16(data, 0)
                val wait = dnsWait.remove(id) ?: continue
                data[0] = (wait.origId shr 8).toByte(); data[1] = wait.origId.toByte()
                rememberAnswers(wait.name, data)
                sendUdp(byteArrayOf(10, 77, 0, 1), 53, wait.src, wait.srcPort, data)
            } catch (_: Exception) {
                if (!running) break
            }
        }
    }

    private fun rememberAnswers(name: String, msg: ByteArray) {
        if (msg.size < 12 || name.isEmpty()) return
        var off = skipName(msg, 12)
        if (off < 0 || off + 4 > msg.size) return
        off += 4
        val an = u16(msg, 6)
        repeat(an) {
            if (off < 0 || off >= msg.size) return
            off = skipName(msg, off)
            if (off < 0 || off + 10 > msg.size) return
            val type = u16(msg, off)
            val rdlen = u16(msg, off + 8)
            val rdata = off + 10
            if (type == 1 && rdlen == 4 && rdata + 4 <= msg.size) {
                val ip = ipStr(msg.copyOfRange(rdata, rdata + 4))
                val list = names.getOrPut(ip) { mutableListOf() }
                synchronized(list) {
                    list.remove(name)
                    list.add(0, name)
                    while (list.size > 6) list.removeAt(list.lastIndex)
                }
            }
            off = rdata + rdlen
        }
    }

    private fun onTcp(buf: ByteArray, n: Int, ihl: Int, src: ByteArray, dst: ByteArray) {
        val sport = u16(buf, ihl)
        val dport = u16(buf, ihl + 2)
        val seq = u32(buf, ihl + 4)
        val ack = u32(buf, ihl + 8)
        val off = ((buf[ihl + 12].toInt() ushr 4) and 0xf) * 4
        val flags = buf[ihl + 13].toInt() and 0xff
        val win = u16(buf, ihl + 14)
        val dataOff = ihl + off
        val payload = if (n > dataOff) buf.copyOfRange(dataOff, n) else EMPTY
        val dstIp = ipStr(dst)
        val key = "${ipStr(src)}:$sport-$dstIp:$dport"
        if (flags and 0x02 != 0 && flags and 0x10 == 0) {
            if (conns.containsKey(key)) {
                // Повторный SYN: подтверждаем заново.
                val old = conns[key]
                if (old != null && !old.established) return
                return
            }
            val decision = route(dstIp, dport, src, sport, dstIp, 6)
            if (decision.hold) {
                sendTcp(dst, dport, src, sport, 0, (seq + 1) and SEQ_MASK, 0x04, EMPTY)
                return
            }
            val chain = decision.chain
            val host = decision.host
            val conn = Conn(key, src, sport, dstIp, dport, host, chain != null)
            conn.clientSeq = (seq + 1) and SEQ_MASK
            conns[key] = conn
            thread(name = "dial", isDaemon = true) { dial(conn, chain) }
            return
        }
        val conn = conns[key] ?: return
        conn.lastActivity = System.currentTimeMillis()
        if (flags and 0x04 != 0) {
            closeConn(conn)
            return
        }
        if (flags and 0x10 != 0) {
            var fast = false
            conn.lastActivity = System.currentTimeMillis()
            synchronized(conn.sendLock) {
                if (conn.closed) return
                val acked = seqDiff(ack, conn.sndUna)
                // Байт FIN тоже занимает номер, но лежит не в буфере данных.
                val extra = if (conn.finSent) 1 else 0
                if (acked > 0 && acked <= conn.sendBuf.size() + extra) {
                    val consume = minOf(acked, conn.sendBuf.size())
                    conn.sndUna = ack and SEQ_MASK
                    if (consume > 0) conn.sendBuf.ack(consume)
                    conn.lastProgress = System.currentTimeMillis()
                    conn.lastActivity = conn.lastProgress
                    conn.dupAcks = 0
                } else if (acked == 0 && payload.isEmpty() && !(flags and 0x01 != 0)) {
                    conn.dupAcks++
                    if (conn.dupAcks >= 3) {
                        conn.dupAcks = 0
                        fast = true
                    }
                }
                // Окно клиента: сколько он готов принять без подтверждения.
                conn.rcvWnd = win.toLong()
                flushSendLocked(conn)
            }
            if (fast) retransmit(conn)
        }
        if (!conn.established) conn.established = true
        if (payload.isNotEmpty() && seq == conn.clientSeq) {
            val flow = conn.flow
            val direct = conn.direct
            if (flow == null && direct == null) return
            conn.clientSeq = (conn.clientSeq + payload.size) and SEQ_MASK
            try {
                if (flow != null) flow.send(payload)
                else direct?.getOutputStream()?.write(payload)
            } catch (_: Exception) {
                reset(conn)
                return
            }
            sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x10, EMPTY)
        }
        if (flags and 0x01 != 0) {
            // Полузакрытие: клиент закончил отправку, но ответ ещё ждём.
            conn.clientSeq = (conn.clientSeq + 1) and SEQ_MASK
            conn.clientFin = true
            sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x10, EMPTY)
            synchronized(conn.sendLock) { maybeFinish(conn) }
        }
    }

    private fun dial(conn: Conn, chain: Chain?) {
        try {
            if (chain != null) {
                val flow = Engine.openFlow(chain, conn.host, conn.dstPort)
                if (flow == null) {
                    reset(conn)
                    return
                }
                conn.flow = flow
                thread(name = "down", isDaemon = true) { pumpFlow(conn, flow) }
            } else {
                val s = Socket()
                vpn.protect(s)
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(conn.dstIp, conn.dstPort), 8000)
                conn.direct = s
                thread(name = "down", isDaemon = true) { pumpDirect(conn, s) }
            }
            synchronized(conn.sendLock) {
                if (conn.closed) return
                sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x12, EMPTY)
                conn.ourSeq = (conn.ourSeq + 1) and SEQ_MASK
                conn.sndUna = conn.ourSeq
                conn.established = true
            }
        } catch (_: Exception) {
            reset(conn)
        }
    }

    private fun pumpFlow(conn: Conn, flow: Flow) {
        val tmp = ByteArray(16384)
        try {
            while (running && !conn.closed && flow.alive) {
                val buffered = synchronized(conn.sendLock) { conn.sendBuf.size() }
                if (buffered > MAX_BUFFERED) {
                    Thread.sleep(5)
                    continue
                }
                val got = flow.read(tmp.size, 200)
                if (got.isEmpty()) {
                    if (!flow.alive) break
                    continue
                }
                synchronized(conn.sendLock) {
                    conn.sendBuf.append(got, got.size)
                    conn.lastActivity = System.currentTimeMillis()
                    flushSendLocked(conn)
                }
            }
        } catch (_: Exception) {
        } finally {
            synchronized(conn.sendLock) {
                if (!conn.closed) {
                    conn.remoteEnded = true
                    flushSendLocked(conn)
                }
            }
        }
    }

    private fun pumpDirect(conn: Conn, s: Socket) {
        val tmp = ByteArray(16384)
        val ins = try {
            s.getInputStream()
        } catch (_: Exception) {
            return
        }
        try {
            while (running && !conn.closed) {
                val buffered = synchronized(conn.sendLock) { conn.sendBuf.size() }
                if (buffered > MAX_BUFFERED) {
                    Thread.sleep(5)
                    continue
                }
                val n = try {
                    ins.read(tmp)
                } catch (_: Exception) {
                    -1
                }
                if (n <= 0) break
                synchronized(conn.sendLock) {
                    conn.sendBuf.append(tmp, n)
                    conn.lastActivity = System.currentTimeMillis()
                    flushSendLocked(conn)
                }
            }
        } finally {
            synchronized(conn.sendLock) {
                if (!conn.closed) {
                    conn.remoteEnded = true
                    flushSendLocked(conn)
                }
            }
        }
    }

    /** Отправить столько, сколько разрешает окно клиента. Вызывать под sendLock. */
    private fun flushSendLocked(conn: Conn) {
        if (conn.closed) return
        while (true) {
            val inFlight = seqDiff(conn.ourSeq, conn.sndUna)
            val unsent = conn.sendBuf.size() - inFlight
            val room = minOf(conn.rcvWnd, MAX_INFLIGHT.toLong()) - inFlight
            if (unsent <= 0 || room <= 0) break
            val take = minOf(unsent.toLong(), room, 1200L).toInt()
            if (take <= 0) break
            val payload = conn.sendBuf.view(inFlight, take)
            sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x18, payload)
            conn.ourSeq = (conn.ourSeq + take) and SEQ_MASK
        }
        maybeFinish(conn)
    }

    /** Закрыть свою сторону, когда всё отправлено и подтверждено. Вызывать
     *  под sendLock. */
    private fun maybeFinish(conn: Conn) {
        if (conn.finSent || conn.closed || !conn.remoteEnded) return
        val inFlight = seqDiff(conn.ourSeq, conn.sndUna)
        if (inFlight > 0 || conn.sendBuf.size() > 0) return
        sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x11, EMPTY)
        conn.ourSeq = (conn.ourSeq + 1) and SEQ_MASK
        conn.finSent = true
        conn.closeAt = System.currentTimeMillis() + 1500
    }

    /** Повторная передача неподтверждённого из-за потери подтверждений. */
    private fun retransmit(conn: Conn) {
        synchronized(conn.sendLock) {
            if (conn.closed) return
            val inFlight = seqDiff(conn.ourSeq, conn.sndUna)
            if (inFlight <= 0) return
            val limit = minOf(inFlight, minOf(conn.rcvWnd, MAX_INFLIGHT.toLong()).toInt(), conn.sendBuf.size())
            if (limit <= 0) return
            var off = 0
            while (off < limit) {
                val take = minOf(1200, limit - off)
                val payload = conn.sendBuf.view(off, take)
                val seq = (conn.sndUna + off) and SEQ_MASK
                sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, seq, conn.clientSeq, 0x18, payload)
                off += take
            }
            conn.lastProgress = System.currentTimeMillis()
        }
    }

    /** Раз в 100 мс: повторная передача при молчании подтверждений и закрытие
     *  соединений после FIN. */
    private fun tickSends() {
        val now = System.currentTimeMillis()
        for (conn in conns.values) {
            if (conn.closed) continue
            // Зависшие соединения (клиент убит, ответ так и не пришёл) не
            // должны копиться вечно: держим не дольше пяти минут тишины.
            if (now - conn.lastActivity > 300_000) {
                closeConn(conn)
                continue
            }
            var needRetx = false
            synchronized(conn.sendLock) {
                val inFlight = seqDiff(conn.ourSeq, conn.sndUna)
                needRetx = inFlight > 0 && now - conn.lastProgress > 250
            }
            if (needRetx) retransmit(conn)
            if (conn.finSent && now >= conn.closeAt) closeConn(conn)
        }
    }

    private fun reset(conn: Conn) {
        if (conn.closed) return
        synchronized(conn.sendLock) {
            sendTcp(ipBytes(conn.dstIp), conn.dstPort, conn.clientIp, conn.clientPort, conn.ourSeq, conn.clientSeq, 0x04, EMPTY)
        }
        closeConn(conn)
    }

    private fun closeConn(conn: Conn) {
        if (conn.closed) return
        conn.closed = true
        conns.remove(conn.key)
        try { conn.flow?.close() } catch (_: Exception) {}
        try { conn.direct?.close() } catch (_: Exception) {}
        synchronized(conn.sendLock) { conn.sendBuf.clear() }
    }

    private class Decision(val chain: Chain?, val host: String, val hold: Boolean)

    private fun route(ip: String, port: Int, src: ByteArray, srcPort: Int, dstIp: String, proto: Int): Decision {
        if (!AppState.enabled) return Decision(null, ip, false)
        val namesFor = names[ip]?.toList().orEmpty()
        // Для UDP пакетов бывает много (игры, QUIC): пакет владельца ищем
        // только для TCP, где route() вызывается один раз на соединение.
        val pkgs = if (proto == 17) emptyList() else packagesFor(src, srcPort, dstIp, port, proto)
        val hostGuess = namesFor.firstOrNull() ?: ip
        val chains = synchronized(AppState) { AppState.chains.toList() }
        var fallback: Chain? = null
        for (c in chains) {
            if (!c.enabled) continue
            if (c.fallback) {
                if (fallback == null) fallback = c
                continue
            }
            val name = namesFor.firstOrNull { AppState.matches(c, pkgs, it) }
            val hit = name != null || AppState.matches(c, pkgs, ip)
            if (!hit) continue
            if (!c.ready) return Decision(null, name ?: hostGuess, true)
            return Decision(c, name ?: hostGuess, false)
        }
        val fb = fallback
        if (fb != null) {
            if (!fb.ready) return Decision(null, hostGuess, true)
            return Decision(fb, hostGuess, false)
        }
        return Decision(null, hostGuess, false)
    }

    /**
     * UID соединения по 5-tuple. Начиная с Android 10 приложению запрещено
     * читать /proc/net/tcp, а свой туннель оно видит через ConnectivityManager.
     */
    private fun uidOf(local: ByteArray, localPort: Int, remoteIp: String, remotePort: Int, proto: Int): Int {
        return try {
            val cm = vpn.getSystemService(android.net.ConnectivityManager::class.java) ?: return -1
            cm.getConnectionOwnerUid(
                if (proto == 17) android.system.OsConstants.IPPROTO_UDP else android.system.OsConstants.IPPROTO_TCP,
                InetSocketAddress(InetAddress.getByAddress(local), localPort),
                InetSocketAddress(InetAddress.getByName(remoteIp), remotePort)
            )
        } catch (_: Exception) {
            -1
        }
    }

    private val uidPkgs = ConcurrentHashMap<Int, List<String>>()

    private fun packagesFor(src: ByteArray, srcPort: Int, dstIp: String, dstPort: Int, proto: Int): List<String> {
        val uid = uidOf(src, srcPort, dstIp, dstPort, proto)
        if (uid > 0) {
            uidPkgs[uid]?.let { return it }
            val list = try {
                vpn.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
            } catch (_: Exception) {
                emptyList()
            }
            if (list.isNotEmpty()) {
                uidPkgs[uid] = list
                return list
            }
        }
        val old = packageOf(srcPort, dstIp, dstPort)
        return if (old.isEmpty()) emptyList() else listOf(old)
    }

    private fun packageOf(srcPort: Int, dstIp: String, dstPort: Int): String {
        return try {
            val wantLocal = "%04X".format(srcPort)
            val wantRem = hexIp(dstIp) + ":%04X".format(dstPort)
            var uid = -1
            for (line in File("/proc/net/tcp").readLines()) {
                val p = line.trim().split(Regex("\\s+"))
                if (p.size < 8 || !p[1].contains(":")) continue
                val localPort = p[1].substringAfter(":")
                if (!localPort.equals(wantLocal, true)) continue
                if (!p[2].equals(wantRem, true)) continue
                uid = p[7].toIntOrNull() ?: -1
                break
            }
            if (uid < 0) "" else vpn.packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    private fun sendTcp(src: ByteArray, sport: Int, dst: ByteArray, dport: Int, seq: Long, ack: Long, flags: Int, payload: ByteArray) {
        val tcp = ByteArray(20 + payload.size)
        tcp[0] = (sport shr 8).toByte(); tcp[1] = sport.toByte()
        tcp[2] = (dport shr 8).toByte(); tcp[3] = dport.toByte()
        put32(tcp, 4, seq); put32(tcp, 8, ack)
        tcp[12] = (5 shl 4).toByte()
        tcp[13] = flags.toByte()
        tcp[14] = 0xff.toByte(); tcp[15] = 0xff.toByte()
        payload.copyInto(tcp, 20)
        val sum = tcpSum(src, dst, tcp)
        tcp[16] = (sum shr 8).toByte(); tcp[17] = sum.toByte()
        sendIp(src, dst, 6, tcp)
    }

    private fun sendUdp(src: ByteArray, sport: Int, dst: ByteArray, dport: Int, payload: ByteArray) {
        val udp = ByteArray(8 + payload.size)
        udp[0] = (sport shr 8).toByte(); udp[1] = sport.toByte()
        udp[2] = (dport shr 8).toByte(); udp[3] = dport.toByte()
        val len = udp.size
        udp[4] = (len shr 8).toByte(); udp[5] = len.toByte()
        payload.copyInto(udp, 8)
        val sum = tcpSum(src, dst, udp, 17)
        udp[6] = (sum shr 8).toByte(); udp[7] = sum.toByte()
        sendIp(src, dst, 17, udp)
    }

    private fun sendIp(src: ByteArray, dst: ByteArray, proto: Int, payload: ByteArray) {
        val ip = ByteArray(20 + payload.size)
        ip[0] = 0x45
        ip[2] = (ip.size shr 8).toByte(); ip[3] = ip.size.toByte()
        ip[8] = 64
        ip[9] = proto.toByte()
        src.copyInto(ip, 12)
        dst.copyInto(ip, 16)
        val sum = checksum(ip, 20)
        ip[10] = (sum shr 8).toByte(); ip[11] = sum.toByte()
        payload.copyInto(ip, 20)
        try {
            synchronized(output) { output.write(ip); output.flush() }
        } catch (_: Exception) {
            // При выключении tun уже закрыт, а фоновый поток успел собрать
            // последний пакет: это штатная гонка, процесс ронять нельзя.
            running = false
        }
    }

    private fun tcpSum(src: ByteArray, dst: ByteArray, segment: ByteArray, proto: Int = 6): Int {
        var sum = 0L
        sum += ((src[0].toInt() and 0xff) shl 8) or (src[1].toInt() and 0xff)
        sum += ((src[2].toInt() and 0xff) shl 8) or (src[3].toInt() and 0xff)
        sum += ((dst[0].toInt() and 0xff) shl 8) or (dst[1].toInt() and 0xff)
        sum += ((dst[2].toInt() and 0xff) shl 8) or (dst[3].toInt() and 0xff)
        sum += proto
        sum += segment.size
        return fold(checksumAdd(segment, segment.size, sum))
    }

    private fun checksum(data: ByteArray, len: Int): Int = fold(checksumAdd(data, len, 0))

    private fun checksumAdd(data: ByteArray, len: Int, init: Long): Long {
        var sum = init
        var i = 0
        while (i + 1 < len) {
            sum += ((data[i].toInt() and 0xff) shl 8) or (data[i + 1].toInt() and 0xff)
            i += 2
        }
        if (i < len) sum += (data[i].toInt() and 0xff) shl 8
        return sum
    }

    private fun fold(sum0: Long): Int {
        var sum = sum0
        while (sum shr 16 != 0L) sum = (sum and 0xffff) + (sum shr 16)
        return (sum.inv() and 0xffff).toInt()
    }

    private fun dnsQuestion(msg: ByteArray): Triple<String, Int, Int>? {
        if (u16(msg, 4) < 1) return null
        val name = StringBuilder()
        var off = 12
        while (off < msg.size) {
            val lab = msg[off].toInt() and 0xff
            if (lab == 0) {
                off++
                break
            }
            if (lab and 0xc0 != 0 || off + 1 + lab > msg.size) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(msg, off + 1, lab, Charsets.US_ASCII))
            off += 1 + lab
        }
        if (off + 4 > msg.size) return null
        return Triple(name.toString().lowercase(), u16(msg, off), off + 4)
    }

    private fun skipName(msg: ByteArray, start: Int): Int {
        var off = start
        while (off < msg.size) {
            val lab = msg[off].toInt() and 0xff
            if (lab == 0) return off + 1
            if (lab and 0xc0 == 0xc0) return off + 2
            off += 1 + lab
        }
        return -1
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)
    private fun u32(b: ByteArray, o: Int) =
        ((b[o].toLong() and 0xff) shl 24) or ((b[o + 1].toLong() and 0xff) shl 16) or
            ((b[o + 2].toLong() and 0xff) shl 8) or (b[o + 3].toLong() and 0xff)

    private fun put32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v shr 24).toByte(); b[o + 1] = (v shr 16).toByte()
        b[o + 2] = (v shr 8).toByte(); b[o + 3] = v.toByte()
    }

    private fun ipStr(b: ByteArray) = "${b[0].toInt() and 0xff}.${b[1].toInt() and 0xff}.${b[2].toInt() and 0xff}.${b[3].toInt() and 0xff}"
    private fun ipBytes(ip: String): ByteArray = ip.split('.').map { it.toInt().toByte() }.toByteArray()
    private fun hexIp(ip: String): String {
        val p = ip.split('.').map { it.toInt() }
        return "%02X%02X%02X%02X".format(p[3], p[2], p[1], p[0])
    }

    companion object {
        private val EMPTY = ByteArray(0)
        private const val SEQ_MASK = 0xffffffffL
        /** Сколько неподтверждённых байт держим «в полёте» максимум. */
        private const val MAX_INFLIGHT = 65535
        /** Сколько данных из цепочки можно держать в памяти до отправки. */
        private const val MAX_BUFFERED = 256 * 1024

        /** Разница порядковых номеров с учётом переполнения 32 бит. */
        private fun seqDiff(a: Long, b: Long): Int {
            val d = (a - b) and SEQ_MASK
            return if (d > 0x7fffffffL) (d - 0x100000000L).toInt() else d.toInt()
        }
    }
}





