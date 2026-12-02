package ru.lazeyka.app

import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URL
import kotlin.concurrent.thread

/**
 * Проверка серверов из списка: задержка и страна выходного адреса.
 *
 * Проверка идёт только по явной просьбе человека («Проверить» / «Проверить
 * все серверы»). Регулярного опроса по таймеру больше нет: раньше клиент раз
 * в 10 секунд открывал голое TCP-соединение к каждому серверу, и наблюдатель
 * видел машинный ритм проб без TLS и без SNI.
 *
 * Задержка теперь измеряется настоящим TLS-рукопожатием с SNI домена сервера
 * и ALPN h2 — тем же профилем, что и рабочие соединения.
 */
object Probe {
    private val busy = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Принудительная проверка всех серверов: задержка и страна заново. */
    fun checkNow() {
        if (!busy.compareAndSet(false, true)) return
        thread(name = "probe-now", isDaemon = true) {
            try {
                round(clear = true)
            } finally {
                busy.set(false)
            }
        }
    }

    /** Принудительная проверка одного сервера: задержка и страна заново. */
    fun check(s: ServerInfo, done: (Int) -> Unit = {}) {
        thread(name = "probe-one", isDaemon = true) {
            val key = key(s)
            AppState.pingMs.remove(key)
            AppState.country.remove(key)
            val ms = latency(s)
            AppState.pingMs[key] = ms
            AppState.country[key] = country(s.ip.ifBlank { s.host() })
            done(ms)
        }
    }

    private fun round(clear: Boolean) {
        val list = synchronized(AppState) { AppState.servers.toList() }
        for (s in list) {
            val key = key(s)
            if (clear) {
                AppState.pingMs.remove(key)
                AppState.country.remove(key)
            }
            AppState.pingMs[key] = latency(s)
            if (clear || AppState.country[key].isNullOrBlank()) AppState.country[key] = country(s.ip.ifBlank { s.host() })
        }
    }

    fun key(s: ServerInfo) = s.id + "|" + s.slot

    fun flag(cc: String?): String {
        if (cc == null || cc.length != 2) return ""
        val up = cc.uppercase()
        val a = Character.toChars(0x1F1E6 + (up[0] - 'A'))
        val b = Character.toChars(0x1F1E6 + (up[1] - 'A'))
        return String(a) + String(b)
    }

    /**
     * Задержка = настоящее TLS-рукопожатие до узла с SNI домена и ALPN h2.
     * Никаких голых TCP-соединений.
     */
    private fun latency(s: ServerInfo): Int {
        val host = s.host()
        if (host.isBlank()) return -1
        val ms = Tls.handshake(s.connectHost(), host, s.portOr().toIntOrNull() ?: 18443, Engine::protect)
        return if (ms < 0) -1 else ms.coerceAtLeast(1).toInt()
    }

    private fun country(host: String): String {
        if (host.isBlank()) return ""
        val ip = try {
            InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }?.hostAddress ?: host
        } catch (_: Exception) {
            host
        }
        return try {
            val conn = URL("https://ipwho.is/$ip").openConnection() as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("User-Agent", "Lazeyka/1.0")
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val m = Regex("\"country_code\"\\s*:\\s*\"([A-Za-z]{2})\"").find(body)
            m?.groupValues?.get(1)?.uppercase().orEmpty()
        } catch (_: Exception) {
            ""
        }
    }
}
