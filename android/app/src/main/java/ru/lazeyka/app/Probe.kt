package ru.lazeyka.app

import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import kotlin.concurrent.thread

object Probe {
    private val lock = Any()
    @Volatile private var started = false

    fun start() {
        synchronized(lock) {
            if (started) return
            started = true
        }
        thread(name = "probe", isDaemon = true) {
            while (true) {
                val list = synchronized(AppState) { AppState.servers.toList() }
                for (s in list) {
                    val key = s.id + "|" + s.slot
                    AppState.pingMs[key] = tcp(s.host(), s.portOr().toIntOrNull() ?: 18443)
                    if (AppState.country[key].isNullOrBlank()) AppState.country[key] = country(s.host())
                }
                Thread.sleep(10000)
            }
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

    private fun tcp(host: String, port: Int): Int {
        if (host.isBlank()) return -1
        val t0 = System.nanoTime()
        return try {
            Socket().use { s -> s.connect(InetSocketAddress(host, port), 2000) }
            ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
        } catch (_: Exception) {
            -1
        }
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
