package ru.lazeyka.admin

import org.json.JSONArray
import org.json.JSONObject

/** Сервер администрирования: адрес, порт и API-ключ (management.key). */
data class Server(
    val id: String,
    val name: String,
    val host: String,
    val port: Int = 18443,
    val apiKey: String,
    // SHA-256 отпечаток листового сертификата (pinning). null — ещё не доверяли.
    val pin: String? = null,
) {
    val baseUrl: String get() = "https://$host:$port"

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("host", host)
        put("port", port)
        put("api_key", apiKey)
        if (pin != null) put("pin", pin)
    }

    companion object {
        fun fromJson(o: JSONObject): Server = Server(
            id = o.optString("id"),
            name = o.optString("name"),
            host = o.optString("host"),
            port = o.optInt("port", 18443),
            apiKey = o.optString("api_key"),
            pin = o.optString("pin").ifBlank { null },
        )

        /** Разбирает ввод «1.2.3.4», «https://хост:18443/» в пару адрес/порт. */
        fun parseAddress(input: String, fallbackPort: Int = 18443): Pair<String, Int> {
            var s = input.trim()
            s = s.removePrefix("https://").removePrefix("http://")
            s = s.trimEnd('/')
            var port = fallbackPort
            val colon = s.lastIndexOf(':')
            if (colon > 0) {
                val p = s.substring(colon + 1).toIntOrNull()
                if (p != null) {
                    port = p
                    s = s.substring(0, colon)
                }
            }
            return s to port
        }
    }
}

data class Chain(
    val id: String,
    val exit: Boolean,
    val degraded: Boolean,
    val profile: String,
    val slot: String,
    val next: String,
    val upBytes: Long,
    val downBytes: Long,
    val upBps: Long,
    val downBps: Long,
) {
    companion object {
        fun fromJson(o: JSONObject) = Chain(
            id = o.optString("id"),
            exit = o.optBoolean("exit"),
            degraded = o.optBoolean("degraded"),
            profile = o.optString("profile"),
            slot = o.optString("slot"),
            next = o.optString("next"),
            upBytes = o.optLong("up_bytes"),
            downBytes = o.optLong("down_bytes"),
            upBps = o.optLong("up_bps"),
            downBps = o.optLong("down_bps"),
        )
    }
}

data class Dashboard(
    val serverId: String,
    val displayName: String,
    val version: String,
    val domains: String,
    val ips: String,
    val publicPort: String,
    val cpu: Double,
    val memTotalKb: Long,
    val memUsedKb: Long,
    val diskTotal: Long,
    val diskUsed: Long,
    val chains: List<Chain>,
    val chainCount: Int,
    val upBytes: Long,
    val downBytes: Long,
    val upBps: Long,
    val downBps: Long,
    val series: List<LongArray>,
) {
    companion object {
        fun fromJson(o: JSONObject): Dashboard {
            val chains = ArrayList<Chain>()
            val ca = o.optJSONArray("chains") ?: JSONArray()
            for (i in 0 until ca.length()) ca.optJSONObject(i)?.let { chains.add(Chain.fromJson(it)) }
            val series = ArrayList<LongArray>()
            val sa = o.optJSONArray("series") ?: JSONArray()
            for (i in 0 until sa.length()) {
                val pair = sa.optJSONArray(i) ?: continue
                series.add(longArrayOf(pair.optLong(0), pair.optLong(1)))
            }
            return Dashboard(
                serverId = o.optString("server_id"),
                displayName = o.optString("display_name"),
                version = o.optString("version"),
                domains = o.optString("domains"),
                ips = o.optString("ips"),
                publicPort = o.optString("public_port"),
                cpu = o.optDouble("cpu", 0.0),
                memTotalKb = o.optLong("mem_total_kb"),
                memUsedKb = o.optLong("mem_used_kb"),
                diskTotal = o.optLong("disk_total"),
                diskUsed = o.optLong("disk_used"),
                chains = chains,
                chainCount = o.optInt("chain_count", chains.size),
                upBytes = o.optLong("up_bytes"),
                downBytes = o.optLong("down_bytes"),
                upBps = o.optLong("up_bps"),
                downBps = o.optLong("down_bps"),
                series = series,
            )
        }
    }
}

data class Slot(val publicId: String, val key: String) {
    companion object {
        fun fromJson(o: JSONObject) = Slot(o.optString("public_id"), o.optString("key"))
    }
}

data class Client(
    val id: Long,
    val username: String,
    val note: String,
    val state: String,
    val ip: String,
    val lastSeen: Long,
    val upBytes: Long,
    val downBytes: Long,
    val upBps: Long,
    val downBps: Long,
    val lat: Double?,
    val lon: Double?,
    val place: String,
    val slots: List<Slot>,
) {
    companion object {
        fun fromJson(o: JSONObject): Client {
            val slots = ArrayList<Slot>()
            val sa = o.optJSONArray("slots") ?: JSONArray()
            for (i in 0 until sa.length()) sa.optJSONObject(i)?.let { slots.add(Slot.fromJson(it)) }
            return Client(
                id = o.optLong("id"),
                username = o.optString("username"),
                note = o.optString("note"),
                state = o.optString("state"),
                ip = o.optString("ip"),
                lastSeen = o.optLong("last_seen"),
                upBytes = o.optLong("up_bytes"),
                downBytes = o.optLong("down_bytes"),
                upBps = o.optLong("up_bps"),
                downBps = o.optLong("down_bps"),
                lat = if (o.has("lat")) o.optDouble("lat") else null,
                lon = if (o.has("lon")) o.optDouble("lon") else null,
                place = o.optString("place"),
                slots = slots,
            )
        }
    }
}

data class VersionInfo(
    val current: String,
    val source: String,
    val sourceOk: Boolean,
    val updateAvailable: Boolean,
    val sourceUrl: String,
    val updateLog: List<String>,
) {
    companion object {
        fun fromJson(o: JSONObject): VersionInfo {
            val log = ArrayList<String>()
            val la = o.optJSONArray("update_log") ?: JSONArray()
            for (i in 0 until la.length()) log.add(la.optString(i))
            return VersionInfo(
                current = o.optString("current"),
                source = o.optString("source"),
                sourceOk = o.optBoolean("source_ok", o.optString("source").isNotBlank()),
                updateAvailable = o.optBoolean("update_available"),
                sourceUrl = o.optString("source_url"),
                updateLog = log,
            )
        }
    }
}

data class LogEntry(val time: String, val level: String, val msg: String, val at: Long = 0L) {
    companion object {
        fun fromJson(o: JSONObject): LogEntry {
            val at = o.optLong("ts", 0L)
            var time = o.optString("t")
            // Старые узлы присылают только время суток без даты. Считаем его
            // временем узла и показываем как есть, с пометкой.
            return LogEntry(time = time, level = o.optString("level"), msg = o.optString("msg"), at = at)
        }
    }
}

data class FilterInfo(
    val passDomains: String,
    val passIps: String,
    val exitDomains: String,
    val exitIps: String,
    val passRules: Int,
    val exitRules: Int,
) {
    companion object {
        fun fromJson(o: JSONObject) = FilterInfo(
            passDomains = o.optString("pass_domains"),
            passIps = o.optString("pass_ips"),
            exitDomains = o.optString("exit_domains"),
            exitIps = o.optString("exit_ips"),
            passRules = o.optInt("pass_rules"),
            exitRules = o.optInt("exit_rules"),
        )
    }
}
