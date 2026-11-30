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

/**
 * Активная цепочка (подключение). Начиная с сервера 0.5.6 сюда приходят
 * label (имя от пользователя), admin_label/admin_note (только админ) и гео
 * по последнему IP клиента. На старых узлах этих полей нет — тогда остаются
 * прежние id/slot/profile.
 */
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
    val label: String = "",
    val adminLabel: String = "",
    val adminNote: String = "",
    val name: String = "",
    val client: String = "",
    val ip: String = "",
    val lat: Double? = null,
    val lon: Double? = null,
    val place: String = "",
    val country: String = "",
    val city: String = "",
) {
    /** Имя в админке: принудительное, затем имя пользователя, затем запасное. */
    val title: String
        get() = adminLabel.ifBlank {
            label.ifBlank {
                name.ifBlank {
                    if (slot.isNotBlank()) "Подключение" else "Цепочка ${id.take(8)}"
                }
            }
        }

    val hasGeo: Boolean get() = lat != null && lon != null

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
            label = o.optString("label"),
            adminLabel = o.optString("admin_label"),
            adminNote = o.optString("admin_note"),
            name = o.optString("name"),
            client = o.optString("client"),
            ip = o.optString("ip"),
            lat = if (o.has("lat") && !o.isNull("lat")) o.optDouble("lat") else null,
            lon = if (o.has("lon") && !o.isNull("lon")) o.optDouble("lon") else null,
            place = o.optString("place"),
            country = o.optString("country"),
            city = o.optString("city"),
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
    // Появились на сервере 0.5.6; на старых узлах отсутствуют.
    val swapTotalKb: Long = 0,
    val swapUsedKb: Long = 0,
    val uptimeSeconds: Long = 0,
    val os: String = "",
    val cpuCores: Int = 0,
    val loadAvg: String = "",
    val domainsList: List<String> = emptyList(),
    val ipsList: List<String> = emptyList(),
    val connectIp: String = "",
    // Сервер прислал расширенные поля (0.5.6+). Для старых узлов false:
    // строки swap/аптайм/система не показываем, даже если есть ips/domains.
    val hasExtended: Boolean = false,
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
            val ips = o.optString("ips")
            val domains = o.optString("domains")
            val ipsList = stringsOf(o, "ips_list").ifEmpty { splitList(ips) }
            val domainsList = stringsOf(o, "domains_list").ifEmpty { splitList(domains) }
            return Dashboard(
                serverId = o.optString("server_id"),
                displayName = o.optString("display_name"),
                version = o.optString("version"),
                domains = domains,
                ips = ips,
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
                swapTotalKb = o.optLong("swap_total_kb"),
                swapUsedKb = o.optLong("swap_used_kb"),
                uptimeSeconds = o.optLong("uptime_seconds"),
                os = o.optString("os"),
                cpuCores = o.optInt("cpu_cores"),
                loadAvg = loadAvgOf(o),
                domainsList = domainsList,
                ipsList = ipsList,
                connectIp = o.optString("connect_ip"),
                hasExtended = o.has("uptime_seconds") || o.has("swap_total_kb") ||
                    o.has("swap_used_kb") || o.has("os") || o.has("cpu_cores") ||
                    o.has("load_avg") || o.has("ips_list") || o.has("domains_list"),
            )
        }

        private fun stringsOf(o: JSONObject, key: String): List<String> {
            val out = ArrayList<String>()
            val arr = o.optJSONArray(key) ?: return out
            for (i in 0 until arr.length()) {
                val v = arr.optString(i).trim()
                if (v.isNotEmpty()) out.add(v)
            }
            return out
        }

        private fun splitList(raw: String): List<String> =
            raw.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }

        /** load_avg с узла: либо массив [1, 5, 15], либо строка через пробел. */
        private fun loadAvgOf(o: JSONObject): String {
            val arr = o.optJSONArray("load_avg")
            if (arr != null) {
                val parts = ArrayList<String>()
                for (i in 0 until arr.length()) parts.add(String.format(java.util.Locale.US, "%.2f", arr.optDouble(i)))
                return parts.joinToString(" ")
            }
            return o.optString("load_avg").trim()
        }
    }
}

/** Слот: ключ, имя подключения от пользователя и админские пометки (0.5.6+). */
data class Slot(
    val publicId: String,
    val key: String,
    val label: String = "",
    val adminLabel: String = "",
    val adminNote: String = "",
    val name: String = "",
) {
    /** Имя в админке: принудительное, затем имя пользователя, затем ключ. */
    val title: String
        get() = adminLabel.ifBlank {
            label.ifBlank {
                name.ifBlank { "Ключ" }
            }
        }

    companion object {
        fun fromJson(o: JSONObject) = Slot(
            publicId = o.optString("public_id"),
            key = o.optString("key"),
            label = o.optString("label"),
            adminLabel = o.optString("admin_label"),
            adminNote = o.optString("admin_note"),
            name = o.optString("name"),
        )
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
    val country: String = "",
    val city: String = "",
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
                lat = if (o.has("lat") && !o.isNull("lat")) o.optDouble("lat") else null,
                lon = if (o.has("lon") && !o.isNull("lon")) o.optDouble("lon") else null,
                place = o.optString("place"),
                slots = slots,
                country = o.optString("country"),
                city = o.optString("city"),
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

/**
 * Версия APK админки на узле: GET /api/v1/admin-app/version.
 * Поля повторяют клиентский /api/v1/app/version.
 */
data class AdminAppVersion(
    val app: String,
    val version: String,
    val versionCode: Int,
    val apk: String,
    val sha256: String,
    val size: Long,
) {
    companion object {
        fun fromJson(o: JSONObject) = AdminAppVersion(
            app = o.optString("app"),
            version = o.optString("version"),
            versionCode = o.optInt("version_code"),
            apk = o.optString("apk").ifBlank { "/api/v1/admin-app/release.apk" },
            sha256 = o.optString("sha256"),
            size = o.optLong("size"),
        )
    }
}

/**
 * Доступ к веб-панели узла: GET /admin/api/web-access.
 * login — имя для входа в панель; password сервер не показывает (хранит только
 * хеш), вместо него приходит has_password; key — management.key (сервер 0.5.8
 * отдаёт его и под старым именем api_key).
 */
data class WebAccess(
    val adminUrl: String,
    val portalUrl: String,
    val login: String,
    val password: String,
    val key: String,
    val hasPassword: Boolean = false,
) {
    companion object {
        fun fromJson(o: JSONObject) = WebAccess(
            adminUrl = o.optString("admin_url"),
            portalUrl = o.optString("portal_url"),
            login = o.optString("login"),
            password = o.optString("password"),
            key = o.optString("key").ifBlank { o.optString("api_key") },
            hasPassword = o.optBoolean("has_password", false),
        )
    }
}
