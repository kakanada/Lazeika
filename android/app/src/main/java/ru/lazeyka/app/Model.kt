package ru.lazeyka.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList

data class ServerInfo(
    val id: String,
    val name: String,
    val domains: List<String>,
    val slot: String,
    val key: String,
    val port: String,
    val ip: String = ""
) {
    fun title(): String = if (name.isNotBlank()) name else domains.firstOrNull() ?: id
    fun portOr(): String = port.ifBlank { "18443" }
    fun host(): String = domains.firstOrNull().orEmpty()

    /** Куда подключаться на самом деле: IP, если у узла нет домена в DNS. */
    fun connectHost(): String = ip.ifBlank { host() }
}

data class Choice(val serverId: String, val domain: String, val slot: String)

data class Hop(
    var serverId: String,
    var domain: String,
    var slot: String,
    var pick: Int = 0,
    var choices: MutableList<Choice> = mutableListOf(),
    var skipMode: String = "auto",
    var maxN: Int = 1,
    var maxM: Int = 2
) {
    fun sync() {
        if (choices.isEmpty() && serverId.isNotBlank()) choices.add(Choice(serverId, domain, slot))
        if (choices.isEmpty()) return
        if (pick !in choices.indices) pick = 0
        val c = choices[pick]
        serverId = c.serverId
        domain = c.domain
        slot = c.slot
    }

    fun advance() {
        sync()
        if (choices.size > 1) {
            pick = (pick + 1) % choices.size
            sync()
        }
    }
}

data class Chain(
    val uid: Int,
    var name: String,
    var fallback: Boolean = false,
    /** Выключенная цепочка не участвует в подключении, но остаётся в списке. */
    var enabled: Boolean = true,
    var apps: MutableList<String> = mutableListOf(),
    var domains: MutableList<String> = mutableListOf(),
    var ips: MutableList<String> = mutableListOf(),
    var hops: MutableList<Hop> = mutableListOf(),
    @Transient var phase: String = "не подключена",
    @Transient var ready: Boolean = false
)

/** Уровни журнала: подпись и цвет для показа на телефоне. */
enum class LogLevel(val key: String, val short: String, val title: String) {
    DEBUG("debug", "ОТЛ", "Отладка"),
    INFO("info", "ИНФ", "Инфо"),
    WARNING("warning", "ВНИМ", "Внимание"),
    ERROR("error", "ОШИБ", "Ошибки");

    companion object {
        fun of(key: String): LogLevel = entries.firstOrNull { it.key == key } ?: INFO
    }
}

/** Одна запись журнала. Время хранится в UTC (миллисекунды от 1970 года). */
data class LogLine(val at: Long, val text: String, val level: String = LogLevel.INFO.key) {
    val levelOf: LogLevel get() = LogLevel.of(level)
}

/** Местное время телефона с часовым поясом: «03:21:48 MSK». */
fun localClock(at: Long): String {
    val zone = java.time.ZoneId.systemDefault()
    val moment = java.time.Instant.ofEpochMilli(at).atZone(zone)
    val time = moment.format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss"))
    val zoneName = moment.format(java.time.format.DateTimeFormatter.ofPattern("z", java.util.Locale.getDefault()))
    return "$time $zoneName"
}

object AppState {
    val servers = mutableListOf<ServerInfo>()
    val chains = mutableListOf<Chain>()
    var reannounce = 60
    var bypass = true
    /**
     * Тема оформления: "system" (как на телефоне), "light" или "dark".
     * Выбор сохраняется в state.json и применяется до отрисовки окна.
     */
    var theme = "system"
    /** Пройдено ли обучение при первом запуске. Сохраняется в state.json. */
    var tourDone = false
    var enabled = false
    /** Какие уровни журнала показывать. Мультивыбор, по умолчанию все. */
    val logLevels: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        .apply { addAll(LogLevel.entries.map { it.key }) }
    val pingMs = java.util.concurrent.ConcurrentHashMap<String, Int>()
    val country = java.util.concurrent.ConcurrentHashMap<String, String>()
    var gen = 0
    /** Время в UTC, показывается по часам телефона. */
    val log = CopyOnWriteArrayList<LogLine>()
    private var nextUid = 1
    @Volatile var crashedBefore = false

    fun note(line: String) = add(LogLevel.INFO, line)
    fun info(line: String) = add(LogLevel.INFO, line)
    fun warn(line: String) = add(LogLevel.WARNING, line)
    fun error(line: String) = add(LogLevel.ERROR, line)
    fun debug(line: String) = add(LogLevel.DEBUG, line)

    private fun add(level: LogLevel, line: String) {
        log.add(LogLine(System.currentTimeMillis(), line, level.key))
        while (log.size > 200) log.removeAt(0)
    }

    /** Записи журнала, прошедшие фильтр по уровням, в порядке поступления. */
    fun logShown(): List<LogLine> = log.filter { it.level in logLevels }

    fun addChain(): Chain {
        val c = Chain(nextUid++, "Цепочка ${chains.size + 1}")
        chains.add(c)
        gen++
        return c
    }

    fun touch() { gen++ }

    fun save(ctx: Context) {
        val root = JSONObject()
        val ss = JSONArray()
        for (s in servers) {
            ss.put(JSONObject()
                .put("id", s.id).put("name", s.name)
                .put("domains", JSONArray(s.domains)).put("slot", s.slot)
                .put("key", s.key).put("port", s.port).put("ip", s.ip))
        }
        val cc = JSONArray()
        for (c in chains) {
            val hops = JSONArray()
            for (h in c.hops) {
                h.sync()
                val choices = JSONArray()
                for (ch in h.choices) {
                    choices.put(JSONObject().put("server_id", ch.serverId).put("domain", ch.domain).put("slot", ch.slot))
                }
                hops.put(JSONObject()
                    .put("server_id", h.serverId).put("domain", h.domain).put("slot", h.slot)
                    .put("pick", h.pick).put("skip_mode", h.skipMode)
                    .put("max_n", h.maxN).put("max_m", h.maxM).put("servers", choices))
            }
            cc.put(JSONObject()
                .put("uid", c.uid).put("name", c.name).put("fallback", c.fallback)
                .put("enabled", c.enabled)
                .put("apps", JSONArray(c.apps)).put("domains", JSONArray(c.domains))
                .put("ips", JSONArray(c.ips)).put("hops", hops))
        }
        root.put("servers", ss).put("chains", cc)
            .put("reannounce", reannounce).put("bypass", bypass).put("theme", theme)
            .put("tour_done", tourDone).put("next", nextUid)
        File(ctx.filesDir, "state.json").writeText(root.toString())
    }

    fun load(ctx: Context) {
        val f = File(ctx.filesDir, "state.json")
        val armed = File(ctx.filesDir, "tunnel-armed")
        val clean = File(ctx.filesDir, "tunnel-clean")
        val running = TunnelService.instance != null
        crashedBefore = armed.exists() && !clean.exists() && !running
        if (!running && (armed.exists() || clean.exists())) {
            armed.delete()
            clean.delete()
        }
        // Активность могли пересоздать при работающем VPN: состояние уже в памяти.
        if (running && chains.isNotEmpty()) return
        if (!f.exists()) return
        try {
            val root = JSONObject(f.readText())
            servers.clear(); chains.clear()
            val ss = root.optJSONArray("servers") ?: JSONArray()
            for (i in 0 until ss.length()) {
                val o = ss.getJSONObject(i)
                val domains = mutableListOf<String>()
                val da = o.optJSONArray("domains") ?: JSONArray()
                for (j in 0 until da.length()) domains.add(da.getString(j))
                servers.add(ServerInfo(o.optString("id"), o.optString("name"), domains, o.optString("slot"), o.optString("key"), o.optString("port"), o.optString("ip")))
            }
            val cc = root.optJSONArray("chains") ?: JSONArray()
            for (i in 0 until cc.length()) {
                val o = cc.getJSONObject(i)
                val c = Chain(o.optInt("uid", nextUid++), o.optString("name", "Цепочка"), o.optBoolean("fallback"), o.optBoolean("enabled", true))
                c.apps = arrayOf(o, "apps"); c.domains = arrayOf(o, "domains"); c.ips = arrayOf(o, "ips")
                val hops = o.optJSONArray("hops") ?: JSONArray()
                for (h in 0 until hops.length()) {
                    val ho = hops.getJSONObject(h)
                    val hop = Hop(ho.optString("server_id"), ho.optString("domain"), ho.optString("slot"), ho.optInt("pick"))
                    hop.skipMode = ho.optString("skip_mode", "auto")
                    hop.maxN = ho.optInt("max_n", 1)
                    hop.maxM = ho.optInt("max_m", 2)
                    val choices = ho.optJSONArray("servers") ?: JSONArray()
                    for (k in 0 until choices.length()) {
                        val ch = choices.getJSONObject(k)
                        hop.choices.add(Choice(ch.optString("server_id"), ch.optString("domain"), ch.optString("slot")))
                    }
                    hop.sync()
                    c.hops.add(hop)
                }
                chains.add(c)
                if (c.uid >= nextUid) nextUid = c.uid + 1
            }
            reannounce = root.optInt("reannounce", 60).coerceIn(15, 600)
            bypass = root.optBoolean("bypass", true)
            theme = themeOf(root.optString("theme", "system"))
            tourDone = root.optBoolean("tour_done", false)
            nextUid = root.optInt("next", nextUid)
            gen++
        } catch (_: Exception) {
        }
    }

    private fun arrayOf(o: JSONObject, key: String): MutableList<String> {
        val a = o.optJSONArray(key) ?: return mutableListOf()
        val out = mutableListOf<String>()
        for (i in 0 until a.length()) out.add(a.optString(i))
        return out
    }

    fun parseServers(text: String): List<ServerInfo> {
        val trimmed = text.trim()
        if (trimmed.startsWith("{")) {
            try {
                val root = JSONObject(trimmed)
                val arr = root.optJSONArray("servers") ?: JSONArray().put(root)
                val out = mutableListOf<ServerInfo>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val domains = mutableListOf<String>()
                    val da = o.optJSONArray("domains")
                    if (da != null) for (j in 0 until da.length()) domains.add(da.optString(j))
                    else if (o.optString("domain").isNotBlank()) domains.add(o.optString("domain"))
                    val key = o.optString("slot_key").ifBlank { o.optString("key") }
                    val id = o.optString("server_id").ifBlank { o.optString("id") }
                    if (id.isBlank() || key.isBlank()) continue
                    val name = o.optString("name").ifBlank { domains.firstOrNull().orEmpty() }
                    val ip = o.optString("ip").ifBlank { o.optString("connect_ip") }
                    out.add(ServerInfo(id, name, domains, o.optString("slot_public").ifBlank { o.optString("slot") }, key, o.optString("port"), ip))
                }
                if (out.isNotEmpty()) return out
            } catch (_: Exception) {
            }
        }
        val chunks = if (text.contains("mpx-slot-v1")) text.split(Regex("(?=mpx-slot-v1)")) else listOf(text)
        val out = mutableListOf<ServerInfo>()
        for (chunk in chunks) {
            if (chunk.isBlank()) continue
            var id = ""; var name = ""; var slot = ""; var key = ""; var port = ""; var domain = ""; var ip = ""
            for (line in chunk.split('\n')) {
                val t = line.trim()
                val eq = t.indexOf('=')
                if (eq <= 0) continue
                val k = t.substring(0, eq).trim()
                val v = t.substring(eq + 1).trim()
                when (k) {
                    "server_id" -> id = v
                    "name" -> name = v
                    "domain" -> domain = v
                    "slot_public" -> slot = v
                    "slot_key" -> key = v
                    "port" -> port = v
                    "ip" -> ip = v
                }
            }
            if (id.isNotEmpty() && key.isNotEmpty()) {
                val domains = domain.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                val shown = name.ifBlank { domains.firstOrNull().orEmpty() }
                out.add(ServerInfo(id, shown, domains, slot, key, port.ifBlank { "18443" }, ip))
            }
        }
        return out
    }

    /** Приводит сохранённое значение темы к одному из трёх режимов. */
    fun themeOf(raw: String): String = when (raw.trim().lowercase()) {
        "light" -> "light"
        "dark" -> "dark"
        else -> "system"
    }

    /** Название режима для интерфейса. */
    fun themeTitle(): String = when (theme) {
        "light" -> "Светлая"
        "dark" -> "Тёмная"
        else -> "Системная"
    }

    /** Тёмная ли тема прямо сейчас. Для «системной» смотрим настройку телефона. */
    fun isDark(ctx: Context): Boolean = when (theme) {
        "light" -> false
        "dark" -> true
        else -> (ctx.resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
    }

    /** Цепочки, которые действительно участвуют в подключении. */
    fun activeChains(): List<Chain> = synchronized(this) {
        chains.filter { it.enabled && it.hops.isNotEmpty() }
    }

    fun token(raw: String): String {
        var s = raw.trim()
        val hash = s.indexOf('#')
        if (hash >= 0) s = s.substring(0, hash).trim()
        return s
    }

    fun ruleCount(c: Chain): Int {
        return (c.apps + c.domains + c.ips).count { token(it).isNotEmpty() }
    }

    fun matches(c: Chain, pkgs: List<String>, host: String): Boolean {
        val h = host.lowercase()
        for (raw in c.apps) {
            val app = token(raw)
            if (app.isEmpty()) continue
            for (pkg in pkgs) {
                if (pkg.equals(app, true) || pkg.endsWith("." + app, true)) return true
            }
        }
        for (raw in c.domains) {
            val d = token(raw).lowercase().removePrefix("*.")
            if (d.isEmpty()) continue
            if (h == d || h.endsWith(".$d")) return true
        }
        for (raw in c.ips) {
            val ip = token(raw)
            if (ip.isNotEmpty() && h == ip) return true
        }
        return false
    }
}
