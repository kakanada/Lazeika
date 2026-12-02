package ru.lazeyka.panel

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Форматирование чисел для карточек и списков. */
object Fmt {
    fun bytes(v: Long): String {
        if (v < 1024) return "$v Б"
        val kb = v / 1024.0
        if (kb < 1024) return String.format(Locale.US, "%.1f КиБ", kb)
        val mb = kb / 1024.0
        if (mb < 1024) return String.format(Locale.US, "%.1f МиБ", mb)
        val gb = mb / 1024.0
        if (gb < 1024) return String.format(Locale.US, "%.2f ГиБ", gb)
        return String.format(Locale.US, "%.2f ТиБ", gb / 1024.0)
    }

    fun kb(v: Long): String = bytes(v * 1024)

    fun rate(v: Long): String = bytes(v) + "/с"

    fun pct(used: Long, total: Long): Double {
        if (total <= 0) return 0.0
        return (used.toDouble() / total.toDouble() * 100.0).coerceIn(0.0, 100.0)
    }

    fun pct(v: Double): String = String.format(Locale.US, "%.0f%%", v)

    fun clock(unix: Long): String {
        if (unix <= 0) return "—"
        return SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(unix * 1000))
    }

    /** Местное время телефона с часовым поясом: «03:25:23 MSK». */
    fun localClock(unix: Long): String {
        if (unix <= 0) return ""
        val zdt = java.time.Instant.ofEpochSecond(unix).atZone(java.time.ZoneId.systemDefault())
        val time = zdt.format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss"))
        val zone = zdt.format(java.time.format.DateTimeFormatter.ofPattern("z", Locale.getDefault()))
        return "$time $zone"
    }

    fun zoneLabel(): String {
        val zdt = java.time.ZonedDateTime.now()
        return zdt.format(java.time.format.DateTimeFormatter.ofPattern("z", Locale.getDefault()))
    }

    /** Строка журнала обновлений с временем UTC: показываем местное время. */
    fun localLogLine(line: String): String {
        val m = Regex("^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2})(?:\\.\\d+)?Z\\s+(.*)$").find(line) ?: return line
        return try {
            val utc = java.time.Instant.parse(m.groupValues[1] + "Z")
            val local = utc.atZone(java.time.ZoneId.systemDefault())
            val stamp = local.format(java.time.format.DateTimeFormatter.ofPattern("dd.MM HH:mm:ss"))
            val zone = local.format(java.time.format.DateTimeFormatter.ofPattern("z", Locale.getDefault()))
            "$stamp $zone ${m.groupValues[2]}"
        } catch (_: Exception) {
            line
        }
    }

    fun dateTime(unix: Long): String {
        if (unix <= 0) return "—"
        return SimpleDateFormat("dd.MM HH:mm", Locale.getDefault()).format(Date(unix * 1000))
    }

    /** Аптайм узла: «6 д 4 ч», «4 ч 12 мин», «12 мин». */
    fun uptime(seconds: Long): String {
        if (seconds <= 0) return "—"
        val d = seconds / 86400
        val h = seconds % 86400 / 3600
        val m = seconds % 3600 / 60
        return when {
            d > 0 -> "$d д $h ч"
            h > 0 -> "$h ч $m мин"
            else -> "$m мин"
        }
    }

    /** Подпись точки на карте: место, город и страна без повторов. */
    fun place(place: String, city: String, country: String): String {
        val parts = ArrayList<String>()
        fun known(s: String) = parts.any { it.contains(s, ignoreCase = true) }
        if (place.isNotBlank()) parts.add(place.trim())
        if (city.isNotBlank() && !known(city.trim())) parts.add(city.trim())
        if (country.isNotBlank() && !known(country.trim())) parts.add(country.trim())
        return parts.joinToString(", ")
    }

    fun ago(unix: Long): String {
        if (unix <= 0) return ""
        val s = (System.currentTimeMillis() / 1000 - unix).coerceAtLeast(0)
        return when {
            s < 60 -> "$s с назад"
            s < 3600 -> "${s / 60} мин назад"
            s < 86400 -> "${s / 3600} ч назад"
            else -> "${s / 86400} дн назад"
        }
    }
}
