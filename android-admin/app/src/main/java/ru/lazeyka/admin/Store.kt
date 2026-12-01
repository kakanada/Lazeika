package ru.lazeyka.admin

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Настройки серверов лежат в EncryptedSharedPreferences: ключ шифрования
 * создаётся в Android Keystore (AES256-GCM), открытым текстом на диск
 * не пишется ни адрес с ключом, ни отпечаток сертификата.
 */
object Store {
    private const val FILE = "lazeyka_admin_secure"
    private const val KEY_SERVERS = "servers"
    private const val KEY_ACTIVE = "active_id"
    private const val KEY_THEME = "theme_mode" // 0 системная, 1 светлая, 2 тёмная
    private const val KEY_LAST_UPDATE = "last_update_check"
    private const val KEY_LOG_LEVELS = "log_levels"
    private const val KEY_TOUR_DONE = "tour_done"

    private lateinit var prefs: SharedPreferences
    private val listeners = mutableListOf<() -> Unit>()

    fun init(ctx: Context) {
        if (::prefs.isInitialized) return
        val master = MasterKey.Builder(ctx)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        prefs = EncryptedSharedPreferences.create(
            ctx,
            FILE,
            master,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun onChange(l: () -> Unit) {
        listeners.add(l)
    }

    private fun notifyChanged() {
        for (l in listeners.toList()) l()
    }

    fun servers(): List<Server> {
        val raw = prefs.getString(KEY_SERVERS, "[]") ?: "[]"
        val out = ArrayList<Server>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) arr.optJSONObject(i)?.let { out.add(Server.fromJson(it)) }
        } catch (_: Exception) {
        }
        return out
    }

    fun saveServers(list: List<Server>) {
        val arr = JSONArray()
        for (s in list) arr.put(s.toJson())
        prefs.edit().putString(KEY_SERVERS, arr.toString()).apply()
        notifyChanged()
    }

    fun addServer(name: String, host: String, port: Int, apiKey: String, pin: String? = null): Server {
        val s = Server(UUID.randomUUID().toString(), name.ifBlank { host }, host, port, apiKey, pin)
        val list = servers().toMutableList()
        list.add(s)
        saveServers(list)
        if (activeId() == null) setActiveId(s.id)
        return s
    }

    fun updateServer(s: Server) {
        val list = servers().toMutableList()
        val idx = list.indexOfFirst { it.id == s.id }
        if (idx >= 0) list[idx] = s else list.add(s)
        saveServers(list)
    }

    fun deleteServer(id: String) {
        val list = servers().filterNot { it.id == id }
        saveServers(list)
        if (activeId() == id) setActiveId(list.firstOrNull()?.id)
    }

    fun updatePin(id: String, pin: String) {
        val list = servers().toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx >= 0) {
            list[idx] = list[idx].copy(pin = pin)
            saveServers(list)
        }
    }

    fun activeId(): String? = prefs.getString(KEY_ACTIVE, null)

    fun setActiveId(id: String?) {
        prefs.edit().putString(KEY_ACTIVE, id).apply()
        notifyChanged()
    }

    fun activeServer(): Server? {
        val list = servers()
        val id = activeId()
        return list.firstOrNull { it.id == id } ?: list.firstOrNull()
    }

    /** По умолчанию тёмная тема — так же, как в приложении-клиенте. */
    fun themeMode(): Int = prefs.getInt(KEY_THEME, 2)

    fun setThemeMode(mode: Int) {
        prefs.edit().putInt(KEY_THEME, mode).apply()
    }

    /** Пройдено ли обучение при первом запуске (его можно повторить вручную). */
    fun tourDone(): Boolean = prefs.getBoolean(KEY_TOUR_DONE, false)

    fun setTourDone(done: Boolean) {
        prefs.edit().putBoolean(KEY_TOUR_DONE, done).apply()
    }

    fun setLastUpdateCheck(text: String) {
        prefs.edit().putString(KEY_LAST_UPDATE, text).apply()
    }

    fun lastUpdateCheck(): String = prefs.getString(KEY_LAST_UPDATE, "") ?: ""

    /**
     * Выбор уровней журнала на экране «Журнал». null — пользователь ещё
     * ничего не выбирал, показываем все уровни. Пустой набор — осознанно
     * снятые все галочки, его тоже сохраняем.
     */
    fun logLevels(): Set<String>? {
        val raw = prefs.getString(KEY_LOG_LEVELS, null) ?: return null
        return try {
            val arr = JSONArray(raw)
            val out = mutableSetOf<String>()
            for (i in 0 until arr.length()) out.add(arr.optString(i))
            out
        } catch (_: Exception) {
            null
        }
    }

    fun setLogLevels(levels: Set<String>) {
        prefs.edit().putString(KEY_LOG_LEVELS, JSONArray(levels.toList()).toString()).apply()
    }

    /** Импорт из локального файла (для тестового наполнения, без ключей в коде). */
    fun importFromJson(text: String): Int {
        val arr = try {
            val root = JSONObject(text)
            root.optJSONArray("servers") ?: JSONArray()
        } catch (_: Exception) {
            JSONArray(text)
        }
        val list = servers().toMutableList()
        var added = 0
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            var s = Server.fromJson(o)
            if (s.id.isBlank()) s = s.copy(id = UUID.randomUUID().toString())
            if (s.apiKey.isBlank() || s.host.isBlank()) continue
            if (list.any { it.host == s.host && it.apiKey == s.apiKey }) continue
            list.add(s)
            added++
        }
        saveServers(list)
        if (activeId() == null) setActiveId(list.firstOrNull()?.id)
        return added
    }

    fun exportJson(): String {
        val arr = JSONArray()
        for (s in servers()) arr.put(s.toJson())
        return JSONObject().put("servers", arr).toString(2)
    }
}
