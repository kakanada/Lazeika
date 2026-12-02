package ru.lazeyka.panel

import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import ru.lazeyka.panel.databinding.FragmentLogsBinding
import ru.lazeyka.panel.databinding.ItemLogBinding

/**
 * Журнал узла: последние события с поиском, копированием и отбором по уровням.
 *
 * Сервер 0.5.7+ отдаёт в каждой записи поле level (debug/info/warning/error/
 * critical). Старые узлы присылают только msg, иногда level=info — тогда
 * запись считается информационной. Выбор уровней хранится в настройках,
 * поэтому автообновление, смена сервера и перезапуск приложения его не сбрасывают.
 */
class LogsFragment : BaseFragment(R.layout.fragment_logs) {

    private lateinit var b: FragmentLogsBinding
    private val adapter = LogsAdapter()
    private var all: List<LogEntry> = emptyList()
    private var shown: List<LogEntry> = emptyList()
    private var statusPrefix = ""
    private val levels = mutableSetOf<String>()
    private var levelsReady = false
    private val handler = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 9000)
        }
    }

    override fun onReady(view: View) {
        b = FragmentLogsBinding.bind(view)
        b.list.layoutManager = LinearLayoutManager(requireContext())
        b.list.adapter = adapter
        b.refresh.setOnClickListener { refresh() }
        b.copy.setOnClickListener { copyLog() }
        b.search.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                applyFilter()
            }
            override fun afterTextChanged(s: android.text.Editable?) {}
        })
        restoreLevels()
    }

    override fun onResume() {
        super.onResume()
        refresh()
        handler.removeCallbacks(tick)
        handler.postDelayed(tick, 9000)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(tick)
    }

    /** Уровни из настроек: null — первый запуск, включены все. */
    private fun restoreLevels() {
        val saved = Store.logLevels()
        levels.clear()
        val source = saved?.filter { LOG_LEVELS.contains(it) } ?: LOG_LEVELS
        levels.addAll(source)
        applyLevelChips()
        levelsReady = true
    }

    private fun chips(): Map<String, MaterialButton> = mapOf(
        "debug" to b.chipDebug,
        "info" to b.chipInfo,
        "warning" to b.chipWarning,
        "error" to b.chipError,
        "critical" to b.chipCritical,
    )

    /** Включённый уровень залит цветом уровня, выключенный — серая плашка. */
    private fun applyLevelChips() {
        for ((level, chip) in chips()) {
            val on = levels.contains(level)
            chip.setBackgroundColor(
                Ui.color(requireContext(), if (on) levelFill(level) else R.color.surface_var),
            )
            chip.strokeWidth = if (on) 0 else Ui.dp(requireContext(), 1)
            chip.strokeColor = android.content.res.ColorStateList.valueOf(
                Ui.color(requireContext(), R.color.line),
            )
            chip.setTextColor(
                Ui.color(requireContext(), if (on) R.color.bg else R.color.muted),
            )
            // Слушатель вешаем после установки состояния: программная
            // установка не должна считаться действием пользователя.
            chip.setOnClickListener {
                if (!levelsReady) return@setOnClickListener
                if (levels.contains(level)) levels.remove(level) else levels.add(level)
                Store.setLogLevels(levels)
                applyLevelChips()
                applyFilter()
            }
        }
    }

    private fun levelFill(level: String): Int = when (level) {
        "debug" -> R.color.muted
        "warning" -> R.color.warn
        "error", "critical" -> R.color.bad
        else -> R.color.ok
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val server = Store.activeServer() ?: run {
            b.status.text = getString(R.string.no_servers)
            return
        }
        load({ Api.log(server) }, { list ->
            if (!isAdded) return@load
            val fresh = list
            val oldStyle = list.isNotEmpty() && list.all { it.at <= 0 }
            statusPrefix = "Сервер ${server.name} · событий ${list.size} · обновлено ${fileTimeNow()}" +
                if (oldStyle) " · время в поясе сервера (обновите программу сервера)" else ""
            if (fresh == all) {
                // Ничего нового: не трогаем список, чтобы не сбросить позицию и выделение.
                applyFilter(scrollToBottom = false)
                return@load
            }
            all = fresh
            applyFilter(scrollToBottom = !b.list.canScrollVertically(1))
        }, { e ->
            b.status.text = "Не удалось: " + Ui.errorText(e)
        })
    }

    private fun applyFilter(scrollToBottom: Boolean = !b.list.canScrollVertically(1)) {
        val q = b.search.text?.toString()?.trim().orEmpty().lowercase()
        val filtered = all.filter { e ->
            levels.contains(normalizeLevel(e.level)) &&
                (q.isEmpty() || e.msg.lowercase().contains(q))
        }
        val hint = when {
            levels.isEmpty() && all.isNotEmpty() -> " · уровни не выбраны"
            q.isNotEmpty() || filtered.size != all.size -> " · показано ${filtered.size} из ${all.size}"
            else -> ""
        }
        b.status.text = statusPrefix + hint
        if (filtered == shown) return
        val lm = b.list.layoutManager as? LinearLayoutManager
        val anchor = if (lm != null) adapter.keyAt(lm.findFirstVisibleItemPosition()) else ""
        val offset = if (lm != null) b.list.getChildAt(0)?.top ?: 0 else 0
        shown = filtered
        adapter.submit(filtered)
        b.list.post {
            if (scrollToBottom || shown.size <= 1) {
                b.list.scrollToPosition(shown.size - 1)
            } else {
                val at = adapter.indexOfKey(anchor)
                if (at >= 0) lm?.scrollToPositionWithOffset(at, offset)
            }
        }
    }

    private fun copyLog() {
        val text = shown.joinToString("\n") { entryText(it) }.ifBlank { "Записей пока нет." }
        // Тот же текст подтверждения, что и в клиенте.
        Ui.copy(requireContext(), "Журнал", text, "Журнал скопирован.")
    }
}

/** Все известные уровни в порядке важности. */
val LOG_LEVELS: List<String> = listOf("debug", "info", "warning", "error", "critical")

/** Уровень из API; пустое или незнакомое значение — info (старые узлы). */
fun normalizeLevel(level: String?): String {
    return when (level?.trim()?.lowercase()) {
        "debug", "dbg" -> "debug"
        "warning", "warn" -> "warning"
        "error", "err" -> "error"
        "critical", "crit" -> "critical"
        else -> "info"
    }
}

/** Уровень так, как его подписывает клиент: «ОТЛ», «ИНФ», «ВНИМ», «ОШИБ», «КРИТ». */
fun levelMarker(level: String?): String = when (normalizeLevel(level)) {
    "debug" -> "ОТЛ"
    "warning" -> "ВНИМ"
    "error" -> "ОШИБ"
    "critical" -> "КРИТ"
    else -> "ИНФ"
}

/** Время в журнале: местное время телефона с часовым поясом, уровень и текст. */
fun entryText(e: LogEntry): String {
    val time = if (e.at > 0) Fmt.localClock(e.at) else e.time.ifBlank { "—" }
    return "$time ${levelMarker(e.level)} ${e.msg}".trim()
}

class LogsAdapter : RecyclerView.Adapter<LogsAdapter.VH>() {
    private var items: List<LogEntry> = emptyList()

    fun submit(items: List<LogEntry>) {
        this.items = items
        notifyDataSetChanged()
    }

    fun keyAt(position: Int): String {
        val e = items.getOrNull(position) ?: return ""
        return "${e.at}|${e.time}|${e.level}|${e.msg}"
    }

    fun indexOfKey(key: String): Int {
        if (key.isBlank()) return -1
        return items.indexOfFirst { "${it.at}|${it.time}|${it.level}|${it.msg}" == key }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(ItemLogBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val e = items[position]
        val level = normalizeLevel(e.level)
        val ctx = holder.b.root.context
        holder.b.time.text = if (e.at > 0) Fmt.localClock(e.at) else e.time.ifBlank { "    " }
        holder.b.level.text = levelMarker(level)
        holder.b.level.setTextColor(Ui.color(ctx, levelColor(level)))
        holder.b.msg.text = e.msg
        holder.b.msg.setTextColor(Ui.color(ctx, levelColor(level)))
        holder.b.msg.setTypeface(null, if (level == "critical") android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
        holder.b.time.setTextIsSelectable(true)
        holder.b.level.setTextIsSelectable(true)
        holder.b.msg.setTextIsSelectable(true)
    }

    private fun levelColor(level: String): Int = when (level) {
        "debug" -> R.color.muted
        "warning" -> R.color.warn
        "error", "critical" -> R.color.bad
        else -> R.color.text
    }

    class VH(val b: ItemLogBinding) : RecyclerView.ViewHolder(b.root)
}
