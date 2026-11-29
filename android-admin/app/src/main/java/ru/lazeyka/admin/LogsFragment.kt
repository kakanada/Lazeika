package ru.lazeyka.admin

import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import ru.lazeyka.admin.databinding.FragmentLogsBinding
import ru.lazeyka.admin.databinding.ItemLogBinding

/** Журнал узла: последние события с поиском и копированием. */
class LogsFragment : BaseFragment(R.layout.fragment_logs) {

    private lateinit var b: FragmentLogsBinding
    private val adapter = LogsAdapter()
    private var all: List<LogEntry> = emptyList()
    private var shown: List<LogEntry> = emptyList()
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
            b.status.text = "Сервер ${server.name} · событий ${list.size} · обновлено ${fileTimeNow()}" +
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
        val filtered = if (q.isEmpty()) all else all.filter { it.msg.lowercase().contains(q) }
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
        Ui.copy(requireContext(), "Журнал", text)
    }
}

/** Время в журнале: местное время телефона с часовым поясом. */
fun entryText(e: LogEntry): String {
    val time = if (e.at > 0) Fmt.localClock(e.at) else e.time.ifBlank { "—" }
    return "$time ${e.msg}".trim()
}

class LogsAdapter : RecyclerView.Adapter<LogsAdapter.VH>() {
    private var items: List<LogEntry> = emptyList()

    fun submit(items: List<LogEntry>) {
        this.items = items
        notifyDataSetChanged()
    }

    fun keyAt(position: Int): String {
        val e = items.getOrNull(position) ?: return ""
        return "${e.at}|${e.time}|${e.msg}"
    }

    fun indexOfKey(key: String): Int {
        if (key.isBlank()) return -1
        return items.indexOfFirst { "${it.at}|${it.time}|${it.msg}" == key }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(ItemLogBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val e = items[position]
        holder.b.time.text = if (e.at > 0) Fmt.localClock(e.at) else e.time.ifBlank { "    " }
        holder.b.msg.text = e.msg
        holder.b.time.setTextIsSelectable(true)
        holder.b.msg.setTextIsSelectable(true)
        holder.b.msg.setTextColor(
            Ui.color(
                holder.b.root.context,
                if (e.msg.startsWith("Заблокирован") || e.msg.contains("ошиб", true) || e.msg.contains("failed")) R.color.warn else R.color.text,
            ),
        )
    }

    class VH(val b: ItemLogBinding) : RecyclerView.ViewHolder(b.root)
}
