package ru.lazeyka.admin

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import ru.lazeyka.admin.databinding.FragmentConfigBinding
import ru.lazeyka.admin.databinding.ItemKeyBinding

/**
 * «Собрать цепочку» — только чтение.
 *
 * Экран ничего не создаёт и ничего не пишет на сервер: он собирает ключи всех
 * серверов в один список, отмечает выбранные по порядку (1, 2, 3…) и отдаёт
 * текст в буфер обмена или QR. Порядок отметки — это порядок звеньев.
 *
 * Это не то же самое, что «Клиенты»: там доступы на одном выбранном сервере
 * (создание клиента, выдача и отзыв его ключей), а здесь только сборка уже
 * выданных ключей с разных серверов.
 */
class ConfigFragment : BaseFragment(R.layout.fragment_config) {

    data class KeyItem(val server: Server, val client: String, val slot: Slot)

    /** Отмеченный ключ: его место в цепочке и откуда он взят. */
    data class Picked(val number: Int, val server: String, val title: String)

    private lateinit var b: FragmentConfigBinding
    private val adapter = ConfigAdapter()
    private val selected = LinkedHashSet<String>()

    override fun onReady(view: View) {
        b = FragmentConfigBinding.bind(view)
        b.list.layoutManager = LinearLayoutManager(requireContext())
        b.list.adapter = adapter
        b.copyChain.setOnClickListener { copyChain() }
        b.qrChain.setOnClickListener { qrChain() }
        adapter.onCheck = { item, checked ->
            if (checked) {
                selected.add(item.slot.key)
            } else {
                selected.remove(item.slot.key)
            }
            adapter.submit(adapter.items(), selected)
            updateStatus()
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val servers = Store.servers()
        if (servers.isEmpty()) {
            b.status.text = getString(R.string.no_servers)
            adapter.submit(emptyList(), selected)
            return
        }
        b.status.text = "Загрузка ключей…"
        mapServers(servers, { s ->
            val items = ArrayList<KeyItem>()
            val clients = Api.clients(s)
            for (c in clients) {
                for (slot in c.slots) items.add(KeyItem(s, c.username, slot))
            }
            items
        }) { results ->
            if (!isAdded) return@mapServers
            val items = ArrayList<KeyItem>()
            for ((_, r) in results) r.getOrNull()?.let { items.addAll(it) }
            // Отметки от прошлой загрузки, которых больше нет, убираем, чтобы
            // порядок в цепочке не путался.
            selected.retainAll(items.map { it.slot.key }.toSet())
            adapter.submit(items, selected)
            updateStatus()
        }
    }

    /**
     * Сводка под списком: сколько ключей отмечено и в каком они порядке, плюс
     * предупреждение, если отмечено два ключа с одного сервера — такая
     * цепочка пройдёт один и тот же сервер дважды и обычно собрана по ошибке.
     */
    private fun updateStatus() {
        val ctx = context ?: return
        if (selected.isEmpty()) {
            b.status.text = "Ничего не отмечено. Порядок отметки станет порядком цепочки."
            b.status.setTextColor(Ui.color(ctx, R.color.muted))
            return
        }
        val picked = adapter.picked(selected)
        val duplicate = adapter.firstDuplicateServer(selected)
        val text = StringBuilder("Выбрано ключей: ${selected.size}")
        if (picked.isNotEmpty()) {
            text.append(" · порядок: ")
            text.append(picked.joinToString(" → ") { "${it.number}. ${it.server}" })
        }
        if (duplicate != null) {
            text.append("\nДва ключа с сервера «$duplicate»: для цепочки обычно нужен один ключ с каждого сервера.")
            b.status.setTextColor(Ui.color(ctx, R.color.warn))
        } else {
            b.status.setTextColor(Ui.color(ctx, R.color.muted))
        }
        b.status.text = text.toString()
    }

    private fun copyChain() {
        if (selected.isEmpty()) {
            Ui.toast(requireContext(), "Отметьте ключи хотя бы на одном сервере")
            return
        }
        Ui.copy(requireContext(), "Ключи для цепочки", selected.joinToString("\n"))
    }

    private fun qrChain() {
        if (selected.isEmpty()) {
            Ui.toast(requireContext(), "Отметьте ключи хотя бы на одном сервере")
            return
        }
        Ui.showQr(requireContext(), "Ключи для цепочки", selected.joinToString("\n"))
    }
}

class ConfigAdapter : RecyclerView.Adapter<ConfigAdapter.VH>() {
    private var items: List<ConfigFragment.KeyItem> = emptyList()

    /** Порядок отметки: позиция ключа в наборе — его номер в цепочке. */
    private var selected: Set<String> = emptySet()
    var onCheck: (ConfigFragment.KeyItem, Boolean) -> Unit = { _, _ -> }

    fun items(): List<ConfigFragment.KeyItem> = items

    fun submit(items: List<ConfigFragment.KeyItem>, selected: Set<String>) {
        this.items = items
        this.selected = selected
        notifyDataSetChanged()
    }

    /** Отмеченные ключи по порядку: номер, сервер и подпись ключа. */
    fun picked(selected: Set<String>): List<ConfigFragment.Picked> {
        val result = ArrayList<ConfigFragment.Picked>()
        for (key in selected) {
            val item = items.firstOrNull { it.slot.key == key } ?: continue
            result.add(ConfigFragment.Picked(result.size + 1, item.server.name, item.slot.title))
        }
        return result
    }

    /** Номер ключа в цепочке (1, 2, 3…) или null, если ключ не отмечен. */
    fun numberOf(key: String): Int? {
        var n = 0
        for (k in selected) {
            if (items.none { it.slot.key == k }) continue
            n++
            if (k == key) return n
        }
        return null
    }

    /** Первый сервер, с которого отмечено больше одного ключа, или null. */
    fun firstDuplicateServer(selected: Set<String>): String? {
        val counts = LinkedHashMap<String, Int>()
        for (key in selected) {
            val item = items.firstOrNull { it.slot.key == key } ?: continue
            counts[item.server.name] = (counts[item.server.name] ?: 0) + 1
        }
        return counts.entries.firstOrNull { it.value > 1 }?.key
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(ItemKeyBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val item = items[position]
        holder.b.title.text = "${item.server.name} · ${item.slot.title}"
        holder.b.key.text = item.slot.publicId + " · ключ"
        val cb: CheckBox = holder.b.check
        val checked = selected.contains(item.slot.key)
        holder.b.number.text = numberOf(item.slot.key)?.toString().orEmpty()
        cb.setOnCheckedChangeListener(null)
        cb.isChecked = checked
        cb.setOnCheckedChangeListener { _, now -> onCheck(item, now) }
        holder.b.root.setOnClickListener { cb.isChecked = !cb.isChecked }
    }

    class VH(val b: ItemKeyBinding) : RecyclerView.ViewHolder(b.root)
}
