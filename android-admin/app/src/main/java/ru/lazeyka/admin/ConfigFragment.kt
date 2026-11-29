package ru.lazeyka.admin

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import ru.lazeyka.admin.databinding.FragmentConfigBinding
import ru.lazeyka.admin.databinding.ItemKeyBinding

/** Сборка цепочки из ключей слотов разных узлов. */
class ConfigFragment : BaseFragment(R.layout.fragment_config) {

    data class KeyItem(val server: Server, val client: String, val slot: Slot)

    private lateinit var b: FragmentConfigBinding
    private val adapter = ConfigAdapter()
    private val selected = LinkedHashSet<String>()

    override fun onReady(view: View) {
        b = FragmentConfigBinding.bind(view)
        b.list.layoutManager = LinearLayoutManager(requireContext())
        b.list.adapter = adapter
        b.refresh.setOnClickListener { refresh() }
        b.copyChain.setOnClickListener { copyChain() }
        b.qrChain.setOnClickListener { qrChain() }
        adapter.onCheck = { item, checked ->
            if (checked) selected.add(item.slot.key) else selected.remove(item.slot.key)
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
            adapter.submit(items, selected)
            updateStatus()
        }
    }

    private fun updateStatus() {
        b.status.text = "Выбрано ключей: ${selected.size} · по одному на звено цепочки"
    }

    private fun copyChain() {
        if (selected.isEmpty()) {
            Ui.toast(requireContext(), "Отметьте ключи хотя бы на одном сервере")
            return
        }
        Ui.copy(requireContext(), "Цепочка", selected.joinToString("\n"))
    }

    private fun qrChain() {
        if (selected.isEmpty()) {
            Ui.toast(requireContext(), "Отметьте ключи хотя бы на одном сервере")
            return
        }
        Ui.showQr(requireContext(), "Цепочка", selected.joinToString("\n"))
    }
}

class ConfigAdapter : RecyclerView.Adapter<ConfigAdapter.VH>() {
    private var items: List<ConfigFragment.KeyItem> = emptyList()
    private var selected: Set<String> = emptySet()
    var onCheck: (ConfigFragment.KeyItem, Boolean) -> Unit = { _, _ -> }

    fun submit(items: List<ConfigFragment.KeyItem>, selected: Set<String>) {
        this.items = items
        this.selected = selected
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(ItemKeyBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val item = items[position]
        val ctx = holder.b.root.context
        holder.b.title.text = "${item.server.name} · ${item.slot.title}"
        holder.b.key.text = item.slot.publicId + " · ключ"
        val cb: CheckBox = holder.b.check
        cb.setOnCheckedChangeListener(null)
        cb.isChecked = selected.contains(item.slot.key)
        cb.setOnCheckedChangeListener { _, checked -> onCheck(item, checked) }
        holder.b.root.setOnClickListener { cb.isChecked = !cb.isChecked }
    }

    class VH(val b: ItemKeyBinding) : RecyclerView.ViewHolder(b.root)
}
