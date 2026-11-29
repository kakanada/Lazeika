package ru.lazeyka.admin

import android.graphics.Typeface
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.admin.databinding.FragmentClientsBinding
import ru.lazeyka.admin.databinding.ItemClientBinding

/** Клиенты и слоты: создание, ключи, QR, добавление и удаление слотов. */
class ClientsFragment : BaseFragment(R.layout.fragment_clients) {

    private lateinit var b: FragmentClientsBinding
    private val adapter = ClientsAdapter()
    private val expanded = mutableSetOf<Long>()

    override fun onReady(view: View) {
        b = FragmentClientsBinding.bind(view)
        b.list.layoutManager = LinearLayoutManager(requireContext())
        b.list.adapter = adapter
        adapter.expandedIds = expanded
        adapter.onToggle = { c ->
            if (!expanded.add(c.id)) expanded.remove(c.id)
            adapter.notifyDataSetChanged()
        }
        adapter.onAddSlot = { c -> askAddSlots(c) }
        adapter.onDeleteSlot = { c, slot -> askDeleteSlot(c, slot) }
        adapter.onDeleteClient = { c -> askDeleteClient(c) }
        adapter.onCopyKey = { key -> Ui.copy(requireContext(), "Ключ", key) }
        adapter.onQr = { slot -> Ui.showQr(requireContext(), "Ключ ${slot.publicId}", slot.key) }
        b.createClient.setOnClickListener { showCreateDialog() }
        b.switchServer.setOnClickListener { pickServer { refresh() } }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val server = Store.activeServer()
        if (server == null) {
            b.serverLabel.text = "Сервер не выбран"
            b.status.text = getString(R.string.no_servers)
            adapter.submit(emptyList())
            return
        }
        b.serverLabel.text = server.name
        b.status.text = "Загрузка…"
        load({ Api.clients(server) }, { list ->
            b.status.text = "Клиентов: ${list.size} · обновлено ${fileTimeNow()}"
            adapter.submit(list)
        }, { e ->
            b.status.text = "Не удалось: " + Ui.errorText(e)
            adapter.submit(emptyList())
        })
    }

    private fun showCreateDialog() {
        val server = Store.activeServer()
        if (server == null) {
            Ui.toast(requireContext(), "Сначала добавьте сервер")
            return
        }
        val ctx = requireContext()
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(Ui.dp(ctx, 20), Ui.dp(ctx, 8), Ui.dp(ctx, 20), 0)
        }
        val user = Ui.field(ctx, "Логин клиента")
        val pass = Ui.field(ctx, "Пароль клиента")
        val note = Ui.field(ctx, "Заметка (необязательно)")
        val slots = Ui.field(ctx, "Сколько ключей выдать", "1")
        for (f in listOf(user, pass, note, slots)) box.addView(f.first)
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Новый клиент на «${server.name}»")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton("Создать", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val login = user.second.text?.toString()?.trim().orEmpty()
                val password = pass.second.text?.toString().orEmpty()
                if (login.isBlank()) {
                    user.first.error = "Укажите логин"
                    return@setOnClickListener
                }
                if (password.length < 4) {
                    pass.first.error = "Пароль минимум 4 символа"
                    return@setOnClickListener
                }
                val n = slots.second.text?.toString()?.toIntOrNull() ?: 1
                dialog.dismiss()
                load(
                    { Api.createClient(server, login, password, note.second.text?.toString()?.trim().orEmpty(), n) },
                    { keys ->
                        showKeys("Ключи клиента «$login»", keys)
                        refresh()
                    },
                    { e -> Ui.error(requireContext(), e) },
                )
            }
        }
        dialog.show()
    }

    private fun showKeys(title: String, keys: List<String>) {
        if (keys.isEmpty()) {
            Ui.toast(requireContext(), "Сервер не вернул ключи")
            return
        }
        val text = keys.joinToString("\n\n")
        val ctx = requireContext()
        Ui.dialogBuilder(ctx)
            .setTitle(title)
            .setMessage(text)
            .setNegativeButton(R.string.close, null)
            .setNeutralButton("Копировать все") { _, _ ->
                Ui.copy(ctx, "keys", text)
            }
            .show()
    }

    private fun askAddSlots(client: Client) {
        val server = Store.activeServer() ?: return
        val ctx = requireContext()
        val f = Ui.field(ctx, "Сколько ключей добавить", "1")
        val wrap = LinearLayout(ctx).apply {
            setPadding(Ui.dp(ctx, 20), Ui.dp(ctx, 8), Ui.dp(ctx, 20), 0)
            addView(f.first)
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Ещё ключи для «${client.username}»")
            .setView(wrap)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.add) { _, _ ->
                val n = f.second.text?.toString()?.toIntOrNull() ?: 1
                load(
                    { Api.addSlots(server, client.id, n) },
                    { keys ->
                        showKeys("Новые ключи «${client.username}»", keys)
                        refresh()
                    },
                    { e -> Ui.error(requireContext(), e) },
                )
            }
            .show()
    }

    private fun askDeleteSlot(client: Client, slot: Slot) {
        val server = Store.activeServer() ?: return
        Ui.confirm(
            requireContext(),
            "Удалить ключ?",
            "Ключ ${slot.publicId} клиента «${client.username}» перестанет работать на этом сервере.",
            "Удалить",
        ) {
            load({ Api.deleteSlot(server, slot.publicId); Unit }, { refresh() }, { e -> Ui.error(requireContext(), e) })
        }
    }

    private fun askDeleteClient(client: Client) {
        val server = Store.activeServer() ?: return
        Ui.confirm(
            requireContext(),
            "Удалить клиента?",
            "«${client.username}» и все его ключи удалятся с сервера. Доступ перестанет работать.",
            "Удалить",
        ) {
            load({ Api.deleteClient(server, client.id); Unit }, { refresh() }, { e -> Ui.error(requireContext(), e) })
        }
    }
}

class ClientsAdapter : RecyclerView.Adapter<ClientsAdapter.VH>() {
    var expandedIds: MutableSet<Long> = mutableSetOf()
    var onToggle: (Client) -> Unit = {}
    var onAddSlot: (Client) -> Unit = {}
    var onDeleteSlot: (Client, Slot) -> Unit = { _, _ -> }
    var onDeleteClient: (Client) -> Unit = {}
    var onCopyKey: (String) -> Unit = {}
    var onQr: (Slot) -> Unit = {}

    private var items: List<Client> = emptyList()

    fun submit(items: List<Client>) {
        this.items = items
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(ItemClientBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val c = items[position]
        val ctx = holder.b.root.context
        with(holder.b) {
            name.text = c.username
            note.text = if (c.note.isBlank()) "без заметки" else c.note
            note.visibility = View.VISIBLE
            state.text = c.state
            state.setTextColor(
                Ui.color(
                    ctx,
                    when (c.state) {
                        "подключено" -> R.color.ok
                        "переподключается" -> R.color.warn
                        else -> R.color.muted
                    },
                ),
            )
            val metaText = StringBuilder()
            if (c.ip.isNotBlank()) metaText.append("Адрес ").append(c.ip)
            if (c.place.isNotBlank()) {
                if (metaText.isNotEmpty()) metaText.append(" · ")
                metaText.append(c.place)
            }
            if (c.lastSeen > 0) {
                if (metaText.isNotEmpty()) metaText.append(" · ")
                metaText.append(Fmt.ago(c.lastSeen))
            }
            meta.text = metaText.toString().ifBlank { "Ещё не подключался" }
            traffic.text = "↓ ${Fmt.bytes(c.downBytes)} · ↑ ${Fmt.bytes(c.upBytes)} · ключей: ${c.slots.size}"
            toggleSlots.text = if (expandedIds.contains(c.id)) "Скрыть ключи" else "Ключи (${c.slots.size})"
            toggleSlots.setOnClickListener { onToggle(c) }
            addSlot.setOnClickListener { onAddSlot(c) }
            deleteClient.setOnClickListener { onDeleteClient(c) }

            val open = expandedIds.contains(c.id)
            slotsBox.visibility = if (open) View.VISIBLE else View.GONE
            slotsBox.removeAllViews()
            if (open) {
                if (c.slots.isEmpty()) {
                    slotsBox.addView(Ui.muted(ctx, "Ключей нет").apply { setPadding(0, Ui.dp(ctx, 6), 0, 0) })
                }
                for (slot in c.slots) slotsBox.addView(slotView(ctx, c, slot))
            }
        }
    }

    private fun slotView(ctx: android.content.Context, client: Client, slot: Slot): View {
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, Ui.dp(ctx, 8), 0, Ui.dp(ctx, 2))
        }
        box.addView(Ui.muted(ctx, "Ключ " + slot.publicId, 11f))
        val key = Ui.text(ctx, slot.key, 11f, R.color.text, mono = true)
        key.typeface = Typeface.MONOSPACE
        key.setTextIsSelectable(true)
        key.setPadding(0, Ui.dp(ctx, 2), 0, Ui.dp(ctx, 2))
        box.addView(key)
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        val copy = MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
            text = "Копировать"
            textSize = 11f
            minHeight = 0
            minimumHeight = 0
            setPadding(0, 0, 0, 0)
            setOnClickListener { onCopyKey(slot.key) }
        }
        val qr = MaterialButton(ctx, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
            text = "QR"
            textSize = 11f
            minHeight = 0
            minimumHeight = 0
            setOnClickListener { onQr(slot) }
        }
        val del = MaterialButton(ctx, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
            text = "Удалить"
            textSize = 11f
            minHeight = 0
            minimumHeight = 0
            setTextColor(Ui.color(ctx, R.color.bad))
            setOnClickListener { onDeleteSlot(client, slot) }
        }
        row.addView(copy)
        row.addView(qr)
        row.addView(del)
        box.addView(row)
        return box
    }

    class VH(val b: ItemClientBinding) : RecyclerView.ViewHolder(b.root)
}
