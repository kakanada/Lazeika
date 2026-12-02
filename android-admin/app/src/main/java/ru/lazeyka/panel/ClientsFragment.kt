package ru.lazeyka.panel

import android.graphics.Typeface
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.panel.databinding.FragmentClientsBinding
import ru.lazeyka.panel.databinding.ItemClientBinding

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
        adapter.onQr = { slot -> Ui.showQr(requireContext(), slot.title, slot.key) }
        adapter.onRenameSlot = { slot -> askRenameSlot(slot) }
        b.createClient.setOnClickListener { showCreateDialog() }
        // Сборка цепочки читает те же ключи, поэтому живёт рядом с ними, а не
        // отдельным пунктом шторки (у клиента цепочки — раздел приложения).
        b.chainBuild.setOnClickListener {
            (activity as? MainActivity)?.openScreenFrom(R.id.nav_clients, R.id.nav_config)
        }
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
        for (f in listOf(user, pass, note, slots)) box.addView(f.root)
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Новый клиент на «${server.name}»")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton("Создать", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val login = user.edit.text?.toString()?.trim().orEmpty()
                val password = pass.edit.text?.toString().orEmpty()
                if (login.isBlank()) {
                    user.error = "Укажите логин"
                    return@setOnClickListener
                }
                if (password.length < 4) {
                    pass.error = "Пароль минимум 4 символа"
                    return@setOnClickListener
                }
                val n = slots.edit.text?.toString()?.toIntOrNull() ?: 1
                dialog.dismiss()
                load(
                    { Api.createClient(server, login, password, note.edit.text?.toString()?.trim().orEmpty(), n) },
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
            addView(f.root)
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Ещё ключи для «${client.username}»")
            .setView(wrap)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.add) { _, _ ->
                val n = f.edit.text?.toString()?.toIntOrNull() ?: 1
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

    /** Имя подключения и заметка — их видит только админка. */
    private fun askRenameSlot(slot: Slot) {
        val server = Store.activeServer() ?: return
        val ctx = requireContext()
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val p = Ui.dp(ctx, 20)
            setPadding(p, Ui.dp(ctx, 8), p, 0)
        }
        if (slot.label.isNotBlank()) {
            box.addView(
                Ui.muted(ctx, "Имя пользователя: «${slot.label}». Его задаёт пользователь, из админки не меняется.")
                    .apply { setPadding(0, 0, 0, Ui.dp(ctx, 6)) },
            )
        }
        val name = Ui.field(ctx, "Имя для админки", slot.adminLabel)
        val note = Ui.field(ctx, "Заметка (видна только в админке)", slot.adminNote, multiline = true)
        box.addView(name.root)
        box.addView(note.root)
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Подключение «${slot.title}»")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.save, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val adminLabel = name.edit.text?.toString()?.trim().orEmpty()
                val adminNote = note.edit.text?.toString()?.trim().orEmpty()
                dialog.dismiss()
                load(
                    { Api.setSlotLabel(server, slot.publicId, adminLabel, adminNote); Unit },
                    {
                        if (!isAdded) return@load
                        Ui.toast(requireContext(), "Сохранено на сервере")
                        refresh()
                    },
                    { e -> Ui.error(requireContext(), e) },
                )
            }
        }
        dialog.show()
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
    var onRenameSlot: (Slot) -> Unit = {}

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
            val place = Fmt.place(c.place, c.city, c.country)
            if (place.isNotBlank()) {
                if (metaText.isNotEmpty()) metaText.append(" · ")
                metaText.append(place)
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
            setPadding(0, Ui.dp(ctx, 10), 0, Ui.dp(ctx, 6))
        }
        box.addView(Ui.text(ctx, slot.title, 14f, R.color.text).apply {
            typeface = Typeface.DEFAULT_BOLD
        })
        if (slot.label.isNotBlank() && slot.label != slot.title) {
            box.addView(Ui.muted(ctx, "У пользователя: «${slot.label}»", 12f))
        }
        if (slot.adminNote.isNotBlank()) {
            box.addView(
                Ui.text(ctx, "Заметка: ${slot.adminNote}", 12f, R.color.warn).apply {
                    setPadding(0, Ui.dp(ctx, 2), 0, 0)
                },
            )
        }
        box.addView(Ui.muted(ctx, "ID ключа: " + slot.publicId, 12f).apply { setPadding(0, Ui.dp(ctx, 2), 0, 0) })
        val key = Ui.text(ctx, slot.key, 12f, R.color.text, mono = true)
        key.typeface = Typeface.MONOSPACE
        key.setTextIsSelectable(true)
        key.setPadding(0, Ui.dp(ctx, 2), 0, Ui.dp(ctx, 2))
        box.addView(key)
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        row.addView(Ui.smallButton(ctx, "Копировать").apply { setOnClickListener { onCopyKey(slot.key) } })
        row.addView(Ui.smallButton(ctx, "QR").apply { setOnClickListener { onQr(slot) } })
        row.addView(Ui.smallButton(ctx, "Имя и заметка").apply { setOnClickListener { onRenameSlot(slot) } })
        row.addView(Ui.smallButton(ctx, "Удалить", R.color.bad).apply { setOnClickListener { onDeleteSlot(client, slot) } })
        box.addView(row)
        return box
    }

    class VH(val b: ItemClientBinding) : RecyclerView.ViewHolder(b.root)
}


