package ru.lazeyka.admin

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.admin.databinding.FragmentConnectionsBinding

/**
 * Активные подключения всех серверов: общая карта и строки подключений.
 * С сервера 0.5.6 у цепочки есть имя от пользователя (label), админское имя
 * (admin_label), заметка (admin_note) и гео по последнему IP клиента.
 * Нажатие на строку приближает карту к точке этого подключения.
 */
class ConnectionsFragment : BaseFragment(R.layout.fragment_connections) {

    private data class Snapshot(
        val server: Server,
        val dash: Dashboard?,
        val clients: List<Client>,
        val error: String?,
    )

    private data class Entry(
        val server: Server,
        val chain: Chain,
        val markerIndex: Int,
        val title: String,
        val client: String,
        val slotLabel: String,
        val adminLabel: String,
        val adminNote: String,
    ) {
        val key: String get() = server.id + "|" + chain.id
    }

    private lateinit var b: FragmentConnectionsBinding
    private var snaps: List<Snapshot> = emptyList()
    private var entries: List<Entry> = emptyList()
    private var markers: List<WorldMapView.Marker> = emptyList()
    private var selectedKey: String? = null

    override fun onReady(view: View) {
        b = FragmentConnectionsBinding.bind(view)
        b.zoomIn.setOnClickListener { b.map.zoomIn() }
        b.zoomOut.setOnClickListener { b.map.zoomOut() }
        b.zoomReset.setOnClickListener {
            selectedKey = null
            renderChains()
            b.map.reset()
        }
        b.map.onMarkerTap = { index ->
            val entry = entries.firstOrNull { it.markerIndex == index } ?: entries.getOrNull(index)
            if (entry != null) {
                selectedKey = entry.key
                b.map.focus(entry.markerIndex)
                renderChains()
            }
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
            snaps = emptyList()
            entries = emptyList()
            markers = emptyList()
            b.summary.text = getString(R.string.no_servers)
            b.map.markers = emptyList()
            b.chains.removeAllViews()
            b.mapHint.text = "Добавьте сервер, чтобы увидеть подключения на карте."
            return
        }
        b.summary.text = "Загрузка…"
        mapServers(servers, { s ->
            try {
                val d = Api.dashboard(s)
                val cl = try {
                    Api.clients(s)
                } catch (_: Throwable) {
                    emptyList()
                }
                Snapshot(s, d, cl, null)
            } catch (e: Throwable) {
                Snapshot(s, null, emptyList(), Ui.errorText(e))
            }
        }) { results ->
            if (!isAdded) return@mapServers
            snaps = results.mapNotNull { it.second.getOrNull() }
            buildMarkers()
            renderSummary()
            if (selectedKey != null && entries.none { it.key == selectedKey }) {
                selectedKey = null
                b.map.clearMapFocus()
            }
            renderChains()
        }
    }

    /** Точки: по гео цепочки (0.5.6), иначе — по гео клиента со старого узла. */
    private fun buildMarkers() {
        val list = ArrayList<WorldMapView.Marker>()
        val out = ArrayList<Entry>()
        // Подключения одного клиента сходятся в одну точку: складываем их
        // в группы, чтобы подписи не накладывались друг на друга.
        val groups = LinkedHashMap<Pair<Double, Double>, Int>()
        val counts = ArrayList<Int>()
        for (snap in snaps) {
            val chains = snap.dash?.chains ?: emptyList()
            for (chain in chains) {
                // Имя клиента и его имя подключения: на 0.5.6 поля есть в цепочке,
                // на старом узле ищем по ключу (slot) в списке клиентов.
                val client = snap.clients.firstOrNull { c ->
                    c.slots.any { it.publicId == chain.slot } || c.username == chain.client
                }
                val clientName = chain.client.ifBlank { client?.username.orEmpty() }
                val slot = client?.slots?.firstOrNull { it.publicId == chain.slot }
                // admin_note есть и в слоте клиента, и в цепочке (0.5.6):
                // берём то, что сервер уже успел прислать.
                val slotLabel = chain.label.ifBlank { slot?.label.orEmpty() }
                val adminLabel = chain.adminLabel.ifBlank { slot?.adminLabel.orEmpty() }
                val adminNote = chain.adminNote.ifBlank { slot?.adminNote.orEmpty() }
                val title = when {
                    adminLabel.isNotBlank() -> adminLabel
                    slotLabel.isNotBlank() -> slotLabel
                    chain.name.isNotBlank() -> chain.name
                    clientName.isNotBlank() -> clientName
                    else -> "Подключение"
                }
                val lat = chain.lat ?: client?.lat
                val lon = chain.lon ?: client?.lon
                var markerIndex = -1
                if (lat != null && lon != null) {
                    val key = Pair(
                        Math.round(lat * 10.0) / 10.0,
                        Math.round(lon * 10.0) / 10.0,
                    )
                    val known = groups[key]
                    if (known != null) {
                        markerIndex = known
                        counts[known] = counts[known] + 1
                        val prev = list[known]
                        if (prev.title == "Подключение" && title != "Подключение") {
                            list[known] = prev.copy(title = title)
                        }
                    } else {
                        list.add(
                            WorldMapView.Marker(
                                title = title,
                                place = Fmt.place(
                                    chain.place.ifBlank { client?.place.orEmpty() },
                                    chain.city.ifBlank { client?.city.orEmpty() },
                                    chain.country.ifBlank { client?.country.orEmpty() },
                                ),
                                lat = lat,
                                lon = lon,
                            ),
                        )
                        markerIndex = list.size - 1
                        groups[key] = markerIndex
                        counts.add(1)
                    }
                }
                out.add(
                    Entry(
                        server = snap.server,
                        chain = chain,
                        markerIndex = markerIndex,
                        title = title,
                        client = clientName,
                        slotLabel = slotLabel,
                        adminLabel = adminLabel,
                        adminNote = adminNote,
                    ),
                )
            }
        }
        // В одной точке несколько подключений — так и подпишем.
        for (i in list.indices) {
            if (counts[i] > 1) list[i] = list[i].copy(title = "${counts[i]} подключений")
        }
        markers = list
        entries = out
        b.map.markers = list
        b.mapHint.text = when {
            list.isEmpty() -> "Сервер пока не прислал геоданные по подключениям — точки появятся после обновления узлов до 0.5.6."
            else -> "Тяните и масштабируйте карту. Нажмите на подключение внизу — карта приблизится к нему."
        }
    }

    private fun renderSummary() {
        val online = snaps.count { it.dash != null }
        val chains = entries
        val down = chains.sumOf { it.chain.downBps }
        val up = chains.sumOf { it.chain.upBps }
        val downAll = chains.sumOf { it.chain.downBytes }
        val upAll = chains.sumOf { it.chain.upBytes }
        val text = StringBuilder()
        text.append("Серверов на связи: ").append(online).append(" из ").append(snaps.size)
        text.append(" · подключений: ").append(chains.size)
        if (chains.isNotEmpty()) {
            text.append("\n↓ ").append(Fmt.rate(down)).append(" · ↑ ").append(Fmt.rate(up))
            text.append(" · всего ↓ ").append(Fmt.bytes(downAll)).append(" / ↑ ").append(Fmt.bytes(upAll))
        }
        b.summary.text = text.toString()
    }

    private fun renderChains() {
        val ctx = requireContext()
        b.chains.removeAllViews()
        if (entries.isEmpty()) {
            val text = if (snaps.any { it.dash != null }) {
                "Активных подключений нет. Они появятся здесь, когда клиенты подключатся."
            } else {
                "Нет связи ни с одним сервером."
            }
            b.chains.addView(Ui.muted(ctx, text).apply { setPadding(0, Ui.dp(ctx, 8), 0, 0) })
        }
        for (entry in entries) b.chains.addView(chainCard(entry))
        for (snap in snaps) {
            if (snap.dash == null && snap.error != null) {
                b.chains.addView(
                    Ui.text(ctx, "${snap.server.name}: ${snap.error}", 12f, R.color.bad).apply {
                        setPadding(0, Ui.dp(ctx, 6), 0, 0)
                    },
                )
            }
        }
    }

    private fun chainCard(entry: Entry): View {
        val ctx = requireContext()
        val chain = entry.chain
        val selected = entry.key == selectedKey
        val card = Ui.card(ctx)
        if (selected) {
            card.strokeColor = Ui.color(ctx, R.color.brand)
            card.strokeWidth = Ui.dp(ctx, 2)
            card.setCardBackgroundColor(Ui.color(ctx, R.color.surface_var))
        }
        val box = Ui.cardBox(ctx)

        val head = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(Ui.text(ctx, entry.title, 15f, R.color.text).apply {
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        val role = when {
            chain.degraded -> "ухудшено"
            chain.exit -> "выход"
            else -> "промежуточный"
        }
        head.addView(Ui.text(ctx, role, 12f, if (chain.exit) R.color.ok else R.color.muted))
        box.addView(head)

        val sub = ArrayList<String>()
        sub.add(entry.server.name)
        if (entry.client.isNotBlank()) sub.add(entry.client)
        if (chain.profile.isNotBlank()) sub.add(chain.profile)
        box.addView(Ui.muted(ctx, sub.joinToString(" · "), 12f))

        val place = Fmt.place(chain.place, chain.city, chain.country)
        val where = ArrayList<String>()
        if (place.isNotBlank()) where.add(place)
        if (chain.ip.isNotBlank()) where.add(chain.ip)
        if (where.isNotEmpty()) box.addView(Ui.muted(ctx, where.joinToString(" · "), 12f))

        box.addView(
            Ui.muted(
                ctx,
                "↓ ${Fmt.rate(chain.downBps)} · ↑ ${Fmt.rate(chain.upBps)} · " +
                    "передано ↓ ${Fmt.bytes(chain.downBytes)} / ↑ ${Fmt.bytes(chain.upBytes)}",
                12f,
            ),
        )
        if (chain.slot.isNotBlank()) box.addView(Ui.muted(ctx, "Ключ: ${chain.slot}", 12f))
        if (entry.adminNote.isNotBlank()) {
            box.addView(
                Ui.text(ctx, "Заметка: ${entry.adminNote}", 12f, R.color.warn).apply {
                    setPadding(0, Ui.dp(ctx, 4), 0, 0)
                },
            )
        }

        val actions = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setPadding(0, Ui.dp(ctx, 8), 0, 0)
        }
        // Действия строки — обычные кнопки Lazeyka (48dp), как в клиенте,
        // а не мелкие текстовые: по ним удобно попадать пальцем.
        actions.addView(actionButton(ctx, "Имя и заметка").apply {
            setOnClickListener { askRename(entry) }
        })
        if (entry.markerIndex >= 0) {
            actions.addView(
                actionButton(ctx, "На карте").apply {
                    setOnClickListener {
                        selectedKey = entry.key
                        b.map.focus(entry.markerIndex)
                        renderChains()
                    }
                },
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { marginStart = Ui.dp(ctx, 8) },
            )
        }
        box.addView(actions)
        card.addView(box)
        card.setOnClickListener {
            selectedKey = entry.key
            if (entry.markerIndex >= 0) b.map.focus(entry.markerIndex) else b.map.clearMapFocus()
            renderChains()
            card.post { b.map.requestFocus() }
        }
        return card
    }

    /** Кнопка-действие в карточке: стиль Lazeyka (вторая кнопка, высота 48dp). */
    private fun actionButton(ctx: android.content.Context, label: String): MaterialButton =
        MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonStyle).apply {
            text = label
        }

    private fun askRename(entry: Entry) {
        val ctx = requireContext()
        val chain = entry.chain
        val server = entry.server
        if (chain.slot.isBlank()) {
            Ui.toast(ctx, "У сервера нет ключа для этого подключения — переименовать нельзя")
            return
        }
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val p = Ui.dp(ctx, 20)
            setPadding(p, Ui.dp(ctx, 8), p, 0)
        }
        val userLabel = entry.slotLabel.ifBlank { chain.label }
        box.addView(
            Ui.muted(
                ctx,
                if (userLabel.isNotBlank()) {
                    "Имя пользователя: «$userLabel». Его задаёт пользователь, админ его не меняет."
                } else {
                    "Пользователь своего имени не задал. Его имя менять нельзя — здесь только админское."
                },
            ).apply { setPadding(0, 0, 0, Ui.dp(ctx, 6)) },
        )
        val name = Ui.field(ctx, "Имя для админки", entry.adminLabel)
        val note = Ui.field(ctx, "Заметка (видна только в админке)", entry.adminNote, multiline = true)
        box.addView(name.root)
        box.addView(note.root)
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Подключение «${entry.title}»")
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
                    { Api.setSlotLabel(server, chain.slot, adminLabel, adminNote); Unit },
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

