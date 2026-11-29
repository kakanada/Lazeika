package ru.lazeyka.admin

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import ru.lazeyka.admin.databinding.FragmentConnectionsBinding

/** Активные цепочки всех серверов и карта с последними IP клиентов. */
class ConnectionsFragment : BaseFragment(R.layout.fragment_connections) {

    private lateinit var b: FragmentConnectionsBinding

    private data class Snapshot(
        val server: Server,
        val dash: Dashboard?,
        val clients: List<Client>,
        val error: String?,
    )

    override fun onReady(view: View) {
        b = FragmentConnectionsBinding.bind(view)
        b.refresh.setOnClickListener { refresh() }
        b.switchServer.visibility = View.GONE
        b.serverLabel.text = "Все серверы"
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val servers = Store.servers()
        if (servers.isEmpty()) {
            b.summary.text = getString(R.string.no_servers)
            b.map.markers = emptyList()
            b.chains.removeAllViews()
            return
        }
        b.summary.text = "Загрузка…"
        val active = Store.activeId()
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
            val snaps = results.mapNotNull { it.second.getOrNull() }
            render(snaps, active)
        }
    }

    private fun render(snaps: List<Snapshot>, activeId: String?) {
        val ctx = requireContext()
        val chains = snaps.flatMap { snap -> (snap.dash?.chains ?: emptyList()).map { snap.server to it } }
        val online = snaps.count { it.dash != null }
        val down = chains.sumOf { it.second.downBps }
        val up = chains.sumOf { it.second.upBps }
        val downAll = chains.sumOf { it.second.downBytes }
        val upAll = chains.sumOf { it.second.upBytes }
        val markers = ArrayList<WorldMapView.Marker>()
        for (snap in snaps) {
            for (c in snap.clients) {
                val lat = c.lat
                val lon = c.lon
                if (lat == null || lon == null) continue
                markers.add(WorldMapView.Marker(c.username, c.place, lat, lon))
            }
        }
        b.map.markers = markers
        b.summary.text = "Серверов на связи: $online из ${snaps.size} · цепочек: ${chains.size} · ↓ ${Fmt.rate(down)} · ↑ ${Fmt.rate(up)} · всего ↓ ${Fmt.bytes(downAll)} / ↑ ${Fmt.bytes(upAll)}"
        b.chains.removeAllViews()
        if (chains.isEmpty()) {
            b.chains.addView(Ui.muted(ctx, "Активных цепочек нет. Они появятся здесь, когда клиенты подключатся."))
        }
        for ((server, chain) in chains) b.chains.addView(chainRow(server, chain, activeId))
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

    private fun chainRow(server: Server, chain: Chain, activeId: String?): View {
        val ctx = requireContext()
        val card = Ui.card(ctx)
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(Ui.dp(ctx, 12), Ui.dp(ctx, 8), Ui.dp(ctx, 12), Ui.dp(ctx, 8))
        }
        val head = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(
            Ui.text(ctx, server.name + (if (server.id == activeId) " ●" else ""), 13f, R.color.text).apply {
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            },
        )
        head.addView(Ui.text(ctx, if (chain.exit) "Выход" else "Промежуточный", 12f, if (chain.exit) R.color.ok else R.color.muted))
        box.addView(head)
        box.addView(Ui.muted(ctx, "Цепочка " + chain.id.take(12), 11.5f))
        box.addView(
            Ui.muted(
                ctx,
                "↓ ${Fmt.rate(chain.downBps)} · ↑ ${Fmt.rate(chain.upBps)} · передано ↓ ${Fmt.bytes(chain.downBytes)} / ↑ ${Fmt.bytes(chain.upBytes)}",
                11.5f,
            ),
        )
        if (chain.slot.isNotBlank()) box.addView(Ui.muted(ctx, "Ключ " + chain.slot, 11f))
        card.addView(box)
        return card
    }
}
