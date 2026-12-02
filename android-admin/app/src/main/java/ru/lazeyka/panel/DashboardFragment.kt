package ru.lazeyka.panel

import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import ru.lazeyka.panel.databinding.FragmentDashboardBinding

/** Сводный дашборд по всем добавленным серверам. */
class DashboardFragment : BaseFragment(R.layout.fragment_dashboard) {
    private lateinit var b: FragmentDashboardBinding
    private val handler = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 6000)
        }
    }

    private data class Snapshot(
        val server: Server,
        val dash: Dashboard?,
        val version: VersionInfo?,
        val error: String?,
    )

    override fun onReady(view: View) {
        b = FragmentDashboardBinding.bind(view)
        b.refresh.setOnClickListener { refresh() }
        b.addServer.setOnClickListener { (activity as? MainActivity)?.openScreen(R.id.nav_servers) }
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(tick)
        handler.postDelayed(tick, 6000)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(tick)
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val servers = Store.servers()
        if (servers.isEmpty()) {
            showEmpty()
            return
        }
        b.addServer.visibility = View.GONE
        mapServers(servers, { s ->
            try {
                val d = Api.dashboard(s)
                val v = try {
                    Api.version(s)
                } catch (_: Throwable) {
                    null
                }
                Snapshot(s, d, v, null)
            } catch (e: Throwable) {
                Snapshot(s, null, null, Ui.errorText(e))
            }
        }) { results ->
            if (!isAdded) return@mapServers
            render(results.mapNotNull { it.second.getOrNull() })
        }
    }

    /**
     * Пустое состояние: одно сообщение и одна кнопка. Раньше здесь были
     * сразу три подсказки об одном и том же — заголовок «Серверов нет»,
     * подпись «Добавьте адрес и ключ доступа» и текст @string/no_servers.
     */
    private fun showEmpty() {
        b.cards.removeAllViews()
        b.summary.text = "Серверов нет"
        b.summarySub.text = "Добавьте сервер в разделе «Серверы» — адрес и ключ доступа."
        b.addServer.visibility = View.VISIBLE
        b.status.text = ""
    }

    private fun render(snaps: List<Snapshot>) {
        val online = snaps.count { it.dash != null }
        val chains = snaps.sumOf { (it.dash?.chainCount ?: 0).toLong() }
        val downAll = snaps.sumOf { it.dash?.downBytes ?: 0L }
        val upAll = snaps.sumOf { it.dash?.upBytes ?: 0L }
        b.summary.text = "На связи: $online из ${snaps.size}"
        // В шапке — только общие итоги. Скорости и трафик по каждому серверу
        // уже есть в его карточке, второй раз их не повторяем.
        b.summarySub.text = "Цепочек: $chains · всего передано ↓ ${Fmt.bytes(downAll)} / ↑ ${Fmt.bytes(upAll)}"
        b.status.text = "Обновлено " + fileTimeNow()
        b.addServer.visibility = if (snaps.isEmpty()) View.VISIBLE else View.GONE

        b.cards.removeAllViews()
        for (s in snaps) b.cards.addView(buildCard(s))
    }

    private fun buildCard(snap: Snapshot): View {
        val ctx = requireContext()
        val card = Ui.card(ctx)
        val box = Ui.cardBox(ctx)

        val head = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(Ui.text(ctx, snap.server.name, 16f, R.color.text).apply {
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        val verText = when {
            snap.dash != null && snap.dash.version.isNotBlank() -> "Версия " + snap.dash.version
            snap.version != null && snap.version.current.isNotBlank() -> "Версия " + snap.version.current
            else -> ""
        }
        if (verText.isNotBlank()) {
            head.addView(Ui.text(ctx, verText, 12f, R.color.muted).apply {
                setPadding(Ui.dp(ctx, 8), 0, 0, 0)
            })
        }
        box.addView(head)

        box.addView(Ui.muted(ctx, "Подключение: " + snap.server.host + ":" + snap.server.port, 12f))
        val dash = snap.dash
        if (dash == null) {
            val err = Ui.text(ctx, snap.error ?: "Нет связи", 12.5f, R.color.bad)
            err.setPadding(0, Ui.dp(ctx, 6), 0, 0)
            box.addView(err)
        } else {
            if (dash.uptimeSeconds > 0) {
                box.addView(Ui.kv(ctx, "Аптайм", Fmt.uptime(dash.uptimeSeconds)))
            }
            val system = ServerDetails.osLine(dash)
            if (system.isNotBlank()) box.addView(Ui.kv(ctx, "Система", system))
            ServerDetails.fillResources(ctx, box, dash)
            box.addView(
                Ui.muted(
                    ctx,
                    "Цепочек: ${dash.chainCount} · ↓ ${Fmt.rate(dash.downBps)} · ↑ ${Fmt.rate(dash.upBps)}",
                    12.5f,
                ).apply { setPadding(0, Ui.dp(ctx, 8), 0, 0) },
            )
            box.addView(Ui.muted(ctx, "Передано ↓ ${Fmt.bytes(dash.downBytes)} · ↑ ${Fmt.bytes(dash.upBytes)}", 12f))
            ServerDetails.fillNetwork(ctx, box, dash)
            val v = snap.version
            if (v != null && v.updateAvailable) {
                val row = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, Ui.dp(ctx, 8), 0, 0)
                }
                row.addView(
                    Ui.text(ctx, "Есть новая версия ${v.source}", 12.5f, R.color.warn).apply {
                        typeface = android.graphics.Typeface.DEFAULT_BOLD
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    },
                )
                row.addView(com.google.android.material.button.MaterialButton(
                    ctx,
                    null,
                    com.google.android.material.R.attr.materialButtonStyle,
                ).apply {
                    text = "Обновить"
                    setOnClickListener {
                        Store.setActiveId(snap.server.id)
                        (activity as? MainActivity)?.paintSubtitle()
                        (activity as? MainActivity)?.openScreen(R.id.nav_update)
                    }
                })
                box.addView(row)
            }
        }
        card.addView(box)
        return card
    }
}
