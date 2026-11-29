package ru.lazeyka.admin

import android.content.res.ColorStateList
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import ru.lazeyka.admin.databinding.FragmentDashboardBinding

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
        b.empty.visibility = View.GONE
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

    private fun showEmpty() {
        b.cards.removeAllViews()
        b.summary.text = "Серверов нет"
        b.summarySub.text = "Добавьте адрес и ключ доступа"
        b.empty.visibility = View.VISIBLE
        b.addServer.visibility = View.VISIBLE
        b.status.text = ""
    }

    private fun render(snaps: List<Snapshot>) {
        val online = snaps.count { it.dash != null }
        val chains = snaps.sumOf { (it.dash?.chainCount ?: 0).toLong() }
        val down = snaps.sumOf { it.dash?.downBps ?: 0L }
        val up = snaps.sumOf { it.dash?.upBps ?: 0L }
        val downAll = snaps.sumOf { it.dash?.downBytes ?: 0L }
        val upAll = snaps.sumOf { it.dash?.upBytes ?: 0L }
        b.summary.text = "На связи: $online из ${snaps.size}"
        b.summarySub.text = "Цепочек: $chains · ↓ ${Fmt.rate(down)} · ↑ ${Fmt.rate(up)} · всего ↓ ${Fmt.bytes(downAll)} / ↑ ${Fmt.bytes(upAll)}"
        b.status.text = "Обновлено " + fileTimeNow()
        b.empty.visibility = View.GONE
        b.addServer.visibility = if (snaps.isEmpty()) View.VISIBLE else View.GONE

        b.cards.removeAllViews()
        for (s in snaps) b.cards.addView(buildCard(s))
    }

    private fun buildCard(snap: Snapshot): View {
        val ctx = requireContext()
        val card = Ui.card(ctx)
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(Ui.dp(ctx, 14), Ui.dp(ctx, 12), Ui.dp(ctx, 14), Ui.dp(ctx, 12))
        }

        val head = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val name = Ui.text(ctx, snap.server.name, 16f, R.color.text).apply {
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        head.addView(name)
        val verText = when {
            snap.version != null && snap.version.current.isNotBlank() -> "Версия " + snap.version.current
            snap.dash != null && snap.dash.version.isNotBlank() -> "Версия " + snap.dash.version
            else -> "Версия —"
        }
        head.addView(Ui.text(ctx, verText, 12f, R.color.muted))
        box.addView(head)

        box.addView(Ui.muted(ctx, "Подключение: " + snap.server.host + ":" + snap.server.port, 11.5f))
        val dash = snap.dash
        if (dash != null) {
            if (dash.domains.isNotBlank()) {
                box.addView(Ui.muted(ctx, "Домен сервера: " + dash.domains, 11.5f))
            }
            if (dash.ips.isNotBlank()) {
                box.addView(Ui.muted(ctx, "Адрес для клиентов: " + dash.ips, 11.5f))
            }
        }
        if (dash == null) {
            val err = Ui.text(ctx, snap.error ?: "Нет связи", 12.5f, R.color.bad)
            err.setPadding(0, Ui.dp(ctx, 6), 0, 0)
            box.addView(err)
        } else {
            val cpu = dash.cpu.coerceIn(0.0, 100.0)
            val mem = Fmt.pct(dash.memUsedKb, dash.memTotalKb)
            val disk = Fmt.pct(dash.diskUsed, dash.diskTotal)
            box.addView(progressRow("Процессор", cpu, Fmt.pct(cpu)))
            box.addView(progressRow("Память", mem, Fmt.kb(dash.memUsedKb) + " из " + Fmt.kb(dash.memTotalKb)))
            box.addView(progressRow("Диск", disk, Fmt.bytes(dash.diskUsed) + " из " + Fmt.bytes(dash.diskTotal)))
            box.addView(
                Ui.muted(
                    ctx,
                    "Цепочек: ${dash.chainCount} · ↓ ${Fmt.rate(dash.downBps)} · ↑ ${Fmt.rate(dash.upBps)}",
                    12.5f,
                ).apply { setPadding(0, Ui.dp(ctx, 6), 0, 0) },
            )
            box.addView(Ui.muted(ctx, "Передано ↓ ${Fmt.bytes(dash.downBytes)} · ↑ ${Fmt.bytes(dash.upBytes)}", 11.5f))
            val v = snap.version
            if (v != null && v.updateAvailable) {
                val row = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, Ui.dp(ctx, 6), 0, 0)
                }
                row.addView(
                    Ui.text(ctx, "Есть новая версия ${v.source}", 12.5f, R.color.warn).apply {
                        typeface = android.graphics.Typeface.DEFAULT_BOLD
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    },
                )
                row.addView(com.google.android.material.button.MaterialButton(ctx).apply {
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

    private fun progressRow(label: String, value: Double, detail: String): View {
        val ctx = requireContext()
        val wrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, Ui.dp(ctx, 5), 0, 0)
        }
        val row = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        row.addView(Ui.text(ctx, label, 12f, R.color.muted).apply {
            layoutParams = LinearLayout.LayoutParams(Ui.dp(ctx, 40), LinearLayout.LayoutParams.WRAP_CONTENT)
        })
        row.addView(Ui.text(ctx, detail, 11.5f, R.color.muted, mono = false).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        val percent = Ui.text(ctx, Fmt.pct(value), 12f, toneColor(value)).apply {
            typeface = android.graphics.Typeface.DEFAULT_BOLD
        }
        row.addView(percent)
        wrap.addView(row)
        val bar = ProgressBar(ctx, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = value.toInt()
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, Ui.dp(ctx, 6)).apply {
                topMargin = Ui.dp(ctx, 3)
            }
            progressTintList = ColorStateList.valueOf(Ui.color(ctx, toneColor(value)))
            progressBackgroundTintList = ColorStateList.valueOf(Ui.color(ctx, R.color.line))
        }
        wrap.addView(bar)
        return wrap
    }

    private fun toneColor(value: Double): Int = when {
        value >= 88 -> R.color.bad
        value >= 65 -> R.color.warn
        else -> R.color.ok
    }
}
