package ru.lazeyka.admin

import android.content.Context
import android.widget.LinearLayout

/**
 * Подробные данные сервера для карточек «Обзор» и «Серверы». Поля сервера
 * 0.5.6 (swap, аптайм, ОС, все адреса, домены) на старых узлах отсутствуют —
 * тогда соответствующие строки просто не показываются.
 */
object ServerDetails {

    /** Есть ли у узла расширенные данные (0.5.6+). */
    fun extended(d: Dashboard): Boolean = d.hasExtended

    /** «Версия 0.5.6 · аптайм 6 д 4 ч»; versionFallback — из /settings. */
    fun versionLine(d: Dashboard, versionFallback: String = ""): String {
        val parts = ArrayList<String>()
        val v = d.version.ifBlank { versionFallback }
        if (v.isNotBlank()) parts.add("Версия $v")
        if (d.uptimeSeconds > 0) parts.add("аптайм " + Fmt.uptime(d.uptimeSeconds))
        return parts.joinToString(" · ")
    }

    /** Только ОС — для карточки обзора, где процессор показан отдельной шкалой. */
    fun osLine(d: Dashboard): String = d.os

    /** «Linux · ядер: 4 · нагрузка 0.12 0.10 0.08», если сервер прислал. */
    fun systemLine(d: Dashboard): String {
        val parts = ArrayList<String>()
        if (d.os.isNotBlank()) parts.add(d.os)
        if (d.cpuCores > 0) parts.add("ядер: ${d.cpuCores}")
        if (d.loadAvg.isNotBlank()) parts.add("нагрузка ${d.loadAvg}")
        return parts.joinToString(" · ")
    }

    fun ips(d: Dashboard): List<String> =
        d.ipsList.ifEmpty { listOf(d.ips).flatMap { split(it) } }

    fun domains(d: Dashboard): List<String> =
        d.domainsList.ifEmpty { listOf(d.domains).flatMap { split(it) } }

    private fun split(raw: String): List<String> =
        raw.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }

    /** Адреса и домены узла — в две строки с подписями. */
    fun fillNetwork(ctx: Context, box: LinearLayout, d: Dashboard) {
        val ips = ips(d)
        val domains = domains(d)
        if (ips.isNotEmpty()) box.addView(Ui.kv(ctx, "Все адреса сервера", ips.joinToString(", ")))
        if (domains.isNotEmpty()) box.addView(Ui.kv(ctx, "Домены", domains.joinToString(", ")))
        if (d.connectIp.isNotBlank() && !ips.contains(d.connectIp)) {
            box.addView(Ui.kv(ctx, "Адрес для клиентов", d.connectIp))
        }
    }

    /** Процессор, память, диск и swap — только те, что сервер реально прислал. */
    fun fillResources(ctx: Context, box: LinearLayout, d: Dashboard) {
        box.addView(
            Ui.meter(
                ctx,
                "Процессор",
                d.cpu,
                loadDetail(d),
            ),
        )
        if (d.memTotalKb > 0) {
            box.addView(
                Ui.meter(
                    ctx,
                    "Память",
                    Fmt.pct(d.memUsedKb, d.memTotalKb),
                    "${Fmt.kb(d.memUsedKb)} из ${Fmt.kb(d.memTotalKb)}",
                ),
            )
        }
        if (d.diskTotal > 0) {
            box.addView(
                Ui.meter(
                    ctx,
                    "Диск",
                    Fmt.pct(d.diskUsed, d.diskTotal),
                    "${Fmt.bytes(d.diskUsed)} из ${Fmt.bytes(d.diskTotal)}",
                ),
            )
        }
        if (d.swapTotalKb > 0) {
            box.addView(
                Ui.meter(
                    ctx,
                    "Swap",
                    Fmt.pct(d.swapUsedKb, d.swapTotalKb),
                    "${Fmt.kb(d.swapUsedKb)} из ${Fmt.kb(d.swapTotalKb)}",
                ),
            )
        } else if (extended(d)) {
            box.addView(Ui.muted(ctx, "Swap не используется", 12f).apply {
                setPadding(0, Ui.dp(ctx, 8), 0, 0)
            })
        }
    }

    private fun loadDetail(d: Dashboard): String {
        val parts = ArrayList<String>()
        if (d.loadAvg.isNotBlank()) parts.add("нагрузка ${d.loadAvg}")
        if (d.cpuCores > 0) parts.add("ядер: ${d.cpuCores}")
        return parts.joinToString(" · ")
    }

    /** Компактный блок для экрана «Серверы»: система, swap, сеть. */
    fun fillServerCard(ctx: Context, box: LinearLayout, d: Dashboard) {
        if (extended(d)) {
            val system = systemLine(d)
            if (system.isNotBlank()) box.addView(Ui.kv(ctx, "Система", system))
            if (d.swapTotalKb > 0) {
                box.addView(
                    Ui.meter(
                        ctx,
                        "Swap",
                        Fmt.pct(d.swapUsedKb, d.swapTotalKb),
                        "${Fmt.kb(d.swapUsedKb)} из ${Fmt.kb(d.swapTotalKb)}",
                    ),
                )
            }
        }
        fillNetwork(ctx, box, d)
    }
}
