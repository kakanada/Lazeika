package ru.lazeyka.panel

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import ru.lazeyka.panel.databinding.FragmentDashboardBinding

/** Период автообновления «Обзора»: раз в полсекунды. */
private const val REFRESH_MS = 500L

/** Дольше этого ответа не ждём: считается, что запрос потерялся. */
private const val STUCK_MS = 60_000L

/** Как часто перечитывать список серверов (он лежит в зашифрованных
 *  настройках, разбирать их на каждом тике незачем). */
private const val SERVERS_MS = 2000L

/**
 * Сводный дашборд по всем добавленным серверам.
 *
 * Экран обновляется часто (см. REFRESH_MS), поэтому целиком он не
 * пересобирается: карточки живут постоянно, а при новом ответе меняются только
 * те подписи и шкалы, чьё значение действительно изменилось.
 *
 * Каждый сервер опрашивается отдельно: пока его запрос в пути, новый для него
 * же не начинается, но остальные серверы продолжают обновляться. Иначе один
 * молчащий узел (у него таймаут подключения 10 с) задерживал бы весь экран.
 *
 * Таймер работает только пока экран на виду: onPause его снимает, onResume
 * запускает снова. Загрузка идёт в фоне (Bg.io), результат возвращается
 * в UI-поток (Bg.ui).
 */
class DashboardFragment : BaseFragment(R.layout.fragment_dashboard) {
    private lateinit var b: FragmentDashboardBinding
    private val handler = Handler(Looper.getMainLooper())

    /** Экран на виду: только тогда тикаем и показываем ответы. */
    private var visible = false

    /** Когда ушёл запрос к серверу (по id). Запись есть — запрос в пути. */
    private val busy = HashMap<String, Long>()

    /** Последние полученные данные по каждому серверу. */
    private val snapshots = HashMap<String, Snapshot>()

    /** Список серверов и когда его читали (Store — зашифрованные настройки). */
    private var serversCache: List<Server> = emptyList()
    private var serversAt = 0L

    /** Готовые карточки по id сервера: вид и отпечаток его структуры. */
    private val cards = HashMap<String, CachedCard>()

    private class CachedCard(val shape: String, val view: View)

    private val tick = object : Runnable {
        override fun run() {
            if (!visible) return
            fetch()
            handler.postDelayed(this, REFRESH_MS)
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
        visible = true
        // Запросы, отправленные до ухода с экрана, могли не вернуться — не
        // держим из-за них дашборд: следующий тик опросит серверы заново.
        busy.clear()
        handler.removeCallbacks(tick)
        handler.postDelayed(tick, REFRESH_MS)
    }

    override fun onPause() {
        super.onPause()
        // Ушли с экрана — ни одного запроса: таймер снят, ответы не рисуем.
        visible = false
        handler.removeCallbacks(tick)
    }

    override fun onDestroyView() {
        handler.removeCallbacks(tick)
        visible = false
        busy.clear()
        snapshots.clear()
        cards.clear()
        super.onDestroyView()
    }

    /** Кнопка «Обновить» и вызовы из MainActivity: внеочередной опрос. */
    override fun refresh() {
        // Серверы могли изменить с другого экрана — перечитываем сразу.
        serversAt = 0
        fetch()
    }

    /** Список серверов; зашифрованные настройки разбираем не чаще раза в 2 с. */
    private fun serverList(): List<Server> {
        val now = SystemClock.elapsedRealtime()
        if (now - serversAt >= SERVERS_MS) {
            serversCache = Store.servers()
            serversAt = now
        }
        return serversCache
    }

    /** Опросить серверы, у которых нет запроса в пути. */
    private fun fetch() {
        if (!isAdded || !::b.isInitialized) return
        val servers = serverList()
        if (servers.isEmpty()) {
            showEmpty()
            return
        }
        b.addServer.visibility = View.GONE

        // Сервер удалили — убираем и его карточку с данными.
        val ids = servers.map { it.id }.toHashSet()
        cards.keys.toList().filter { it !in ids }.forEach { id ->
            cards.remove(id)?.let { b.cards.removeView(it.view) }
            snapshots.remove(id)
            busy.remove(id)
        }

        val now = SystemClock.elapsedRealtime()
        for (s in servers) {
            val since = busy[s.id]
            if (since != null && now - since < STUCK_MS) continue
            busy[s.id] = now
            Bg.io {
                val snap = loadOne(s)
                Bg.ui {
                    if (busy[s.id] == now) busy.remove(s.id)
                    if (isAdded && visible) show(servers, snap)
                }
            }
        }
    }

    /** Один сервер: сводка и версия. Ошибка не мешает остальным. */
    private fun loadOne(s: Server): Snapshot = try {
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

    /** Ответ пришёл: обновляем одну карточку и общие итоги. */
    private fun show(servers: List<Server>, snap: Snapshot) {
        snapshots[snap.server.id] = snap
        updateCard(snap)
        placeCards(servers)
        renderSummary(servers)
    }

    /** Сравнить свежую карточку с показанной и перенести только изменения. */
    private fun updateCard(snap: Snapshot) {
        val fresh = buildCard(snap)
        val shape = shapeOf(fresh)
        val cached = cards[snap.server.id]
        if (cached != null && cached.shape == shape) {
            applyValues(cached.view, fresh)
            return
        }
        cached?.let { b.cards.removeView(it.view) }
        cards[snap.server.id] = CachedCard(shape, fresh)
        b.cards.addView(fresh)
    }

    /** Порядок карточек — как в списке серверов. */
    private fun placeCards(servers: List<Server>) {
        var want = 0
        for (s in servers) {
            val card = cards[s.id] ?: continue
            val at = b.cards.indexOfChild(card.view)
            if (at != want) {
                if (at >= 0) b.cards.removeViewAt(at)
                b.cards.addView(card.view, want.coerceAtMost(b.cards.childCount))
            }
            want++
        }
    }

    /**
     * Пустое состояние: одно сообщение и одна кнопка. Раньше здесь были
     * сразу три подсказки об одном и том же — заголовок «Серверов нет»,
     * подпись «Добавьте адрес и ключ доступа» и текст @string/no_servers.
     */
    private fun showEmpty() {
        cards.clear()
        snapshots.clear()
        busy.clear()
        b.cards.removeAllViews()
        setText(b.summary, "Серверов нет")
        setText(b.summarySub, "Добавьте сервер в разделе «Серверы» — адрес и ключ доступа.")
        b.addServer.visibility = View.VISIBLE
        setText(b.status, "")
    }

    private fun renderSummary(servers: List<Server>) {
        val snaps = servers.mapNotNull { snapshots[it.id] }
        val online = snaps.count { it.dash != null }
        val chains = snaps.sumOf { (it.dash?.chainCount ?: 0).toLong() }
        val downAll = snaps.sumOf { it.dash?.downBytes ?: 0L }
        val upAll = snaps.sumOf { it.dash?.upBytes ?: 0L }
        setText(b.summary, "На связи: $online из ${servers.size}")
        // В шапке — только общие итоги. Скорости и трафик по каждому серверу
        // уже есть в его карточке, второй раз их не повторяем.
        setText(b.summarySub, "Цепочек: $chains · всего передано ↓ ${Fmt.bytes(downAll)} / ↑ ${Fmt.bytes(upAll)}")
        setText(b.status, "Обновлено " + fileTimeNow())
        b.addServer.visibility = if (servers.isEmpty()) View.VISIBLE else View.GONE
    }

    /** Меняем текст, только если он действительно другой: лишних перерисовок нет. */
    private fun setText(v: TextView, text: CharSequence) {
        if (v.text?.toString() == text.toString()) return
        v.text = text
    }

    /**
     * Отпечаток структуры карточки: классы узлов и число детей. Если он
     * совпал с показанной карточкой, деревья одинаковы по форме и значения
     * можно переносить по позициям; если нет (появилась новая строка, шкала
     * или кнопка обновления) — карточку собираем заново.
     */
    private fun shapeOf(v: View): String {
        val sb = StringBuilder()
        appendShape(v, sb)
        return sb.toString()
    }

    private fun appendShape(v: View, sb: StringBuilder) {
        sb.append(v.javaClass.simpleName).append(':')
        if (v is ViewGroup) {
            sb.append(v.childCount).append('(')
            for (i in 0 until v.childCount) appendShape(v.getChildAt(i), sb)
            sb.append(')')
        } else {
            sb.append(';')
        }
    }

    /** Перенести значения из свежей карточки в показанную. */
    private fun applyValues(shown: View, fresh: View) {
        if (shown is ProgressBar && fresh is ProgressBar) {
            if (shown.progress != fresh.progress) shown.progress = fresh.progress
            val tint = fresh.progressTintList
            if (shown.progressTintList != tint) shown.progressTintList = tint
        } else if (shown is TextView && fresh is TextView) {
            val text = fresh.text ?: ""
            if (shown.text?.toString() != text.toString()) shown.text = text
        }
        if (shown is ViewGroup && fresh is ViewGroup && shown.childCount == fresh.childCount) {
            for (i in 0 until shown.childCount) applyValues(shown.getChildAt(i), fresh.getChildAt(i))
        }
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
                        (activity as? MainActivity)?.openScreenFrom(R.id.nav_dashboard, R.id.nav_update)
                    }
                })
                box.addView(row)
            }
        }
        card.addView(box)
        return card
    }
}
