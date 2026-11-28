package ru.lazeyka.app

import android.Manifest
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.drawerlayout.widget.DrawerLayout
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {
    private enum class Page { CONNECT, SERVERS, CHAINS, SETTINGS, LOGS }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var drawer: DrawerLayout
    private lateinit var pageRoot: LinearLayout
    private lateinit var heading: TextView
    private var page = Page.CONNECT
    private var drawn = -1
    private val openChains = HashSet<Int>()

    private val scanCode = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        if (!addServers(text)) askServer(text)
    }
    private val askCamera = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) openScanner() else AppState.note("Камера не разрешена, QR не прочитать.")
    }
    private val vpnAsk = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) startService(Intent(this, TunnelService::class.java))
        else AppState.note("Подключение не включено. Сеть телефона не менялась.")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        TunnelService.guardBackgroundThreads()
        AppState.load(this)
        Probe.start()
        if (!Crypto.ready) AppState.note("Проверка шифрования не прошла. Подключение отключено.")
        if (AppState.crashedBefore) AppState.note("Прошлое подключение оборвалось. Сеть телефона уже обычная.")

        drawer = DrawerLayout(this)
        val content = LinearLayout(this)
        content.orientation = LinearLayout.VERTICAL
        content.setBackgroundColor(BG)
        val bar = row()
        bar.setPadding(dp(8), dp(12), dp(12), dp(8))
        val menu = button("Меню", false)
        menu.setOnClickListener { drawer.openDrawer(Gravity.START) }
        bar.addView(menu)
        heading = label("Подключение", 20, INK, true)
        heading.setPadding(dp(8), 0, 0, 0)
        bar.addView(heading)
        content.addView(bar)
        val scroll = ScrollView(this)
        pageRoot = col()
        scroll.addView(pageRoot)
        content.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        val side = col()
        side.setBackgroundColor(CARD)
        side.layoutParams = DrawerLayout.LayoutParams(dp(260), DrawerLayout.LayoutParams.MATCH_PARENT, Gravity.START)
        side.addView(label("Лазейка", 22, ACCENT, true).apply { setPadding(0, dp(8), 0, dp(16)) })
        for (item in Page.entries) {
            val b = button(titleOf(item), false)
            b.gravity = Gravity.START or Gravity.CENTER_VERTICAL
            b.setOnClickListener {
                page = item
                drawer.closeDrawer(Gravity.START)
                drawn = -1
                show()
            }
            side.addView(b)
        }

        drawer.addView(content, DrawerLayout.LayoutParams(DrawerLayout.LayoutParams.MATCH_PARENT, DrawerLayout.LayoutParams.MATCH_PARENT))
        drawer.addView(side)
        setContentView(drawer)
        show()
        ui.post(tick)
    }

    override fun onDestroy() {
        ui.removeCallbacks(tick)
        super.onDestroy()
    }

    private val tick = object : Runnable {
        override fun run() {
            if (drawn != AppState.gen) show() else refreshLive()
            ui.postDelayed(this, 1000)
        }
    }

    private fun show() {
        drawn = AppState.gen
        heading.text = titleOf(page)
        pageRoot.removeAllViews()
        when (page) {
            Page.CONNECT -> pageConnect()
            Page.SERVERS -> pageServers()
            Page.CHAINS -> pageChains()
            Page.SETTINGS -> pageSettings()
            Page.LOGS -> pageLogs()
        }
    }

    private fun titleOf(p: Page) = when (p) {
        Page.CONNECT -> "Подключение"
        Page.SERVERS -> "Серверы"
        Page.CHAINS -> "Цепочки"
        Page.SETTINGS -> "Настройки"
        Page.LOGS -> "Логи"
    }

    private fun stateColor(state: String) = when (state) {
        "работает" -> OK
        "ошибка подключения" -> BAD
        else -> AMBER
    }

    private fun phaseColor(phase: String) = when {
        phase == "работает" -> OK
        phase.contains("ошибка") -> BAD
        else -> AMBER
    }

    private fun pageConnect() {
        val state = Engine.linkState()
        val st = label(state, 28, stateColor(state), true)
        st.tag = "conn-status"
        st.gravity = Gravity.CENTER
        st.setPadding(0, dp(48), 0, dp(12))
        pageRoot.addView(st)
        val detail = label(Engine.linkDetail(), 14, MUTED, false)
        detail.tag = "conn-detail"
        detail.gravity = Gravity.CENTER
        detail.setPadding(dp(24), 0, dp(24), dp(8))
        pageRoot.addView(detail)
        val route = label(Engine.routeLine(), 15, INK, false)
        route.tag = "conn-route"
        route.gravity = Gravity.CENTER
        route.setPadding(dp(24), 0, dp(24), dp(24))
        route.visibility = if (route.text.isBlank()) View.GONE else View.VISIBLE
        pageRoot.addView(route)
        val power = button(if (AppState.enabled) "Отключить" else "Подключить", true)
        power.tag = "conn-power"
        power.setOnClickListener { toggle() }
        val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        lp.leftMargin = dp(24); lp.rightMargin = dp(24)
        power.layoutParams = lp
        pageRoot.addView(power)
        val check = button("Проверить соединение", false)
        check.textSize = 14f
        check.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { leftMargin = dp(24); rightMargin = dp(24); topMargin = dp(10) }
        check.setOnClickListener { runChecks(check) }
        pageRoot.addView(check)
        val report = label(checkReport, 13, MUTED, false)
        report.tag = "conn-check-result"
        report.setPadding(dp(24), dp(16), dp(24), dp(8))
        pageRoot.addView(report)
    }

    private var checking = false
    private var checkReport = ""

    private fun runChecks(btn: Button) {
        if (checking) return
        if (!AppState.enabled) {
            checkReport = "Сначала нажмите «Подключить»: проверка идёт через цепочки."
            refreshLive()
            return
        }
        val chains = synchronized(AppState) { AppState.chains.toList() }.filter { it.hops.isNotEmpty() }
        if (chains.isEmpty()) {
            checkReport = "Нет ни одной цепочки со звеном."
            refreshLive()
            return
        }
        checking = true
        btn.isEnabled = false
        checkReport = "Проверяю…"
        refreshLive()
        thread(name = "check", isDaemon = true) {
            val blocks = ArrayList<String>()
            try {
                for ((i, c) in chains.withIndex()) {
                    val progress = (blocks + "Проверяю «${c.name}» (${i + 1} из ${chains.size})…").joinToString("\n\n")
                    ui.post { checkReport = progress; refreshLive() }
                    blocks.add(formatCheck(Engine.checkChain(c)))
                    val done = blocks.joinToString("\n\n")
                    ui.post { checkReport = done; refreshLive() }
                }
            } catch (e: Exception) {
                val failed = (blocks + "Проверка прервалась: ${e.javaClass.simpleName}.").joinToString("\n\n")
                ui.post { checkReport = failed; refreshLive() }
            } finally {
                ui.post {
                    checking = false
                    btn.isEnabled = true
                    refreshLive()
                }
            }
        }
    }

    private fun formatCheck(r: Engine.ChainCheck): String = buildString {
        append("«${r.name}» — ${r.state}")
        if (r.exit.isNotBlank()) append("\nвыход: ${r.exit}")
        append("\nping 8.8.8.8: ").append(if (r.ping >= 0) "${r.ping} мс" else "нет ответа")
        if (r.ip.isNotBlank()) {
            append("\nIP: ").append(r.ip)
            val place = listOf(r.country, r.region).filter { it.isNotBlank() }.joinToString(", ")
            if (place.isNotBlank()) append(" · ").append(place)
        }
        if (r.note.isNotBlank()) append("\n").append(r.note)
    }

    private fun pageServers() {
        if (AppState.servers.isEmpty()) pageRoot.addView(muted("Серверов пока нет."))
        for (s in AppState.servers.toList()) {
            val box = plainCol()
            val key = Probe.key(s)
            val top = row()
            val flag = label(Probe.flag(AppState.country[key]), 22, INK, false)
            flag.tag = "flag-$key"
            flag.setPadding(0, 0, dp(10), 0)
            top.addView(flag)
            val names = plainCol()
            names.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            names.addView(label(s.title(), 16, INK, true))
            val ping = AppState.pingMs[key]
            val line = label(serverLine(ping), 13, MUTED, false)
            line.tag = "ping-$key"
            names.addView(line)
            top.addView(names)
            box.addView(top)

            val actions = row()
            val checkOne = button("Проверить", false)
            checkOne.textSize = 12f
            checkOne.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { rightMargin = dp(6); topMargin = dp(8) }
            checkOne.setOnClickListener { Probe.check(s) }
            actions.addView(checkOne)
            val del = button("Удалить", false)
            del.textSize = 12f
            del.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
            del.setOnClickListener {
                AlertDialog.Builder(this)
                    .setTitle("Удалить сервер?")
                    .setMessage("«${s.title()}» будет удалён из списка. Цепочки, где он используется, перестанут подключаться.")
                    .setPositiveButton("Удалить") { _, _ ->
                        AppState.servers.remove(s)
                        AppState.touch()
                        AppState.save(this)
                        show()
                    }
                    .setNegativeButton("Отмена", null)
                    .show()
            }
            actions.addView(del)
            box.addView(actions)
            pageRoot.addView(card(box))
        }
        val checkAll = button("Проверить все серверы", false)
        checkAll.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(4) }
        checkAll.setOnClickListener {
            Probe.checkNow()
            AppState.note("Проверяю все серверы заново.")
        }
        pageRoot.addView(checkAll)
        val row = row()
        val paste = button("Вставить ключ", true)
        paste.setOnClickListener { pasteKey() }
        val qr = button("Сканировать QR", false)
        qr.setOnClickListener { scanKey() }
        row.addView(paste); row.addView(qr)
        pageRoot.addView(row)
    }

    private fun serverLine(ping: Int?) = when {
        ping == null -> "проверяю"
        ping < 0 -> "нет связи"
        else -> "на связи · $ping мс"
    }

    private fun pageChains() {
        if (AppState.chains.isEmpty()) pageRoot.addView(muted("Цепочек пока нет."))
        for (c in AppState.chains.toList()) pageRoot.addView(chainBlock(c))
        val newer = button("Новая цепочка", true)
        newer.setOnClickListener { AppState.addChain(); AppState.save(this); show() }
        pageRoot.addView(newer)
    }

    private fun chainBlock(c: Chain): View {
        val box = plainCol()
        val head = row()
        val open = openChains.contains(c.uid)
        head.addView(label(if (open) "▾" else "▸", 18, ACCENT, true).apply { setPadding(0, 0, dp(8), 0) })
        val name = label(c.name, 16, INK, true)
        name.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        head.addView(name)
        val phase = label(c.phase, 13, phaseColor(c.phase), false)
        phase.tag = "phase-${c.uid}"
        head.addView(phase)
        head.setOnClickListener {
            if (!openChains.add(c.uid)) openChains.remove(c.uid)
            show()
        }
        box.addView(head)
        val again = button("Переподключить", false)
        again.textSize = 12f
        again.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) }
        again.setOnClickListener { Engine.reconnect(c) }
        box.addView(again)
        if (open) box.addView(chainEditor(c))
        return card(box)
    }

    private fun chainEditor(c: Chain): View {
        val box = plainCol()
        box.addView(section("Название"))
        val name = edit(c.name, "Название")
        name.setOnFocusChangeListener { _, has ->
            if (!has) {
                val next = name.text.toString().trim()
                if (next.isNotEmpty()) c.name = next
                AppState.save(this)
            }
        }
        box.addView(name)

        box.addView(section("Что заворачивать"))
        val filters = row()
        fun filterButton(text: String, run: () -> Unit) {
            val b = button(text, false)
            b.textSize = 12f
            b.setPadding(dp(4), dp(6), dp(4), dp(6))
            val lp = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            lp.rightMargin = dp(6)
            b.layoutParams = lp
            b.setOnClickListener { run() }
            filters.addView(b)
        }
        filterButton("Приложения") { editApps(c) }
        filterButton("Домены") { editLines(c, true) }
        filterButton("IP-адреса") { editLines(c, false) }
        box.addView(filters)
        box.addView(muted(filterSummary(c)).apply { setPadding(0, dp(6), 0, 0) })
        if (slotBusy(c)) {
            box.addView(muted("Этот слот уже стоит в другой цепочке. Одновременно работает только одна — для второй нужен отдельный ключ с сайта.").apply {
                setTextColor(BAD)
                setPadding(0, dp(6), 0, 0)
            })
        }

        box.addView(section("Звенья"))
        for ((index, h) in c.hops.withIndex()) {
            val line = row()
            line.setPadding(dp(10), dp(10), dp(10), dp(10))
            line.background = round(FIELD)
            line.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
            val active = h.choices.getOrNull(h.pick)
            val sid = active?.serverId ?: h.serverId
            val slot = active?.slot ?: h.slot
            val srv = AppState.servers.firstOrNull { it.id == sid && (slot.isEmpty() || it.slot == slot) }
            val flag = if (srv == null) "" else Probe.flag(AppState.country[Probe.key(srv)])
            line.addView(label(flag.ifBlank { "•" }, 18, INK, false).apply {
                tag = "hop-flag-${c.uid}-$index"
                setPadding(0, 0, dp(10), 0)
            })
            val titleText = when {
                active != null && active.domain.isNotBlank() -> active.domain
                srv != null -> srv.title()
                h.domain.isNotBlank() -> h.domain
                else -> "сервер"
            }
            val title = label(titleText, 14, INK, false)
            title.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            line.addView(title)
            line.addView(muted("настроить ›"))
            line.setOnClickListener { editHop(c, index) }
            box.addView(line)
        }
        val addHop = button("Добавить звено", false)
        addHop.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
        addHop.setOnClickListener { addHop(c) }
        box.addView(addHop)
        val rest = check(
            "Весь остальной трафик, который не забрали цепочки выше",
            c.fallback
        ) { on -> c.fallback = on; AppState.save(this) }
        rest.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(8) }
        box.addView(rest)
        val del = button("Удалить цепочку", false)
        del.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(12) }
        del.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Удалить цепочку?")
                .setMessage("«${c.name}» будет удалена вместе с фильтрами и звеньями.")
                .setPositiveButton("Удалить") { _, _ ->
                    AppState.chains.remove(c)
                    openChains.remove(c.uid)
                    AppState.touch()
                    AppState.save(this)
                    show()
                }
                .setNegativeButton("Отмена", null)
                .show()
        }
        box.addView(del)
        return box
    }

    private fun slotBusy(c: Chain): Boolean {
        val mine = c.hops.mapNotNull { it.slot.ifBlank { null } }.toSet()
        if (mine.isEmpty()) return false
        for (other in AppState.chains) {
            if (other.uid == c.uid) continue
            for (h in other.hops) if (h.slot.isNotEmpty() && h.slot in mine) return true
        }
        return false
    }

    private fun filterSummary(c: Chain): String {
        val apps = c.apps.count { AppState.token(it).isNotEmpty() }
        val domains = c.domains.count { AppState.token(it).isNotEmpty() }
        val ips = c.ips.count { AppState.token(it).isNotEmpty() }
        return "Приложений $apps · доменов $domains · адресов $ips"
    }

    private data class AppRow(val pkg: String, val label: String, val system: Boolean, val dup: Boolean = false)

    private fun editApps(c: Chain) {
        val box = col()
        val search = edit("", "Найти приложение")
        val hide = CheckBox(this)
        hide.text = "Скрыть системные"
        hide.setTextColor(INK)
        hide.isChecked = true
        hide.buttonTintList = android.content.res.ColorStateList.valueOf(ACCENT)

        // ListView, а не сотни чекбоксов в ScrollView: тот вариант вешал
        // главный поток на несколько секунд и давал ANR.
        val list = ListView(this)
        list.layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(320))
        list.divider = null
        val empty = muted("Собираю список…")
        empty.setPadding(dp(8), dp(12), dp(8), dp(12))
        val items = ArrayList<AppRow>()
        var loaded: List<AppRow> = emptyList()

        val adapter = object : BaseAdapter() {
            override fun getCount() = items.size
            override fun getItem(position: Int): Any = items[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val row = (convertView as? CheckBox) ?: CheckBox(this@MainActivity).apply {
                    setTextColor(INK)
                    buttonTintList = android.content.res.ColorStateList.valueOf(ACCENT)
                    setPadding(dp(4), dp(8), dp(4), dp(8))
                }
                val item = items[position]
                row.setOnCheckedChangeListener(null)
                row.text = if (item.dup) "${item.label} · ${item.pkg}" else item.label
                row.isChecked = c.apps.contains(item.pkg)
                row.setOnCheckedChangeListener { _, on ->
                    if (on) { if (!c.apps.contains(item.pkg)) c.apps.add(item.pkg) }
                    else c.apps.remove(item.pkg)
                    AppState.save(this@MainActivity)
                }
                return row
            }
        }
        list.adapter = adapter
        list.emptyView = empty

        box.addView(search)
        box.addView(hide)
        box.addView(list)
        box.addView(empty)

        fun fill() {
            val q = search.text.toString().trim().lowercase()
            items.clear()
            for (row in loaded) {
                val hit = q.isEmpty() || row.label.lowercase().contains(q) || row.pkg.lowercase().contains(q)
                if (!hit) continue
                if (!c.apps.contains(row.pkg) && hide.isChecked && row.system) continue
                items.add(row)
            }
            adapter.notifyDataSetChanged()
            if (loaded.isNotEmpty() && items.isEmpty()) empty.text = "Ничего не найдено."
        }
        search.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, d: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, d: Int) { fill() }
            override fun afterTextChanged(s: android.text.Editable?) {}
        })
        hide.setOnCheckedChangeListener { _, _ -> fill() }
        fill()
        dialog("Приложения", box) { show() }
        Thread {
            val infos = try { packageManager.getInstalledApplications(0) } catch (_: Exception) { emptyList() }
            val rows = infos.map { info ->
                val label = try {
                    info.loadLabel(packageManager).toString()
                } catch (_: Exception) {
                    info.packageName
                }
                AppRow(
                    info.packageName,
                    label,
                    info.flags and ApplicationInfo.FLAG_SYSTEM != 0 &&
                        info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
                )
            }.sortedBy { it.label.lowercase() }
            val counts = rows.groupingBy { it.label }.eachCount()
            val ready = rows.map { if ((counts[it.label] ?: 0) > 1) it.copy(dup = true) else it }
            ui.post { loaded = ready; fill() }
        }.start()
    }

    private fun editLines(c: Chain, domains: Boolean) {
        val source = if (domains) c.domains else c.ips
        val edit = edit(source.joinToString("\n"), if (domains) "example.com" else "1.2.3.4")
        edit.minLines = 8
        val box = col()
        box.addView(muted("По одному значению на строку. Строка с # — заметка, она сохранится и в отбор не войдёт."))
        box.addView(edit)
        dialog(if (domains) "Домены" else "IP-адреса", box) {
            val lines = edit.text.toString().split('\n').map { it.trim() }.toMutableList()
            if (domains) c.domains = lines else c.ips = lines
            AppState.save(this)
            show()
        }
    }

    private fun editHop(c: Chain, index: Int) {
        if (index !in c.hops.indices) return
        val hop = c.hops[index]
        val pool = AppState.servers.toList()
        if (pool.isEmpty()) { AppState.note("Сначала добавьте сервер."); return }

        // Работаем с копией: «Отмена» не должна менять звено.
        val choices = hop.choices.map { it.copy() }.toMutableList()
        if (choices.isEmpty()) {
            val s0 = pool.firstOrNull()
            if (s0 != null) choices.add(Choice(s0.id, s0.host(), s0.slot))
        }
        var pick = if (hop.pick in choices.indices) hop.pick else 0
        var position = index

        fun serverOf(ch: Choice) = pool.firstOrNull { it.id == ch.serverId && (ch.slot.isEmpty() || it.slot == ch.slot) }

        val box = plainCol()
        box.addView(muted("Цепочка идёт сверху вниз: верхнее звено — вход, нижнее — выход в интернет. Если серверов несколько, клиент переключится на следующий."))

        box.addView(section("Серверы этого звена"))
        val variants = plainCol()
        box.addView(variants)
        fun paintVariants() {
            variants.removeAllViews()
            if (choices.isEmpty()) return
            if (pick !in choices.indices) pick = 0
            choices.forEachIndexed { i, ch ->
                val srv = serverOf(ch)
                val flag = if (srv == null) "" else Probe.flag(AppState.country[Probe.key(srv)])
                val line = row()
                line.setPadding(dp(10), dp(10), dp(10), dp(10))
                line.background = round(if (i == pick) CARD2 else FIELD)
                line.layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(6) }
                line.addView(label(if (i == pick) "◉" else "○", 16, if (i == pick) ACCENT else MUTED, false).apply {
                    setPadding(0, 0, dp(10), 0)
                })
                val texts = plainCol()
                texts.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                val title = listOf(flag, srv?.title() ?: ch.serverId).filter { it.isNotBlank() }.joinToString(" ")
                texts.addView(label(title, 15, INK, false))
                texts.addView(label(ch.domain.ifBlank { "домен не задан" }, 12, MUTED, false))
                line.addView(texts)
                if (i == pick) line.addView(label("сейчас", 12, OK, false))
                line.setOnClickListener { pick = i; paintVariants() }
                variants.addView(line)
            }
        }
        paintVariants()

        fun addChoice(srv: ServerInfo, domain: String) {
            if (domain.isBlank()) return
            val at = choices.indexOfFirst { it.serverId == srv.id && it.domain == domain }
            if (at >= 0) {
                pick = at
            } else {
                choices.add(Choice(srv.id, domain, srv.slot))
                pick = choices.lastIndex
            }
            paintVariants()
        }

        val variantTools = row()
        val add = button("Добавить сервер", false)
        add.textSize = 13f
        add.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(6) }
        add.setOnClickListener {
            val names = pool.map { srv ->
                listOf(Probe.flag(AppState.country[Probe.key(srv)]), srv.title())
                    .filter { it.isNotBlank() }
                    .joinToString(" ")
            }.toTypedArray()
            AlertDialog.Builder(this).setTitle("Сервер").setItems(names) { _, which ->
                val srv = pool[which]
                val domains = srv.domains.ifEmpty { listOf(srv.host()) }.filter { it.isNotBlank() }
                if (domains.size <= 1) {
                    addChoice(srv, domains.firstOrNull().orEmpty())
                } else {
                    AlertDialog.Builder(this).setTitle("Домен сервера ${srv.title()}")
                        .setItems(domains.toTypedArray()) { _, d -> addChoice(srv, domains[d]) }
                        .setNegativeButton("Отмена", null)
                        .show()
                }
            }.setNegativeButton("Отмена", null).show()
        }
        val remove = button("Убрать сервер", false)
        remove.textSize = 13f
        remove.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        remove.setOnClickListener {
            if (choices.size <= 1) {
                AppState.note("В звене должен остаться хотя бы один сервер.")
                return@setOnClickListener
            }
            choices.removeAt(pick.coerceIn(choices.indices))
            if (pick >= choices.size) pick = choices.lastIndex
            paintVariants()
        }
        variantTools.addView(add)
        variantTools.addView(remove)
        box.addView(variantTools)

        if (c.hops.size > 1) {
            box.addView(section("Порядок звеньев"))
            val order = row()
            val up = button("Выше", false)
            val down = button("Ниже", false)
            val posLabel = muted("")
            fun paintPosition() {
                posLabel.text = "Это звено ${position + 1} из ${c.hops.size}. Новый порядок применится по «ОК»."
            }
            up.textSize = 13f
            down.textSize = 13f
            up.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { rightMargin = dp(6) }
            up.setOnClickListener { if (position > 0) { position--; paintPosition() } }
            down.setOnClickListener { if (position + 1 < c.hops.size) { position++; paintPosition() } }
            paintPosition()
            order.addView(up)
            order.addView(down)
            box.addView(order)
            box.addView(posLabel)
        }

        val modes = arrayOf("Автоматически", "Включён", "Выключен")
        val modeValues = arrayOf("auto", "on", "off")
        var modeAt = modeValues.indexOf(hop.skipMode).coerceAtLeast(0)
        val modeBtn = button(modes[modeAt], false)
        modeBtn.setOnClickListener {
            AlertDialog.Builder(this).setTitle("Если сервер недоступен").setItems(modes) { _, which ->
                modeAt = which
                modeBtn.text = modes[which]
            }.show()
        }
        box.addView(section("Обход"))
        box.addView(modeBtn)
        val limits = row()
        val nCol = plainCol()
        nCol.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { rightMargin = dp(8) }
        nCol.addView(label("Подряд не больше", 13, INK, true).apply { setPadding(0, dp(8), 0, dp(4)) })
        val nEdit = edit(hop.maxN.toString(), "1")
        nEdit.inputType = InputType.TYPE_CLASS_NUMBER
        nCol.addView(nEdit)
        val mCol = plainCol()
        mCol.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        mCol.addView(label("Всего не больше", 13, INK, true).apply { setPadding(0, dp(8), 0, dp(4)) })
        val mEdit = edit(hop.maxM.toString(), "2")
        mEdit.inputType = InputType.TYPE_CLASS_NUMBER
        mCol.addView(mEdit)
        limits.addView(nCol)
        limits.addView(mCol)
        box.addView(limits)

        val scroll = ScrollView(this)
        scroll.addView(box)
        AlertDialog.Builder(this).setTitle("Звено цепочки").setView(scroll)
            .setPositiveButton("ОК") { _, _ ->
                hop.choices = choices
                hop.pick = pick
                hop.sync()
                hop.skipMode = modeValues[modeAt]
                hop.maxN = nEdit.text.toString().toIntOrNull()?.coerceIn(0, 8) ?: hop.maxN
                hop.maxM = mEdit.text.toString().toIntOrNull()?.coerceIn(0, 16) ?: hop.maxM
                if (position != index) {
                    c.hops.removeAt(index)
                    c.hops.add(position.coerceIn(0, c.hops.size), hop)
                }
                AppState.touch(); AppState.save(this); show()
            }
            .setNegativeButton("Отмена", null)
            .setNeutralButton("Убрать звено") { _, _ ->
                AlertDialog.Builder(this)
                    .setTitle("Убрать звено?")
                    .setMessage("Звено выпадет из цепочки. Серверы и настройки других звеньев не изменятся.")
                    .setPositiveButton("Убрать") { _, _ ->
                        c.hops.removeAt(index); AppState.touch(); AppState.save(this); show()
                    }
                    .setNegativeButton("Отмена", null)
                    .show()
            }
            .show()
    }

    private fun threadApps(done: (List<ApplicationInfo>) -> Unit) {
        Thread {
            val list = try {
                packageManager.getInstalledApplications(0)
            } catch (_: Exception) {
                emptyList()
            }
            done(list)
        }.start()
    }

    private fun pageSettings() {
        val bypass = check("Разрешить обход", AppState.bypass) { }
        pageRoot.addView(bypass)
        pageRoot.addView(muted("Если сервер в звене не отвечает, соединение может пойти через следующий."))
        pageRoot.addView(section("Смена сервера"))
        val sec = edit(AppState.reannounce.toString(), "60")
        sec.inputType = InputType.TYPE_CLASS_NUMBER
        pageRoot.addView(sec)
        pageRoot.addView(muted("Как часто переключаться на следующий сервер в звене, если их несколько. От 15 до 600 секунд. Объявление на узле повторяется не реже раза в минуту."))
        val save = button("Сохранить", true)
        save.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(12) }
        save.setOnClickListener {
            AppState.bypass = bypass.isChecked
            AppState.reannounce = sec.text.toString().toIntOrNull()?.coerceIn(15, 600) ?: 60
            sec.setText(AppState.reannounce.toString())
            AppState.save(this)
            AppState.note("Настройки сохранены.")
        }
        pageRoot.addView(save)
        pageRoot.addView(section("Справка"))
        pageRoot.addView(label("Лазейка", 20, INK, true))
        pageRoot.addView(label("Версия ${BuildConfig.VERSION_NAME}", 15, INK, false))
        pageRoot.addView(label("Автор Mechanic", 15, INK, false))
        pageRoot.addView(muted("Телефон соединяется с вашими серверами. Если приложение закроется, интернет телефона остаётся обычным. Часы телефона не меняются."))
    }

    private fun pageLogs() {
        val view = label(AppState.log.takeLast(40).joinToString("\n").ifBlank { "Записей пока нет." }, 13, MUTED, false)
        view.typeface = Typeface.MONOSPACE
        view.tag = "log-view"
        pageRoot.addView(view)
    }

    private fun refreshLive() {
        if (isFinishing || isDestroyed) return
        val st = pageRoot.findViewWithTag<TextView>("conn-status")
        if (st != null) {
            val state = Engine.linkState()
            st.text = state
            st.setTextColor(stateColor(state))
        }
        pageRoot.findViewWithTag<TextView>("conn-detail")?.text = Engine.linkDetail()
        pageRoot.findViewWithTag<TextView>("conn-route")?.let {
            it.text = Engine.routeLine()
            it.visibility = if (it.text.isBlank()) View.GONE else View.VISIBLE
        }
        pageRoot.findViewWithTag<TextView>("conn-check-result")?.text = checkReport
        val power = pageRoot.findViewWithTag<Button>("conn-power")
        if (power != null) power.text = if (AppState.enabled) "Отключить" else "Подключить"
        for (c in AppState.chains) {
            pageRoot.findViewWithTag<TextView>("phase-${c.uid}")?.let {
                it.text = c.phase
                it.setTextColor(phaseColor(c.phase))
            }
            for ((index, h) in c.hops.withIndex()) {
                val active = h.choices.getOrNull(h.pick)
                val sid = active?.serverId ?: h.serverId
                val slot = active?.slot ?: h.slot
                val srv = AppState.servers.firstOrNull { it.id == sid && (slot.isEmpty() || it.slot == slot) } ?: continue
                val flag = Probe.flag(AppState.country[Probe.key(srv)])
                if (flag.isNotEmpty()) pageRoot.findViewWithTag<TextView>("hop-flag-${c.uid}-$index")?.text = flag
            }
        }
        for (s in AppState.servers) {
            val key = Probe.key(s)
            pageRoot.findViewWithTag<TextView>("ping-$key")?.text = serverLine(AppState.pingMs[key])
            val flag = Probe.flag(AppState.country[key])
            if (flag.isNotEmpty()) pageRoot.findViewWithTag<TextView>("flag-$key")?.text = flag
        }
        pageRoot.findViewWithTag<TextView>("log-view")?.text = AppState.log.takeLast(40).joinToString("\n").ifBlank { "Записей пока нет." }
    }

    private fun toggle() {
        if (!Crypto.ready) return
        if (AppState.enabled) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            AppState.enabled = false
            refreshLive()
            return
        }
        if (AppState.chains.none { it.hops.isNotEmpty() }) {
            AppState.note("Сначала соберите цепочку.")
            return
        }
        for (c in AppState.chains) if (c.hops.isNotEmpty()) {
            c.ready = false
            c.phase = "ожидает инициализации"
        }
        val prep = VpnService.prepare(this)
        if (prep != null) vpnAsk.launch(prep) else startService(Intent(this, TunnelService::class.java))
    }

    private fun pasteKey() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip
        val text = clip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty().trim()
        if (text.isEmpty()) {
            AppState.note("Буфер пуст. Скопируйте ключ на сайте.")
            askServer("")
            return
        }
        if (!addServers(text)) askServer(text)
    }

    private fun scanKey() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) openScanner()
        else askCamera.launch(Manifest.permission.CAMERA)
    }

    private fun openScanner() {
        val opt = ScanOptions()
        opt.setDesiredBarcodeFormats(ScanOptions.QR_CODE)
        opt.setPrompt("Наведите на QR с сайта")
        opt.setBeepEnabled(false)
        opt.setOrientationLocked(true)
        scanCode.launch(opt)
    }

    private fun addServers(text: String): Boolean {
        val list = AppState.parseServers(text)
        if (list.isEmpty()) {
            AppState.note("В тексте нет ключа сервера.")
            return false
        }
        for (s in list) {
            val i = AppState.servers.indexOfFirst { it.id == s.id && it.slot == s.slot }
            if (i >= 0) AppState.servers[i] = s else AppState.servers.add(s)
        }
        AppState.touch(); AppState.save(this)
        AppState.note(if (list.size == 1) "Сервер добавлен." else "Серверы добавлены.")
        if (page == Page.SERVERS) show()
        return true
    }

    private fun askServer(prefill: String) {
        val edit = edit(prefill, "Ключ сервера из кабинета")
        edit.minLines = 6
        dialog("Добавить сервер", edit) { addServers(edit.text.toString()) }
    }

    private fun addHop(c: Chain) {
        val servers = AppState.servers.toList()
        if (servers.isEmpty()) {
            AppState.note("Сначала добавьте сервер.")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Звено цепочки")
            .setItems(servers.map { it.title() }.toTypedArray()) { _, which ->
                val s = servers[which]
                val hop = Hop(s.id, s.host(), s.slot)
                hop.choices.add(Choice(s.id, s.host(), s.slot))
                c.hops.add(hop)
                AppState.touch(); AppState.save(this); show()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun dialog(title: String, view: View, ok: () -> Unit): AlertDialog {
        val d = AlertDialog.Builder(this).setTitle(title).setView(view)
            .setPositiveButton("ОК") { _, _ -> ok() }
            .setNegativeButton("Отмена", null)
            .create()
        // Не отдаём фокус первому полю: иначе клавиатура открывается сразу и
        // закрывает и список, и кнопку «ОК».
        view.isFocusableInTouchMode = true
        d.setOnShowListener {
            d.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN)
            view.requestFocus()
        }
        d.show()
        return d
    }

    private fun card(inner: View): View {
        val wrap = LinearLayout(this)
        wrap.orientation = LinearLayout.VERTICAL
        wrap.setPadding(dp(12), dp(12), dp(12), dp(12))
        wrap.background = round(CARD)
        val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        lp.bottomMargin = dp(8)
        wrap.layoutParams = lp
        wrap.addView(inner)
        return wrap
    }

    private fun col(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.VERTICAL
        v.setPadding(dp(16), dp(8), dp(16), dp(28))
        return v
    }

    private fun plainCol(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.VERTICAL
        return v
    }

    private fun section(text: String): TextView =
        label(text, 14, INK, true).apply { setPadding(0, dp(14), 0, dp(4)) }

    private fun check(text: String, on: Boolean, changed: (Boolean) -> Unit): CheckBox {
        val c = CheckBox(this)
        c.text = text
        c.setTextColor(INK)
        c.isChecked = on
        c.buttonTintList = android.content.res.ColorStateList.valueOf(ACCENT)
        c.setOnCheckedChangeListener { _, v -> changed(v) }
        return c
    }

    private fun row(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.HORIZONTAL
        v.gravity = Gravity.CENTER_VERTICAL
        return v
    }

    private fun muted(s: String) = label(s, 13, MUTED, false)

    private fun label(s: String, sp: Int, color: Int, bold: Boolean): TextView {
        val t = TextView(this)
        t.text = s
        t.textSize = sp.toFloat()
        t.setTextColor(color)
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        return t
    }

    private fun edit(value: String, hint: String): EditText {
        val e = EditText(this)
        e.setText(value)
        e.hint = hint
        e.setHintTextColor(MUTED)
        e.setTextColor(INK)
        e.setBackgroundColor(FIELD)
        e.setPadding(dp(8), dp(8), dp(8), dp(8))
        return e
    }

    private fun button(text: String, primary: Boolean): Button {
        val b = Button(this)
        b.text = text
        b.isAllCaps = false
        b.setTextColor(if (primary) Color.parseColor("#24180d") else INK)
        b.background = round(if (primary) ACCENT else CARD2)
        b.stateListAnimator = null
        b.elevation = 0f
        b.minWidth = 0
        b.minimumWidth = 0
        b.setPadding(dp(12), dp(6), dp(12), dp(6))
        return b
    }

    private fun round(color: Int): GradientDrawable {
        val d = GradientDrawable()
        d.setColor(color)
        d.cornerRadius = dp(12).toFloat()
        return d
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    companion object {
        private val BG = Color.parseColor("#12151c")
        private val CARD = Color.parseColor("#1c2230")
        private val CARD2 = Color.parseColor("#2a3345")
        private val FIELD = Color.parseColor("#10141c")
        private val INK = Color.parseColor("#e8edf5")
        private val MUTED = Color.parseColor("#a9b4c4")
        private val AMBER = Color.parseColor("#e0a15a")
        private val ACCENT = Color.parseColor("#e0a15a")
        private val OK = Color.parseColor("#9ddeb6")
        private val BAD = Color.parseColor("#f0b4b0")
    }
}
