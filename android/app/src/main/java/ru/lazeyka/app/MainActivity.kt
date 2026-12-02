package ru.lazeyka.app

import android.Manifest
import android.animation.ValueAnimator
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.view.WindowCompat
import androidx.drawerlayout.widget.DrawerLayout
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {
    private enum class Page { CONNECT, SERVERS, CHAINS, SETTINGS, LOGS }

    /** Скрытая диагностика достаётся и повторным intent'ом (adb ... --ez diag). */
    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra("diag", false)) Diag.run()
    }

    private val ui = Handler(Looper.getMainLooper())
    private lateinit var rootFrame: FrameLayout
    private lateinit var drawer: DrawerLayout
    private lateinit var pageRoot: LinearLayout
    private lateinit var pageScroll: ScrollView
    private lateinit var heading: TextView
    private val navButtons = ArrayList<Button>()
    private var page = Page.CONNECT
    private var drawn = -1
    private val openChains = HashSet<Int>()

    /** Тёмная ли тема прямо сейчас: считается в applyTheme() до отрисовки. */
    private var darkTheme = true

    private val scanCode = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        if (!addServers(text)) askServer(text)
    }
    private val askCamera = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) openScanner() else AppState.warn("Камера не разрешена — QR-код прочитать не удалось.")
    }
    private val vpnAsk = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) startService(Intent(this, TunnelService::class.java))
        else AppState.warn("Подключение не включено. Телефон остался в обычной сети.")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // Тему и цвета надо выбрать до super.onCreate: дальше строится весь
        // интерфейс. Выбор хранится в state.json.
        AppState.load(this)
        applyTheme()
        super.onCreate(savedInstanceState)
        // При смене темы экран пересоздаётся; возвращаем ту же страницу.
        savedInstanceState?.let { page = Page.entries.getOrElse(it.getInt("page", 0)) { Page.CONNECT } }
        TunnelService.guardBackgroundThreads()
        // Регулярного опроса серверов больше нет: задержка и страна
        // проверяются только по кнопке «Проверить» (без голых TCP-проб).
        // Скрытая диагностика скорости/задержек: adb shell am start ...
        // --ez diag true. В интерфейсе её нет.
        if (intent?.getBooleanExtra("diag", false) == true) Diag.run()
        if (!Crypto.ready) AppState.error("Проверка шифрования не прошла — подключение недоступно.")
        if (AppState.crashedBefore) AppState.warn("Прошлое подключение оборвалось. Телефон уже в обычной сети.")
        paintSystemBars()

        drawer = DrawerLayout(this)
        val content = LinearLayout(this)
        content.orientation = LinearLayout.VERTICAL
        content.setBackgroundColor(BG)

        val bar = row()
        bar.setPadding(dp(12), dp(12), dp(12), dp(4))
        val menu = button("Меню", false)
        menu.tag = "tour-menu"
        menu.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { rightMargin = dp(12) }
        menu.setOnClickListener { drawer.openDrawer(Gravity.START) }
        bar.addView(menu)
        heading = label("Подключение", 20, INK, true)
        heading.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        bar.addView(heading)
        content.addView(bar)

        val scroll = ScrollView(this)
        pageScroll = scroll
        scroll.isFillViewport = true
        scroll.isVerticalScrollBarEnabled = true
        pageRoot = col()
        scroll.addView(pageRoot)
        content.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        val side = col()
        side.setBackgroundColor(CARD)
        side.layoutParams = DrawerLayout.LayoutParams(dp(280), DrawerLayout.LayoutParams.MATCH_PARENT, Gravity.START)
        side.addView(label("Лазейка", 22, ACCENT, true).apply { setPadding(0, dp(8), 0, dp(16)) })
        for (item in Page.entries) {
            val b = button(titleOf(item), false)
            b.gravity = Gravity.START or Gravity.CENTER_VERTICAL
            b.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
            b.setOnClickListener {
                page = item
                drawer.closeDrawer(Gravity.START)
                drawn = -1
                show()
            }
            navButtons.add(b)
            side.addView(b)
        }

        drawer.addView(content, DrawerLayout.LayoutParams(DrawerLayout.LayoutParams.MATCH_PARENT, DrawerLayout.LayoutParams.MATCH_PARENT))
        drawer.addView(side)
        // Обёртка нужна обучению: подсветка и подписи ложатся поверх интерфейса.
        rootFrame = FrameLayout(this)
        rootFrame.addView(drawer, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        setContentView(rootFrame)
        show()
        ui.post(tick)
        Tile.request(this)
        // Тап по плитке в шторке, когда подключение не настроено.
        if (intent?.getStringExtra(EXTRA_ACTION) == "connect") {
            ui.post { if (!AppState.enabled) toggle() }
        }
        if (!AppState.tourDone) ui.postDelayed({ startTour() }, 700)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putInt("page", page.ordinal)
        super.onSaveInstanceState(outState)
    }

    /**
     * В режиме «Системная» тему мог сменить сам телефон (расписание, шторка).
     * Если это так — пересобираем экран под новые цвета.
     */
    override fun onResume() {
        super.onResume()
        if (AppState.theme == "system" && AppState.isDark(this) != darkTheme) recreate()
    }

    override fun onDestroy() {
        ui.removeCallbacks(tick)
        tour?.close()
        tour = null
        super.onDestroy()
    }

    private fun applyTheme() {
        darkTheme = AppState.isDark(this)
        val dark = darkTheme
        setTheme(if (dark) R.style.AppTheme else R.style.AppThemeLight)
        BG = Color.parseColor(if (dark) "#12151c" else "#eef1f6")
        CARD = Color.parseColor(if (dark) "#1c2230" else "#ffffff")
        CARD2 = Color.parseColor(if (dark) "#2a3345" else "#e2e8f1")
        FIELD = Color.parseColor(if (dark) "#10141c" else "#f7f9fc")
        STROKE = Color.parseColor(if (dark) "#2c3648" else "#cfd8e3")
        INK = Color.parseColor(if (dark) "#e8edf5" else "#17202e")
        MUTED = Color.parseColor(if (dark) "#a9b4c4" else "#5b6a7e")
        AMBER = Color.parseColor(if (dark) "#e0a15a" else "#a96416")
        ACCENT = Color.parseColor(if (dark) "#e0a15a" else "#b26a1f")
        ON_ACCENT = Color.parseColor(if (dark) "#24180d" else "#ffffff")
        OK = Color.parseColor(if (dark) "#9ddeb6" else "#1c7a4c")
        BAD = Color.parseColor(if (dark) "#f0b4b0" else "#b3261e")
    }

    private fun paintSystemBars() {
        window.statusBarColor = BG
        window.navigationBarColor = BG
        val light = !darkTheme
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility =
                if (light) View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR else 0
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = window.decorView.systemUiVisibility or
                (if (light) View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR else 0)
        }
        try {
            val c = WindowCompat.getInsetsController(window, window.decorView)
            c.isAppearanceLightStatusBars = light
            c.isAppearanceLightNavigationBars = light
        } catch (_: Exception) {
        }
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
        paintNav()
        pageRoot.removeAllViews()
        when (page) {
            Page.CONNECT -> pageConnect()
            Page.SERVERS -> pageServers()
            Page.CHAINS -> pageChains()
            Page.SETTINGS -> pageSettings()
            Page.LOGS -> pageLogs()
        }
    }

    /** Текущая страница подсвечена в боковом меню. */
    private fun paintNav() {
        Page.entries.forEachIndexed { i, p ->
            val b = navButtons.getOrNull(i) ?: return@forEachIndexed
            val active = p == page
            b.background = round(if (active) ACCENT else CARD2, if (active) 0 else STROKE)
            b.setTextColor(if (active) ON_ACCENT else INK)
        }
    }

    private fun titleOf(p: Page) = when (p) {
        Page.CONNECT -> "Подключение"
        Page.SERVERS -> "Серверы"
        Page.CHAINS -> "Цепочки"
        Page.SETTINGS -> "Настройки"
        Page.LOGS -> "Журнал"
    }

    private fun stateColor(state: String) = when (state) {
        "Подключено" -> OK
        "Ошибка подключения" -> BAD
        else -> AMBER
    }

    private fun phaseColor(phase: String) = when {
        phase == "работает" -> OK
        phase == "выключена" -> MUTED
        phase.contains("ошибка") -> BAD
        else -> AMBER
    }

    /** Понятное название состояния цепочки вместо внутреннего. */
    private fun phaseText(phase: String) = when (phase) {
        "не подключена" -> "Не подключена"
        "выключена" -> "Выключена"
        "ожидает инициализации" -> "Готовится"
        "меняет цепочку" -> "Меняет сервер"
        "ошибка подключения" -> "Ошибка подключения"
        "работает" -> "Работает"
        else -> phase.replaceFirstChar { it.uppercase() }
    }

    private fun pageConnect() {
        val state = Engine.linkState()
        val st = label(state, 28, stateColor(state), true)
        st.tag = "conn-status"
        st.gravity = Gravity.CENTER
        st.setPadding(0, dp(24), 0, dp(8))
        pageRoot.addView(st)
        val detail = label(Engine.linkDetail(), 14, MUTED, false)
        detail.tag = "conn-detail"
        detail.gravity = Gravity.CENTER
        detail.setLineSpacing(0f, 1.15f)
        detail.setPadding(dp(8), 0, dp(8), dp(8))
        pageRoot.addView(detail)
        val route = label(Engine.routeLine(), 15, INK, false)
        route.tag = "conn-route"
        route.gravity = Gravity.CENTER
        route.setPadding(dp(8), 0, dp(8), dp(20))
        route.visibility = if (route.text.isBlank()) View.GONE else View.VISIBLE
        pageRoot.addView(route)

        val power = button(if (AppState.enabled) "Отключить" else "Подключить", true)
        power.tag = "conn-power"
        power.layoutParams = fullLp(top = 8, bottom = 0)
        power.setOnClickListener { toggle() }
        pageRoot.addView(power)

        val check = button("Проверить подключение", false)
        check.tag = "tour-check"
        check.layoutParams = fullLp(top = 12, bottom = 0)
        check.setOnClickListener { runChecks(check) }
        pageRoot.addView(check)

        val report = label(checkReport, 13, MUTED, false)
        report.tag = "conn-check-result"
        report.setLineSpacing(0f, 1.15f)
        report.setPadding(0, dp(4), 0, dp(4))
        val reportCard = card(report, top = 12)
        reportCard.tag = "conn-check-card"
        reportCard.visibility = if (checkReport.isBlank()) View.GONE else View.VISIBLE
        pageRoot.addView(reportCard)
        pageRoot.addView(space(8))
    }

    private var checking = false
    private var checkReport = ""

    private fun runChecks(btn: Button) {
        if (checking) return
        if (!AppState.enabled) {
            checkReport = "Сначала нажмите «Подключить»: проверка идёт через цепочку."
            refreshLive()
            return
        }
        val chains = AppState.activeChains()
        if (chains.isEmpty()) {
            checkReport = if (AppState.chains.any { it.hops.isNotEmpty() })
                "Все цепочки выключены. Включите хотя бы одну в меню «Цепочки»."
            else "Цепочек пока нет. Добавьте цепочку и звено в меню «Цепочки»."
            refreshLive()
            return
        }
        checking = true
        btn.isEnabled = false
        checkReport = "Проверяю подключение…"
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
                val failed = (blocks + "Проверка прервалась. Попробуйте ещё раз.").joinToString("\n\n")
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
        append("«${r.name}» — ${phaseText(r.state)}")
        if (r.exit.isNotBlank()) append("\nВыход: ${r.exit}")
        append("\nЗадержка: ").append(if (r.ping >= 0) "${r.ping} мс" else "нет ответа")
        if (r.ip.isNotBlank()) {
            append("\nАдрес: ").append(r.ip)
            val place = listOf(r.country, r.region).filter { it.isNotBlank() }.joinToString(", ")
            if (place.isNotBlank()) append(" · ").append(place)
        }
        if (r.note.isNotBlank()) append("\n").append(r.note.replaceFirstChar { it.uppercase() })
    }

    private fun pageServers() {
        if (AppState.servers.isEmpty()) {
            pageRoot.addView(muted("Серверов пока нет.").apply { setPadding(0, dp(8), 0, dp(12)) })
        }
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
            // Доменное имя узла: по нему строится TLS-соединение, оно же видно
            // в кабинете на сайте.
            val domain = s.domains.filter { it.isNotBlank() }.joinToString(", ")
            if (domain.isNotBlank() && domain != s.title()) {
                names.addView(label(domain, 13, MUTED, false))
            }
            val ping = AppState.pingMs[key]
            val line = label(serverLine(ping), 13, MUTED, false)
            line.tag = "ping-$key"
            names.addView(line)
            if (s.ip.isNotBlank() && s.ip != s.host()) names.addView(label(s.ip, 12, MUTED, false))
            top.addView(names)
            box.addView(top)

            val actions = row()
            actions.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
            val checkOne = button("Пинг", false)
            checkOne.textSize = 14f
            val del = button("Удалить", false)
            del.textSize = 14f
            addWeighted(actions, checkOne, 0)
            addWeighted(actions, del, 8)
            // Результат приходит сразу после ответа, без ожидания общего опроса.
            checkOne.setOnClickListener {
                checkOne.isEnabled = false
                checkOne.text = "Пингую…"
                pageRoot.findViewWithTag<TextView>("ping-$key")?.text = "Проверяю задержку…"
                Probe.check(s) {
                    ui.post {
                        if (isFinishing || isDestroyed) return@post
                        checkOne.isEnabled = true
                        checkOne.text = "Пинг"
                        // Перерисовываем список: строка покажет мс или ошибку.
                        AppState.touch()
                    }
                }
            }
            del.setOnClickListener {
                builder()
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
            box.addView(actions)
            pageRoot.addView(card(box))
        }
        val checkAll = button("Проверить все серверы", false)
        checkAll.layoutParams = fullLp(top = 4, bottom = 0)
        checkAll.setOnClickListener {
            checkAll.isEnabled = false
            checkAll.text = "Проверяю…"
            Probe.checkNow()
            AppState.debug("Проверяю все серверы заново.")
            ui.postDelayed({
                if (isFinishing || isDestroyed) return@postDelayed
                checkAll.isEnabled = true
                checkAll.text = "Проверить все серверы"
                AppState.touch()
            }, 6000)
        }
        pageRoot.addView(checkAll)
        val keys = row()
        keys.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(12) }
        val paste = button("Вставить ключ", true)
        paste.tag = "tour-paste"
        val qr = button("Сканировать QR-код", false)
        addWeighted(keys, paste, 0)
        addWeighted(keys, qr, 8)
        paste.setOnClickListener { pasteKey() }
        qr.setOnClickListener { scanKey() }
        pageRoot.addView(keys)
        pageRoot.addView(space(8))
    }

    private fun serverLine(ping: Int?) = when {
        ping == null -> "Задержка не проверена"
        ping < 0 -> "Не отвечает"
        else -> "Отвечает · $ping мс"
    }

    private fun pageChains() {
        if (AppState.chains.isEmpty()) {
            pageRoot.addView(muted("Цепочек пока нет.").apply { setPadding(0, dp(8), 0, dp(12)) })
        }
        for (c in AppState.chains.toList()) pageRoot.addView(chainBlock(c))
        val newer = button("Новая цепочка", true)
        newer.tag = "tour-newchain"
        newer.layoutParams = fullLp(top = 4, bottom = 0)
        newer.setOnClickListener { AppState.addChain(); AppState.save(this); show() }
        pageRoot.addView(newer)
        pageRoot.addView(space(8))
    }

    private fun chainBlock(c: Chain): View {
        val box = plainCol()
        val head = row()
        val open = openChains.contains(c.uid)
        head.addView(label(if (open) "▾" else "▸", 18, ACCENT, true).apply { setPadding(0, 0, dp(8), 0) })
        val name = label(c.name, 16, INK, true)
        name.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        head.addView(name)
        val phase = label(phaseText(c.phase), 13, phaseColor(c.phase), false)
        phase.tag = "phase-${c.uid}"
        head.addView(phase)
        head.setOnClickListener {
            if (!openChains.add(c.uid)) openChains.remove(c.uid)
            show()
        }
        box.addView(head)

        // Выключенная цепочка остаётся в списке, но в подключении не участвует.
        val toggle = SwitchCompat(this)
        toggle.text = "Включена"
        toggle.setTextColor(INK)
        toggle.textSize = 14f
        toggle.isChecked = c.enabled
        toggle.tag = "chain-on-${c.uid}"
        toggle.setPadding(0, dp(8), 0, dp(4))
        toggle.setOnCheckedChangeListener { _, on ->
            if (c.enabled == on) return@setOnCheckedChangeListener
            c.enabled = on
            if (!on) {
                c.ready = false
                c.phase = "выключена"
            }
            AppState.save(this)
            AppState.touch()
            if (!on && AppState.enabled && AppState.activeChains().isEmpty()) {
                AppState.warn("Все цепочки выключены — их трафик больше не идёт через серверы.")
            }
            show()
        }
        box.addView(toggle)

        val again = button("Подключить заново", false)
        again.textSize = 14f
        again.isEnabled = c.enabled
        again.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(10) }
        again.setOnClickListener { Engine.reconnect(c) }
        box.addView(again)
        if (open) {
            box.addView(space(8))
            box.addView(chainEditor(c))
        }
        return card(box)
    }

    private fun chainEditor(c: Chain): View {
        val box = plainCol()
        box.addView(section("Название"))
        val name = edit(c.name, "Название")
        name.layoutParams = fullLp()
        name.setOnFocusChangeListener { _, has ->
            if (!has) {
                val next = name.text.toString().trim()
                if (next.isNotEmpty()) c.name = next
                AppState.save(this)
            }
        }
        box.addView(name)

        box.addView(section("Что направлять через цепочку"))
        val filters = row()
        fun filterButton(text: String, run: () -> Unit) {
            val b = button(text, false)
            b.textSize = 13f
            addWeighted(filters, b, 0)
            b.setOnClickListener { run() }
        }
        filterButton("Приложения") { editApps(c) }
        filterButton("Домены") { editLines(c, true) }
        filterButton("IP-адреса") { editLines(c, false) }
        box.addView(filters)
        box.addView(muted(filterSummary(c)).apply { setPadding(0, dp(8), 0, 0) })

        box.addView(section("Звенья"))
        for ((index, h) in c.hops.withIndex()) {
            val line = row()
            line.setPadding(dp(12), dp(12), dp(12), dp(12))
            line.background = round(FIELD, STROKE)
            line.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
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
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(2) }
        addHop.setOnClickListener { addHop(c) }
        box.addView(addHop)
        val rest = check(
            "Весь остальной трафик, который не попал в цепочки выше",
            c.fallback
        ) { on -> c.fallback = on; AppState.save(this) }
        rest.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(12) }
        box.addView(rest)
        val del = button("Удалить цепочку", false)
        del.layoutParams = fullLp(top = 16, bottom = 0)
        del.setOnClickListener {
            builder()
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

    private fun filterSummary(c: Chain): String {
        val apps = c.apps.count { AppState.token(it).isNotEmpty() }
        val domains = c.domains.count { AppState.token(it).isNotEmpty() }
        val ips = c.ips.count { AppState.token(it).isNotEmpty() }
        return "Приложения: $apps · домены: $domains · адреса: $ips"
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
        box.addView(muted("По одному значению в строке. Всё после # — заметка: она сохранится, но в фильтр не попадёт."))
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
        if (pool.isEmpty()) { AppState.warn("Сначала добавьте сервер."); return }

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
        box.addView(muted("Цепочка идёт сверху вниз: верхнее звено — вход, нижнее — выход в интернет. Если серверов несколько, приложение переключится на следующий."))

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
                line.setPadding(dp(12), dp(12), dp(12), dp(12))
                line.background = round(if (i == pick) CARD2 else FIELD, STROKE)
                line.layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(8) }
                line.addView(label(if (i == pick) "◉" else "○", 16, if (i == pick) ACCENT else MUTED, false).apply {
                    setPadding(0, 0, dp(10), 0)
                })
                val texts = plainCol()
                texts.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                val title = listOf(flag, srv?.title() ?: ch.serverId).filter { it.isNotBlank() }.joinToString(" ")
                texts.addView(label(title, 15, INK, false))
                val where = ch.domain.ifBlank { "домен не задан" } +
                    if (srv != null && srv.ip.isNotBlank() && srv.ip != srv.host()) " · ${srv.ip}" else ""
                texts.addView(label(where, 12, MUTED, false))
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
        val remove = button("Убрать сервер", false)
        remove.textSize = 13f
        addWeighted(variantTools, add, 0)
        addWeighted(variantTools, remove, 8)
        variantTools.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(2) }
        add.setOnClickListener {
            val names = pool.map { srv ->
                listOf(Probe.flag(AppState.country[Probe.key(srv)]), srv.title())
                    .filter { it.isNotBlank() }
                    .joinToString(" ")
            }.toTypedArray()
            builder().setTitle("Сервер").setItems(names) { _, which ->
                val srv = pool[which]
                val domains = srv.domains.ifEmpty { listOf(srv.host()) }.filter { it.isNotBlank() }
                if (domains.size <= 1) {
                    addChoice(srv, domains.firstOrNull().orEmpty())
                } else {
                    builder().setTitle("Домен сервера ${srv.title()}")
                        .setItems(domains.toTypedArray()) { _, d -> addChoice(srv, domains[d]) }
                        .setNegativeButton("Отмена", null)
                        .show()
                }
            }.setNegativeButton("Отмена", null).show()
        }
        remove.setOnClickListener {
            if (choices.size <= 1) {
                AppState.warn("В звене должен остаться хотя бы один сервер.")
                return@setOnClickListener
            }
            choices.removeAt(pick.coerceIn(choices.indices))
            if (pick >= choices.size) pick = choices.lastIndex
            paintVariants()
        }
        box.addView(variantTools)

        if (c.hops.size > 1) {
            box.addView(section("Порядок звеньев"))
            val order = row()
            val up = button("Выше", false)
            val down = button("Ниже", false)
            val posLabel = muted("")
            fun paintPosition() {
                posLabel.text = "Это звено ${position + 1} из ${c.hops.size}. Новый порядок применится после нажатия «ОК»."
            }
            up.textSize = 13f
            down.textSize = 13f
            addWeighted(order, up, 0)
            addWeighted(order, down, 8)
            up.setOnClickListener { if (position > 0) { position--; paintPosition() } }
            down.setOnClickListener { if (position + 1 < c.hops.size) { position++; paintPosition() } }
            paintPosition()
            box.addView(order)
            box.addView(posLabel)
        }

        val modes = arrayOf("Автоматически", "Включён", "Выключен")
        val modeValues = arrayOf("auto", "on", "off")
        var modeAt = modeValues.indexOf(hop.skipMode).coerceAtLeast(0)
        val modeBtn = button(modes[modeAt], false)
        modeBtn.setOnClickListener {
            builder().setTitle("Если сервер недоступен").setItems(modes) { _, which ->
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
        builder().setTitle("Звено цепочки").setView(scroll)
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
                builder()
                    .setTitle("Убрать звено?")
                    .setMessage("Звено будет убрано из цепочки. Серверы и настройки других звеньев не изменятся.")
                    .setPositiveButton("Убрать") { _, _ ->
                        c.hops.removeAt(index); AppState.touch(); AppState.save(this); show()
                    }
                    .setNegativeButton("Отмена", null)
                    .show()
            }
            .show()
    }

    private var updateState = ""
    private var updating = false

    private fun pageSettings() {
        // --- внешний вид, обход, смена сервера ---
        val main = plainCol()
        main.addView(section("Тема оформления"))
        val themeBtn = button(AppState.themeTitle(), false)
        themeBtn.tag = "settings-theme"
        themeBtn.layoutParams = fullLp()
        themeBtn.setOnClickListener { showThemeDialog() }
        main.addView(themeBtn)
        main.addView(
            muted("«Системная» — как на телефоне. Выбор сохраняется и применяется сразу.")
                .apply { setPadding(0, dp(6), 0, 0) },
        )

        main.addView(section("Обход"))
        val bypass = check("Переходить к следующему серверу, если этот не отвечает", AppState.bypass) { on ->
            AppState.bypass = on
            AppState.save(this)
        }
        main.addView(bypass)
        main.addView(muted("Работает, когда в звене цепочки добавлено несколько серверов."))

        main.addView(section("Смена сервера в звене"))
        val sec = edit(AppState.reannounce.toString(), "60")
        sec.inputType = InputType.TYPE_CLASS_NUMBER
        sec.layoutParams = fullLp()
        main.addView(sec)
        main.addView(
            muted(
                "Через сколько секунд переходить к следующему серверу звена, если их несколько. " +
                    "Допустимо от 15 до 600 секунд."
            )
        )
        val save = button("Сохранить", true)
        save.layoutParams = fullLp(top = 16, bottom = 0)
        save.setOnClickListener {
            AppState.reannounce = sec.text.toString().toIntOrNull()?.coerceIn(15, 600) ?: 60
            sec.setText(AppState.reannounce.toString())
            AppState.save(this)
            AppState.debug("Настройки сохранены.")
            android.widget.Toast.makeText(this, "Настройки сохранены.", android.widget.Toast.LENGTH_SHORT).show()
        }
        main.addView(save)
        pageRoot.addView(card(main))

        // --- обновление приложения ---
        val up = plainCol()
        up.addView(section("Обновление"))
        up.addView(label("Версия ${BuildConfig.VERSION_NAME} (сборка ${BuildConfig.VERSION_CODE})", 15, INK, false))
        up.addView(muted("Обновление скачивается с сервера обновлений и ставится поверх приложения. Настройки и ключи сохраняются."))
        val updateBtn = button("Обновить", true)
        updateBtn.layoutParams = fullLp(top = 12, bottom = 0)
        updateBtn.setOnClickListener { runUpdate(updateBtn) }
        up.addView(updateBtn)
        val status = label(
            updateState.ifBlank { "Нажмите «Обновить», чтобы проверить, есть ли новая версия." },
            13,
            MUTED,
            false
        )
        status.tag = "update-status"
        status.setLineSpacing(0f, 1.15f)
        status.setPadding(0, dp(10), 0, 0)
        up.addView(status)
        pageRoot.addView(card(up))

        // --- обучение ---
        val tour = plainCol()
        tour.addView(section("Обучение"))
        tour.addView(muted("Короткий тур по приложению: что за кнопки и вкладки, простыми словами. Его можно пройти сколько угодно раз."))
        val tourBtn = button("Обучение", true)
        tourBtn.tag = "tour-training"
        tourBtn.layoutParams = fullLp(top = 12, bottom = 0)
        tourBtn.setOnClickListener { startTour() }
        tour.addView(tourBtn)
        pageRoot.addView(card(tour))

        // --- справка ---
        val help = plainCol()
        help.addView(section("Справка"))
        help.addView(label("Лазейка", 20, INK, true))
        help.addView(label("Версия ${BuildConfig.VERSION_NAME}", 15, INK, false))
        help.addView(label("Автор Mechanic", 15, INK, false))
        help.addView(muted("Телефон соединяется с вашими серверами. Если приложение закроется, интернет останется обычным. Часы телефона не меняются."))
        // Ссылка на публичный репозиторий: вторая кнопка в стиле Lazeyka (плашка с
        // рамкой), чтобы было видно, что по ней можно нажать.
        val github = button("Скачать и обновления на GitHub", false)
        github.layoutParams = fullLp(top = 12, bottom = 0)
        github.setOnClickListener { openLink(GITHUB_URL) }
        help.addView(github)
        help.addView(muted("Готовые APK клиента и админки лежат в релизах репозитория: их можно скачать вручную, если обновление через сервер недоступно."))
        pageRoot.addView(card(help))
        pageRoot.addView(space(8))
    }

    /** Открывает ссылку в браузере; если браузера нет — предупреждение вместо падения. */
    private fun openLink(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
        } catch (_: Exception) {
            AppState.warn("Не удалось открыть браузер — ссылка: $url")
        }
    }

    /** Три режима темы: системная, светлая, тёмная. Как в админке узлов. */
    private fun showThemeDialog() {
        val modes = arrayOf("Системная", "Светлая", "Тёмная")
        val values = arrayOf("system", "light", "dark")
        val at = values.indexOf(AppState.theme).coerceAtLeast(0)
        builder()
            .setTitle("Тема оформления")
            .setSingleChoiceItems(modes, at) { d, which ->
                d.dismiss()
                switchTheme(values[which])
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun switchTheme(mode: String) {
        if (AppState.theme == mode) return
        AppState.theme = AppState.themeOf(mode)
        AppState.save(this)
        AppState.touch()
        // Все цвета и фон заданы кодом, поэтому проще пересоздать экран.
        recreate()
    }

    private fun runUpdate(btn: Button) {
        if (updating) return
        updating = true
        btn.isEnabled = false
        updateState = "Проверяю версию на сервере…"
        applyUpdateStatus()
        thread(name = "update", isDaemon = true) {
            try {
                val info = Updater.check(BuildConfig.VERSION_CODE)
                if (info == null) {
                    ui.post {
                        updateState = "Установлена последняя версия."
                        finishUpdate(btn)
                    }
                    return@thread
                }
                ui.post {
                    updateState = "Доступна версия ${info.versionName}. Скачиваю…"
                    applyUpdateStatus()
                }
                val file = Updater.download(this, info) { pct, kb ->
                    ui.post {
                        updateState = if (pct >= 0) "Скачиваю обновление: $pct%" else "Скачиваю обновление: $kb КБ"
                        applyUpdateStatus()
                    }
                }
                ui.post {
                    updateState = "Скачано. Открываю установщик…"
                    applyUpdateStatus()
                    try {
                        Updater.install(this, file)
                        updateState = "Открыт установщик. Подтвердите установку."
                    } catch (e: Exception) {
                        updateState = e.message ?: "Не удалось открыть установщик."
                        AppState.error("Обновление: $updateState")
                    }
                    finishUpdate(btn)
                }
            } catch (e: Exception) {
                val msg = e.message ?: "Не удалось обновить приложение."
                ui.post {
                    updateState = msg
                    AppState.error("Обновление: $msg")
                    finishUpdate(btn)
                }
            }
        }
    }

    private fun finishUpdate(btn: Button) {
        updating = false
        btn.isEnabled = true
        applyUpdateStatus()
    }

    private fun applyUpdateStatus() {
        pageRoot.findViewWithTag<TextView>("update-status")?.text = updateState
    }

    private var logScroll: ScrollView? = null
    private var logAtBottom = true
    private var logScrollY = 0

    /** Цвет строки журнала по уровню: отладка — приглушённая, ошибки — красные. */
    private fun levelColor(level: LogLevel): Int = when (level) {
        LogLevel.DEBUG -> MUTED
        LogLevel.INFO -> INK
        LogLevel.WARNING -> AMBER
        LogLevel.ERROR -> BAD
    }

    private fun logLineText(l: LogLine): String = "${localClock(l.at)} ${l.levelOf.short} ${l.text}"

    private fun logTextNow(): String =
        AppState.logShown().joinToString("\n") { logLineText(it) }.ifBlank { "Записей пока нет." }

    /** Тот же текст, но каждая строка раскрашена по уровню. */
    private fun logSpanNow(): CharSequence {
        val shown = AppState.logShown()
        if (shown.isEmpty()) return "Записей пока нет."
        val sb = SpannableStringBuilder()
        for ((i, l) in shown.withIndex()) {
            if (i > 0) sb.append('\n')
            val start = sb.length
            sb.append(logLineText(l))
            sb.setSpan(
                ForegroundColorSpan(levelColor(l.levelOf)),
                start,
                sb.length,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
        }
        return sb
    }

    private fun pageLogs() {
        val box = plainCol()
        val zone = java.time.ZoneId.systemDefault().id
        val shown = AppState.logShown().size
        box.addView(
            muted("Показано: $shown из ${AppState.log.size}. Время по часам телефона ($zone).")
                .apply { setPadding(0, 0, 0, dp(8)) },
        )

        // Фильтр по уровням: можно оставить один или несколько.
        box.addView(section("Уровни"))
        val chips = row()
        chips.tag = "tour-logfilter"
        for (lv in LogLevel.entries) {
            val on = lv.key in AppState.logLevels
            val chip = button(lv.title, false)
            chip.textSize = 12f
            chip.tag = "chip-${lv.key}"
            chip.setPadding(dp(4), dp(8), dp(4), dp(8))
            chip.background = round(if (on) levelColor(lv) else CARD2, if (on) 0 else STROKE)
            chip.setTextColor(if (on) BG else INK)
            chip.setOnClickListener {
                if (!AppState.logLevels.add(lv.key)) AppState.logLevels.remove(lv.key)
                // Совсем без уровней смотреть нечего — последний не выключаем.
                if (AppState.logLevels.isEmpty()) AppState.logLevels.add(lv.key)
                AppState.touch()
                show()
            }
            addWeighted(chips, chip, 6)
        }
        box.addView(chips)

        val scroll = ScrollView(this)
        scroll.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(420),
        )
        scroll.setBackgroundColor(FIELD)
        val view = TextView(this)
        view.text = logSpanNow()
        view.textSize = 13f
        view.typeface = Typeface.MONOSPACE
        view.tag = "log-view"
        view.setTextIsSelectable(true)
        view.setLineSpacing(0f, 1.15f)
        view.setPadding(dp(12), dp(12), dp(12), dp(12))
        scroll.addView(view)
        scroll.setOnScrollChangeListener { _, _, y, _, _ ->
            logScrollY = y
            logAtBottom = !scroll.canScrollVertically(1)
        }
        scroll.post {
            if (logAtBottom) scroll.fullScroll(View.FOCUS_DOWN) else scroll.scrollTo(0, logScrollY)
        }
        box.addView(scroll)
        logScroll = scroll

        val tools = row()
        tools.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) }
        val refresh = button("Обновить", false)
        refresh.textSize = 14f
        val copy = button("Копировать", true)
        copy.textSize = 14f
        addWeighted(tools, refresh, 0)
        addWeighted(tools, copy, 8)
        refresh.setOnClickListener { applyLogText(force = true) }
        copy.setOnClickListener {
            val cm = getSystemService(ClipboardManager::class.java)
            cm.setPrimaryClip(android.content.ClipData.newPlainText("Журнал", logTextNow()))
            android.widget.Toast.makeText(this, "Журнал скопирован.", android.widget.Toast.LENGTH_SHORT).show()
        }
        box.addView(tools)
        pageRoot.addView(card(box))
        pageRoot.addView(space(8))
    }

    /** Обновляет текст журнала, не сбрасывая позицию, если человек читает выше. */
    private fun applyLogText(force: Boolean = false) {
        val view = pageRoot.findViewWithTag<TextView>("log-view") ?: return
        val scroll = logScroll ?: return
        val fresh = logTextNow()
        if (!force && view.text.toString() == fresh) return
        val keepAtBottom = !scroll.canScrollVertically(1)
        view.text = logSpanNow()
        scroll.post {
            if (keepAtBottom) scroll.fullScroll(View.FOCUS_DOWN) else scroll.scrollTo(0, logScrollY)
        }
    }

    private fun refreshLive() {
        if (!AppState.enabled && checkReport.startsWith("«")) checkReport = ""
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
        pageRoot.findViewWithTag<View>("conn-check-card")?.visibility =
            if (checkReport.isBlank()) View.GONE else View.VISIBLE
        val power = pageRoot.findViewWithTag<Button>("conn-power")
        if (power != null) power.text = if (AppState.enabled) "Отключить" else "Подключить"
        for (c in AppState.chains) {
            pageRoot.findViewWithTag<TextView>("phase-${c.uid}")?.let {
                it.text = phaseText(c.phase)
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
        applyLogText()
        pageRoot.findViewWithTag<TextView>("update-status")?.text =
            updateState.ifBlank { "Нажмите «Обновить», чтобы проверить, есть ли новая версия." }
    }

    private fun toggle() {
        if (!Crypto.ready) return
        checkReport = ""
        if (AppState.enabled) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            AppState.enabled = false
            Tile.request(this)
            refreshLive()
            return
        }
        if (AppState.chains.none { it.enabled && it.hops.isNotEmpty() }) {
            AppState.warn(
                if (AppState.chains.any { it.hops.isNotEmpty() })
                    "Все цепочки выключены. Включите хотя бы одну в меню «Цепочки»."
                else
                    "Сначала добавьте цепочку и звено в меню «Цепочки»."
            )
            return
        }
        for (c in AppState.chains) if (c.enabled && c.hops.isNotEmpty()) {
            c.ready = false
            c.phase = "ожидает инициализации"
        }
        AppState.info("Включаю подключение.")
        val prep = VpnService.prepare(this)
        if (prep != null) vpnAsk.launch(prep) else startService(Intent(this, TunnelService::class.java))
    }

    private fun pasteKey() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip
        val text = clip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty().trim()
        if (text.isEmpty()) {
            AppState.warn("В буфере обмена пусто. Скопируйте ключ сервера на сайте.")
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
        opt.setPrompt("Наведите камеру на QR-код с сайта")
        opt.setBeepEnabled(false)
        opt.setOrientationLocked(true)
        scanCode.launch(opt)
    }

    private fun addServers(text: String): Boolean {
        val list = AppState.parseServers(text)
        if (list.isEmpty()) {
            AppState.warn("В тексте нет ключа сервера.")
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
            AppState.warn("Сначала добавьте сервер.")
            return
        }
        builder()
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

    private fun builder(): AlertDialog.Builder =
        AlertDialog.Builder(this, if (darkTheme) R.style.AppDialog else R.style.AppDialogLight)

    private fun builder(title: String): AlertDialog.Builder = builder().setTitle(title)

    private fun dialog(title: String, view: View, ok: () -> Unit): AlertDialog {
        val d = builder().setTitle(title).setView(view)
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

    // --- общие элементы: отступы одинаковые на всех страницах --------------

    private fun card(inner: View, top: Int = 0): View {
        val wrap = LinearLayout(this)
        wrap.orientation = LinearLayout.VERTICAL
        wrap.setPadding(dp(16), dp(16), dp(16), dp(16))
        wrap.background = round(CARD, STROKE)
        val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        lp.topMargin = dp(top)
        lp.bottomMargin = dp(12)
        wrap.layoutParams = lp
        wrap.addView(inner, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        return wrap
    }

    private fun fullLp(top: Int = 0, bottom: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(top)
            bottomMargin = dp(bottom)
        }

    /** Кнопка в общий ряд: делит ширину поровну, между кнопками зазор. */
    private fun addWeighted(row: LinearLayout, b: Button, gap: Int) {
        val lp = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        if (row.childCount > 0) lp.leftMargin = dp(gap)
        b.layoutParams = lp
        row.addView(b)
    }

    private fun space(h: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(h))
    }

    private fun col(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.VERTICAL
        v.setPadding(dp(16), dp(12), dp(16), dp(28))
        return v
    }

    private fun plainCol(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.VERTICAL
        return v
    }

    private fun section(text: String): TextView =
        label(text, 15, INK, true).apply { setPadding(0, dp(16), 0, dp(6)) }

    private fun check(text: String, on: Boolean, changed: (Boolean) -> Unit): CheckBox {
        val c = CheckBox(this)
        c.text = text
        c.setTextColor(INK)
        c.isChecked = on
        c.buttonTintList = android.content.res.ColorStateList.valueOf(ACCENT)
        c.setPadding(0, dp(6), 0, dp(6))
        c.setOnCheckedChangeListener { _, v -> changed(v) }
        return c
    }

    private fun row(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.HORIZONTAL
        v.gravity = Gravity.CENTER_VERTICAL
        return v
    }

    private fun muted(s: String) = label(s, 13, MUTED, false).apply { setLineSpacing(0f, 1.15f) }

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
        e.textSize = 15f
        e.setBackground(round(FIELD, STROKE))
        e.setPadding(dp(12), dp(12), dp(12), dp(12))
        e.minHeight = dp(48)
        return e
    }

    private fun button(text: String, primary: Boolean): Button {
        val b = Button(this)
        b.text = text
        b.isAllCaps = false
        b.textSize = 15f
        b.setTextColor(if (primary) ON_ACCENT else INK)
        b.background = round(if (primary) ACCENT else CARD2, if (primary) 0 else STROKE)
        b.stateListAnimator = null
        b.elevation = 0f
        b.minWidth = 0
        b.minimumWidth = 0
        b.minHeight = dp(48)
        b.minimumHeight = dp(48)
        b.setPadding(dp(14), dp(10), dp(14), dp(10))
        return b
    }

    private fun round(color: Int, stroke: Int = 0): GradientDrawable {
        val d = GradientDrawable()
        d.setColor(color)
        d.cornerRadius = dp(12).toFloat()
        if (stroke != 0) d.setStroke(dp(1), stroke)
        return d
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    // --- обучение при первом запуске -------------------------------------

    private data class TourStep(val title: String, val text: String, val page: Page, val tag: String)

    private var tour: Tour? = null

    private val tourSteps = listOf(
        TourStep(
            "Меню",
            "Слева — меню: подключение, серверы, цепочки, настройки и журнал. " +
                "Обучение само переключает вкладки — просто нажимайте «Далее».",
            Page.CONNECT, "tour-menu",
        ),
        TourStep(
            "Главный экран",
            "Это экран подключения. Здесь крупно видно состояние: не подключено, " +
                "подключается, подключено или ошибка.",
            Page.CONNECT, "conn-status",
        ),
        TourStep(
            "Включить и выключить",
            "Большая кнопка включает и выключает подключение. Пока она не нажата, " +
                "телефон работает в обычной сети. То же самое можно сделать плиткой " +
                "«Лазейка» в шторке быстрых настроек.",
            Page.CONNECT, "conn-power",
        ),
        TourStep(
            "Серверы",
            "Серверы добавляют ключом из кабинета. Скопируйте ключ на сайте и нажмите " +
                "«Вставить ключ». Кнопка с QR-кодом делает то же самое камерой.",
            Page.SERVERS, "tour-paste",
        ),
        TourStep(
            "Цепочки",
            "Цепочка — это путь трафика: через какие серверы он идёт и что именно " +
                "направлять. Начните с «Новая цепочка», внутри выберите звенья и " +
                "приложения, домены или адреса.",
            Page.CHAINS, "tour-newchain",
        ),
        TourStep(
            "Настройки",
            "Здесь тема, обход, смена сервера и обновление приложения. Кнопка «Обучение» " +
                "запускает этот тур заново — если что-то забудете.",
            Page.SETTINGS, "tour-training",
        ),
        TourStep(
            "Журнал",
            "Журнал показывает, что происходит. Уровни включаются и выключаются, строки " +
                "раскрашены по важности. Если что-то не работает — скопируйте журнал.",
            Page.LOGS, "tour-logfilter",
        ),
    )

    private fun startTour() {
        if (tour != null) return
        val t = Tour()
        tour = t
        t.start()
    }

    private fun finishTour(markDone: Boolean) {
        tour?.close()
        tour = null
        if (markDone) {
            AppState.tourDone = true
            AppState.save(this)
            AppState.info("Обучение пройдено.")
        }
        AppState.touch()
        show()
    }

    /** Подсветка с красной пульсацией и подписью поверх интерфейса. */
    private inner class Tour {
        private val overlay = FrameLayout(this@MainActivity)
        private val spotlight = Spotlight(this@MainActivity)
        private val card = LinearLayout(this@MainActivity)
        private val counter = label("", 12, MUTED, false)
        private val title = label("", 17, INK, true)
        private val body = label("", 14, INK, false)
        private val backBtn = button("Назад", false)
        private val nextBtn = button("Далее", true)
        private var index = 0

        fun start() {
            overlay.layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            overlay.isClickable = true
            overlay.addView(
                spotlight,
                FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT),
            )

            card.orientation = LinearLayout.VERTICAL
            card.setPadding(dp(16), dp(12), dp(16), dp(12))
            card.background = round(CARD, Color.parseColor(if (darkTheme) "#ff5a5a" else "#c23616"))
            card.elevation = dp(8).toFloat()
            card.layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                leftMargin = dp(16)
                rightMargin = dp(16)
                topMargin = dp(120)
            }
            title.setTextColor(ACCENT)
            body.setLineSpacing(0f, 1.15f)
            card.addView(counter)
            card.addView(title)
            body.setPadding(0, dp(6), 0, dp(10))
            card.addView(body)

            val tools = row()
            val skip = button("Пропустить", false)
            skip.textSize = 13f
            skip.setOnClickListener { finishTour(true) }
            backBtn.textSize = 13f
            backBtn.setOnClickListener {
                if (index > 0) {
                    index--
                    drawStep()
                }
            }
            nextBtn.textSize = 13f
            nextBtn.setOnClickListener {
                if (index + 1 >= tourSteps.size) finishTour(true)
                else {
                    index++
                    drawStep()
                }
            }
            tools.addView(skip)
            tools.addView(View(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
            })
            tools.addView(backBtn)
            val gap = View(this@MainActivity).apply { layoutParams = LinearLayout.LayoutParams(dp(8), 1) }
            tools.addView(gap)
            tools.addView(nextBtn)
            card.addView(tools)

            overlay.addView(card)
            rootFrame.addView(overlay)
            index = 0
            drawStep()
        }

        fun close() {
            try {
                rootFrame.removeView(overlay)
            } catch (_: Exception) {
            }
        }

        private fun drawStep() {
            val step = tourSteps[index]
            counter.text = "Обучение · шаг ${index + 1} из ${tourSteps.size}"
            title.text = step.title
            body.text = step.text
            backBtn.visibility = if (index == 0) View.GONE else View.VISIBLE
            nextBtn.text = if (index + 1 >= tourSteps.size) "Готово" else "Далее"
            spotlight.hole = RectF()
            spotlight.invalidate()
            // Сначала показываем нужную вкладку, затем ловим уже созданную цель.
            if (page != step.page) {
                page = step.page
                drawn = -1
                show()
            }
            ui.postDelayed({ locate(step) }, 140)
        }

        private fun locate(step: TourStep) {
            val target = pageRoot.findViewWithTag<View>(step.tag)
                ?: rootFrame.findViewWithTag<View>(step.tag)
            if (target == null) {
                placeCard(RectF())
                return
            }
            // Прокручиваем страницу так, чтобы подсвеченный элемент был виден.
            var y = 0
            var v: View? = target
            while (v != null && v !== pageRoot) {
                y += v.top
                v = v.parent as? View
            }
            pageScroll.smoothScrollTo(0, (y - dp(90)).coerceAtLeast(0))
            ui.postDelayed({ highlight(target) }, 320)
        }

        private fun highlight(target: View) {
            val t = IntArray(2)
            target.getLocationInWindow(t)
            val o = IntArray(2)
            overlay.getLocationInWindow(o)
            val pad = dp(4)
            val r = RectF(
                (t[0] - o[0] - pad).toFloat(),
                (t[1] - o[1] - pad).toFloat(),
                (t[0] - o[0] + target.width + pad).toFloat(),
                (t[1] - o[1] + target.height + pad).toFloat(),
            )
            spotlight.hole = r
            spotlight.invalidate()
            placeCard(r)
        }

        /** Подпись ставится под элементом, а если места нет — над ним. */
        private fun placeCard(r: RectF) {
            val lp = card.layoutParams as FrameLayout.LayoutParams
            card.post {
                val below = if (r.isEmpty) overlay.height / 2 - card.height / 2
                else (r.bottom + dp(12)).toInt()
                val fitsBelow = !r.isEmpty &&
                    r.bottom + dp(12) + card.height + dp(16) < overlay.height
                lp.topMargin = when {
                    r.isEmpty -> (overlay.height - card.height) / 2
                    fitsBelow -> below
                    else -> (r.top - dp(12) - card.height).coerceAtLeast(dp(8).toFloat()).toInt()
                }.coerceIn(dp(8), (overlay.height - card.height - dp(8)).coerceAtLeast(dp(8)))
                card.layoutParams = lp
            }
        }
    }

    /** Затемнение вокруг подсвеченного места и пульсирующая красная рамка. */
    private inner class Spotlight(ctx: android.content.Context) : View(ctx) {
        var hole = RectF()
        private var pulse = 0f
        private val anim = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 850
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            addUpdateListener {
                pulse = it.animatedValue as Float
                invalidate()
            }
        }
        private val dim = Paint().apply { color = Color.parseColor("#d0101319") }

        init {
            setWillNotDraw(false)
        }

        override fun onAttachedToWindow() {
            super.onAttachedToWindow()
            anim.start()
        }

        override fun onDetachedFromWindow() {
            anim.cancel()
            super.onDetachedFromWindow()
        }

        override fun onDraw(c: Canvas) {
            if (hole.isEmpty) {
                c.drawColor(Color.parseColor("#d0101319"))
                return
            }
            c.drawRect(0f, 0f, width.toFloat(), hole.top, dim)
            c.drawRect(0f, hole.bottom, width.toFloat(), height.toFloat(), dim)
            c.drawRect(0f, hole.top, hole.left, hole.bottom, dim)
            c.drawRect(hole.right, hole.top, width.toFloat(), hole.bottom, dim)
            val radius = dp(14).toFloat()
            val grow = dp(4).toFloat() + dp(10).toFloat() * pulse
            val halo = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE
                strokeWidth = dp(2).toFloat()
                color = Color.parseColor("#ff5a5a")
                alpha = (60 + 80 * pulse).toInt()
            }
            c.drawRoundRect(
                RectF(hole.left - grow, hole.top - grow, hole.right + grow, hole.bottom + grow),
                radius + grow, radius + grow, halo,
            )
            val frame = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE
                strokeWidth = dp(3).toFloat()
                color = Color.parseColor("#ff5a5a")
                alpha = (150 + 105 * pulse).toInt()
            }
            c.drawRoundRect(hole, radius, radius, frame)
        }
    }

    companion object {
        const val EXTRA_ACTION = "action"
        /** Публичный репозиторий мобильных приложений «Лазейки». */
        const val GITHUB_URL = "https://github.com/kakanada/lazeyka-mobile"
        // Цвета интерфейса: заполняются в applyTheme() под выбранную тему.
        @JvmField var BG = Color.parseColor("#12151c")
        @JvmField var CARD = Color.parseColor("#1c2230")
        @JvmField var CARD2 = Color.parseColor("#2a3345")
        @JvmField var FIELD = Color.parseColor("#10141c")
        @JvmField var STROKE = Color.parseColor("#2c3648")
        @JvmField var INK = Color.parseColor("#e8edf5")
        @JvmField var MUTED = Color.parseColor("#a9b4c4")
        @JvmField var AMBER = Color.parseColor("#e0a15a")
        @JvmField var ACCENT = Color.parseColor("#e0a15a")
        @JvmField var ON_ACCENT = Color.parseColor("#24180d")
        @JvmField var OK = Color.parseColor("#9ddeb6")
        @JvmField var BAD = Color.parseColor("#f0b4b0")
    }
}
