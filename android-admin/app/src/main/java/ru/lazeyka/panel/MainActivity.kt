package ru.lazeyka.panel

import android.animation.ValueAnimator
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.drawerlayout.widget.DrawerLayout
import androidx.fragment.app.Fragment
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.panel.databinding.ActivityMainBinding
import java.io.File

class MainActivity : AppCompatActivity() {

    /** Раздел админки: пункт меню и экран, который он открывает. */
    private data class Screen(val id: Int, val title: Int)

    /**
     * Шторка повторяет клиентское приложение, но разделов восемь: к шести
     * клиентским добавлены «Фильтр» и «Веб-панель» — это частые задачи, и
     * держать их карточками внутри «Настроек» было лишним шагом.
     * «Обновление», «Справка» и «Обучение» по-прежнему открываются карточками
     * из «Настроек».
     */
    private val screens = listOf(
        Screen(R.id.nav_dashboard, R.string.nav_dashboard),
        Screen(R.id.nav_servers, R.string.nav_servers),
        Screen(R.id.nav_clients, R.string.nav_clients),
        Screen(R.id.nav_connections, R.string.nav_connections),
        Screen(R.id.nav_filter, R.string.nav_filter),
        Screen(R.id.nav_webaccess, R.string.nav_webaccess),
        Screen(R.id.nav_settings, R.string.nav_settings),
        Screen(R.id.nav_logs, R.string.nav_logs),
    )

    private lateinit var b: ActivityMainBinding
    private var currentScreen = R.id.nav_dashboard

    /** Раздел, из карточки которого открыт подэкран (NULL — обычный раздел). */
    private var subReturn: Int? = null

    /** Кнопки шторки: подсвечиваем ту, чей раздел открыт. */
    private val navButtons = LinkedHashMap<Int, MaterialButton>()

    /** Обёртка над всем экраном: на неё ложится подсветка обучения. */
    private lateinit var rootFrame: FrameLayout
    private val ui = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        Store.init(this)
        // Тему из отладочного/деп-линк интента применяем до создания окна,
        // иначе recreate() в onCreate даёт чёрный экран.
        intent?.getStringExtra("theme")?.let { mode ->
            Store.setThemeMode(
                when (mode) {
                    "light" -> 1
                    "dark" -> 2
                    else -> 0
                },
            )
        }
        applyThemeMode(Store.themeMode())
        super.onCreate(savedInstanceState)
        // Смена темы пересоздаёт экран. Раньше это выбрасывало на «Обзор»;
        // теперь возвращаемся в тот же раздел (тема выбирается в «Настройках»).
        savedInstanceState?.let { st ->
            currentScreen = st.getInt("screen", R.id.nav_dashboard)
            val back = st.getInt("sub_return", 0)
            subReturn = if (back != 0) back else null
        }
        b = ActivityMainBinding.inflate(layoutInflater)
        // Обучение подсвечивает элементы поверх интерфейса, поэтому весь
        // экран (вместе с боковым меню) кладём в общую рамку.
        rootFrame = FrameLayout(this)
        rootFrame.addView(
            b.root,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        setContentView(rootFrame)
        b.menu.setOnClickListener { b.drawer.openDrawer(b.side) }
        b.drawer.addDrawerListener(object : DrawerLayout.SimpleDrawerListener() {
            override fun onDrawerOpened(drawerView: android.view.View) {
                paintHeader()
            }
        })
        buildNav()
        b.sideSwitchServer.setOnClickListener { pickServer() }
        handleImport()
        applyIntentExtras(intent)
        paintHeader()
        val initial = if (savedInstanceState != null) currentScreen else R.id.nav_dashboard
        openScreen(initial, force = true)
        pendingScreen?.let { openScreen(it) }
        // Короткий тур при первом запуске. Отладочно можно попросить его
        // заново: `adb shell am start ... --ez tour true`.
        val forceTour = intent?.getBooleanExtra("tour", false) == true
        if (savedInstanceState == null && (forceTour || !Store.tourDone())) {
            b.root.postDelayed({ startTour() }, 900)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt("screen", currentScreen)
        subReturn?.let { outState.putInt("sub_return", it) }
    }

    /**
     * Пункты шторки — обычные кнопки, как в клиентском приложении: во всю
     * ширину, высота 48dp, зазор 8dp, выбранный залит акцентом.
     */
    private fun buildNav() {
        b.navItems.removeAllViews()
        navButtons.clear()
        for (s in screens) {
            val item = navItem(getString(s.title))
            item.setOnClickListener {
                b.drawer.closeDrawer(b.side)
                openScreen(s.id)
            }
            navButtons[s.id] = item
            b.navItems.addView(item)
        }
        // «Обучение» отдельным пунктом больше не висит: у клиента его в шторке
        // тоже нет, кнопка живёт карточкой в «Настройках».
        paintNav()
    }

    /** Кнопка шторки в клиентском виде: 15sp, 48dp, без капса и тени. */
    private fun navItem(text: String): MaterialButton {
        val item = MaterialButton(
            this,
            null,
            com.google.android.material.R.attr.materialButtonStyle,
        )
        item.text = text
        item.gravity = Gravity.START or Gravity.CENTER_VERTICAL
        item.textSize = 15f
        item.isAllCaps = false
        item.minWidth = 0
        item.minimumWidth = 0
        item.minHeight = dp(48)
        item.minimumHeight = dp(48)
        item.insetTop = 0
        item.insetBottom = 0
        item.elevation = 0f
        item.stateListAnimator = null
        item.setPadding(dp(14), dp(10), dp(14), dp(10))
        item.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(8) }
        return item
    }

    /** Выбранный пункт залит акцентом, остальные — плашка с рамкой. Подэкран
     *  подсвечивает свой раздел-родителя (например, «Настройки»). */
    private fun paintNav() {
        val shown = subReturn ?: currentScreen
        for ((id, item) in navButtons) {
            val active = id == shown
            item.setBackgroundColor(
                Ui.color(this, if (active) R.color.brand else R.color.surface_var),
            )
            item.strokeWidth = if (active) 0 else dp(1)
            item.strokeColor = android.content.res.ColorStateList.valueOf(
                Ui.color(this, R.color.line),
            )
            item.setTextColor(
                Ui.color(this, if (active) R.color.on_brand else R.color.text),
            )
        }
    }

    /**
     * Отладочные переходы: `adb shell am start -n ru.lazeyka.panel/.MainActivity
     * --es screen clients --es server_host 85.209.194.33`. Удобно для скриншотов
     * и для будущих deep-link. На обычный запуск не влияет.
     */
    private fun applyIntentExtras(intent: android.content.Intent?) {
        if (intent == null) return
        val host = intent.getStringExtra("server_host")
        if (!host.isNullOrBlank()) {
            val s = Store.servers().firstOrNull { it.host == host }
            if (s != null) Store.setActiveId(s.id)
        }
        pendingScreen = when (intent.getStringExtra("screen")) {
            "dashboard" -> R.id.nav_dashboard
            "clients" -> R.id.nav_clients
            "connections" -> R.id.nav_connections
            "settings" -> R.id.nav_settings
            "logs" -> R.id.nav_logs
            "update" -> R.id.nav_update
            "config" -> R.id.nav_config
            "filter" -> R.id.nav_filter
            "servers" -> R.id.nav_servers
            "webaccess" -> R.id.nav_webaccess
            "help" -> R.id.nav_help
            else -> null
        }
    }

    private var pendingScreen: Int? = null

    private fun handleImport() {
        // Тестовое наполнение: файл в каталоге приложения (ключи в коде не хранятся).
        val candidates = mutableListOf<File?>()
        candidates.add(getExternalFilesDir(null)?.let { File(it, "import.json") })
        candidates.add(intent.getStringExtra("import_file")?.let { File(it) })
        for (f in candidates) {
            if (f == null || !f.exists()) continue
            try {
                val added = Store.importFromJson(f.readText())
                Ui.toast(this, if (added > 0) "Импортировано серверов: $added" else "Файл импорта без новых серверов")
            } catch (e: Throwable) {
                Ui.toast(this, "Импорт не удался: ${e.message}")
            }
            f.delete()
            break
        }
    }

    private fun applyThemeMode(mode: Int) {
        val night = when (mode) {
            1 -> AppCompatDelegate.MODE_NIGHT_NO
            2 -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        AppCompatDelegate.setDefaultNightMode(night)
    }

    fun openScreen(id: Int, force: Boolean = false) {
        if (!force && id == currentScreen) return
        currentScreen = id
        // Подэкран (обновление, справка, цепочка) не имеет своего пункта в
        // шторке: при входе в него из карточки «Настроек» запоминаем
        // родителя, чтобы «Назад» и подсветка вели туда, откуда пришли. В
        // обычный раздел шторки вход сбрасывает эту память.
        if (screens.any { it.id == id }) subReturn = null
        val fragment: Fragment = when (id) {
            R.id.nav_servers -> ServersFragment()
            R.id.nav_clients -> ClientsFragment()
            R.id.nav_connections -> ConnectionsFragment()
            R.id.nav_settings -> SettingsFragment()
            R.id.nav_logs -> LogsFragment()
            R.id.nav_update -> UpdateFragment()
            R.id.nav_config -> ConfigFragment()
            R.id.nav_filter -> FilterFragment()
            R.id.nav_webaccess -> WebAccessFragment()
            R.id.nav_help -> HelpFragment()
            else -> DashboardFragment()
        }
        val title = when (id) {
            R.id.nav_servers -> getString(R.string.nav_servers)
            R.id.nav_clients -> getString(R.string.nav_clients)
            R.id.nav_connections -> getString(R.string.nav_connections)
            R.id.nav_settings -> getString(R.string.nav_settings)
            R.id.nav_logs -> getString(R.string.nav_logs)
            R.id.nav_update -> getString(R.string.nav_update)
            R.id.nav_config -> getString(R.string.nav_config)
            R.id.nav_filter -> getString(R.string.nav_filter)
            R.id.nav_webaccess -> getString(R.string.nav_webaccess)
            R.id.nav_help -> getString(R.string.nav_help)
            else -> getString(R.string.nav_dashboard)
        }
        b.heading.text = title
        paintSubtitle()
        paintNav()
        supportFragmentManager.beginTransaction()
            .setReorderingAllowed(true)
            .replace(R.id.content, fragment)
            .commitAllowingStateLoss()
    }

    /**
     * Открыть подэкран из карточки: родитель запоминается, чтобы «Назад»
     * вернул в тот же раздел, а не в начало.
     */
    fun openScreenFrom(from: Int, id: Int) {
        subReturn = from
        openScreen(id, force = true)
    }

    fun paintSubtitle() {
        val servers = Store.servers()
        val active = Store.activeServer()
        b.sideServer.text = when {
            (currentScreen == R.id.nav_dashboard || currentScreen == R.id.nav_connections) && servers.size > 1 ->
                "Все серверы · ${servers.size}"
            active != null -> "${active.name} · ${active.host}"
            else -> getString(R.string.no_servers)
        }
        paintHeader()
    }

    private fun paintHeader() {
        b.sideServer.text = Store.activeServer()?.let { "${it.name} · ${it.host}" }
            ?: getString(R.string.all_servers)
    }

    /**
     * Единственный диалог выбора активного сервера — для шторки и для экранов.
     * Раньше их было два («Активный сервер» из шторки и «Сервер» из
     * Base.pickServer); второй удалён, все экраны зовут этот.
     */
    fun pickServer(onPicked: (() -> Unit)? = null) {
        val servers = Store.servers()
        if (servers.isEmpty()) {
            Ui.toast(this, "Серверов нет — добавьте в разделе «Серверы»")
            return
        }
        val active = Store.activeId()
        val names = servers.map { (if (it.id == active) "● " else "○ ") + it.name + " · " + it.host }
            .toTypedArray()
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.switch_server)
            .setItems(names) { _, which ->
                Store.setActiveId(servers[which].id)
                paintSubtitle()
                if (onPicked != null) {
                    onPicked()
                } else {
                    (supportFragmentManager.findFragmentById(R.id.content) as? BaseFragment)?.refresh()
                }
            }
            .show()
    }

    /** Тема живёт в карточке «Настроек»; диалог общий для настроек и обучения. */
    fun showThemeDialog() {
        val light = Store.themeMode() == 1
        val modes = arrayOf("Тёмная", "Светлая")
        MaterialAlertDialogBuilder(this)
            .setTitle("Тема оформления")
            .setSingleChoiceItems(modes, if (light) 1 else 0) { d, which ->
                Store.setThemeMode(if (which == 1) 1 else 2)
                d.dismiss()
                applyThemeMode(Store.themeMode())
                recreate()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onBackPressed() {
        if (tour != null) {
            finishTour(markDone = false)
            return
        }
        if (b.drawer.isDrawerOpen(b.side)) {
            b.drawer.closeDrawers()
            return
        }
        if (currentScreen != R.id.nav_dashboard) {
            // Сначала возвращаемся в раздел, из которого открыли подэкран.
            val back = subReturn
            if (back != null && back != currentScreen) {
                openScreen(back)
                return
            }
            openScreen(R.id.nav_dashboard)
            return
        }
        super.onBackPressed()
    }

    override fun onResume() {
        super.onResume()
        paintSubtitle()
    }

    override fun onDestroy() {
        tour?.close()
        tour = null
        ui.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    // ── обучение ──────────────────────────────────────────────────────────

    private data class TourStep(
        val title: String,
        val text: String,
        val screen: Int,
        val tag: String?,
    )

    private var tour: Tour? = null

    private val tourSteps = listOf(
        TourStep(
            "Меню",
            "Все разделы админки собраны в меню — его открывает кнопка с тремя полосками слева вверху. " +
                "Разделов восемь: обзор, серверы, клиенты, подключения, фильтр, веб-панель, настройки " +
                "и журнал. Обучение само переключает экраны: просто нажимайте «Далее».",
            R.id.nav_dashboard, null,
        ),
        TourStep(
            "Обзор",
            "Здесь видно все добавленные серверы сразу: на связи ли они, версия программы, нагрузка, " +
                "память и трафик. Обновляется само; кнопка «Обновить» — если нужно сейчас.",
            R.id.nav_dashboard, "tour-refresh",
        ),
        TourStep(
            "Серверы",
            "С этого начинают: «Добавить сервер» — адрес (домен или IP), порт 18443 и ключ администратора. " +
                "Ключ выдаётся при установке узла.",
            R.id.nav_servers, "tour-add",
        ),
        TourStep(
            "Клиенты",
            "Это доступы пользователей на выбранном сервере. Здесь создают нового клиента, выдают ему ключи, " +
                "отзывают лишние и дают понятное имя с заметкой (заметку видите только вы).",
            R.id.nav_clients, "tour-client",
        ),
        TourStep(
            "Собрать цепочку",
            "Кнопка внизу «Клиентов» — рядом с ключами, из которых и собирается цепочка. Экран только " +
                "читает ключи со всех ваших серверов: отметьте по одному ключу, скопируйте текст — и " +
                "вставьте эти ключи в приложение как отдельные серверы.",
            R.id.nav_config, "tour-chain",
        ),
        TourStep(
            "Подключения",
            "Кто сейчас подключён: клиент, IP, место, скорость и трафик. На карте — точки подключений; " +
                "нажмите на строку, чтобы приблизить её точку.",
            R.id.nav_connections, "tour-map",
        ),
        TourStep(
            "Фильтр",
            "Какие адреса узел передаёт дальше по цепочке, а какие открывает сам. Сервер меняется " +
                "здесь же — кнопкой с его именем: в меню спускаться не нужно, списки сразу придут " +
                "с нового узла.",
            R.id.nav_filter, "tour-filter-server",
        ),
        TourStep(
            "Веб-панель",
            "Адреса панели и кабинета, пароль для входа и ключ администратора — чтобы войти в панель " +
                "узла с компьютера. Пароль меняется в самой панели.",
            R.id.nav_webaccess, "tour-web",
        ),
        TourStep(
            "Настройки",
            "Всё, что не про управление узлом, лежит здесь карточками: тема оформления, обновление, " +
                "справка и обучение. В клиенте — так же.",
            R.id.nav_settings, "tour-settings-theme",
        ),
        TourStep(
            "Справка и обучение",
            "Справка короткая: название, версия, автор и кнопки — как в клиенте. Кнопка «Подробнее» " +
                "открывает рассказ о каждом разделе, а «Обучение» запускает этот тур заново.",
            R.id.nav_settings, "tour-help",
        ),
        TourStep(
            "Журнал",
            "События выбранного сервера. Уровни важности включаются и выключаются, есть поиск, " +
                "а весь журнал можно скопировать и показать разработчику.",
            R.id.nav_logs, "tour-logfilter",
        ),
        TourStep(
            "Активный сервер",
            "Внизу меню — активный сервер и кнопка «Сменить сервер». На экране «Фильтр» тот же выбор " +
                "есть прямо вверху, кнопкой с именем сервера. Тема оформления живёт в «Настройках»: " +
                "там она первой карточкой, как в клиенте.",
            R.id.nav_dashboard, null,
        ),
    )

    /** Запустить обучение (в том числе повторно — из справки или меню). */
    fun startTour() {
        if (tour != null || isFinishing) return
        val t = Tour()
        tour = t
        t.start()
    }

    private fun finishTour(markDone: Boolean) {
        tour?.close()
        tour = null
        if (markDone) {
            Store.setTourDone(true)
            Ui.toast(this, "Обучение пройдено. Его можно повторить в «Справке».")
        }
        (supportFragmentManager.findFragmentById(R.id.content) as? BaseFragment)?.refresh()
    }

    private fun dp(v: Int): Int = Ui.dp(this, v)

    private fun rounded(fill: Int, stroke: Int): GradientDrawable = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(12).toFloat()
        setStroke(dp(1), stroke)
    }

    private fun tourLabel(text: String, sizeSp: Float, colorRes: Int, bold: Boolean): TextView =
        TextView(this).apply {
            this.text = text
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, sizeSp)
            setTextColor(Ui.color(this@MainActivity, colorRes))
            if (bold) typeface = Typeface.DEFAULT_BOLD
        }

    private fun tourButton(text: String, primary: Boolean): MaterialButton =
        MaterialButton(this).apply {
            this.text = text
            textSize = 15f
            isAllCaps = false
            minWidth = 0
            minimumWidth = 0
            minHeight = dp(48)
            minimumHeight = dp(48)
            insetTop = 0
            insetBottom = 0
            elevation = 0f
            stateListAnimator = null
            setPadding(dp(14), dp(10), dp(14), dp(10))
            if (!primary) {
                setBackgroundColor(Ui.color(this@MainActivity, R.color.surface_var))
                setTextColor(Ui.color(this@MainActivity, R.color.text))
                strokeWidth = dp(1)
                strokeColor = android.content.res.ColorStateList.valueOf(
                    Ui.color(this@MainActivity, R.color.line),
                )
            }
        }

    private inner class Tour {
        val overlay = FrameLayout(this@MainActivity)
        private val spotlight = Spotlight(this@MainActivity)
        private val card = LinearLayout(this@MainActivity)
        private val counter = tourLabel("", 12f, R.color.muted, false)
        private val title = tourLabel("", 17f, R.color.text, true)
        private val body = tourLabel("", 14f, R.color.text, false)
        private val backBtn = tourButton("Назад", false)
        private val nextBtn = tourButton("Далее", true)
        private var index = 0

        fun start() {
            overlay.layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            overlay.isClickable = true
            overlay.addView(
                spotlight,
                FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT,
                ),
            )

            card.orientation = LinearLayout.VERTICAL
            card.setPadding(dp(16), dp(12), dp(16), dp(12))
            card.background = rounded(
                Ui.color(this@MainActivity, R.color.surface),
                // Как в клиенте: в светлой теме рамка тура темнее, чтобы читалась на белом.
                Color.parseColor(if (Store.themeMode() == 1) "#c23616" else "#ff5a5a"),
            )
            card.elevation = dp(8).toFloat()
            card.layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                leftMargin = dp(16)
                rightMargin = dp(16)
                topMargin = dp(120)
            }
            title.setTextColor(Ui.color(this@MainActivity, R.color.brand))
            body.setLineSpacing(0f, 1.15f)
            card.addView(counter)
            card.addView(title)
            body.setPadding(0, dp(6), 0, dp(10))
            card.addView(body)

            val tools = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val skip = tourButton("Пропустить", false)
            skip.setOnClickListener { finishTour(markDone = true) }
            backBtn.setOnClickListener {
                if (index > 0) {
                    index--
                    drawStep()
                }
            }
            nextBtn.setOnClickListener {
                if (index + 1 >= tourSteps.size) finishTour(markDone = true)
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
            tools.addView(View(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(dp(8), 1)
            })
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
            locateAttempts = 0
            counter.text = "Обучение · шаг ${index + 1} из ${tourSteps.size}"
            title.text = step.title
            body.text = step.text
            backBtn.visibility = if (index == 0) View.GONE else View.VISIBLE
            nextBtn.text = if (index + 1 >= tourSteps.size) "Готово" else "Далее"
            spotlight.hole = RectF()
            spotlight.invalidate()
            // Сначала открываем нужный раздел, затем ловим уже созданную цель.
            if (currentScreen != step.screen) openScreen(step.screen)
            ui.postDelayed({ locateStep(step) }, if (currentScreen == step.screen) 250 else 650)
        }

        private var locateAttempts = 0

        private fun locateStep(step: TourStep) {
            val target = step.tag?.let { rootFrame.findViewWithTag<View>(it) }
            if (target == null && locateAttempts < 2) {
                // На медленном телефоне раздел успевает создаться не сразу.
                locateAttempts++
                ui.postDelayed({ locateStep(step) }, 400)
                return
            }
            locateAttempts = 0
            val r = visibleRect(target)
            spotlight.hole = r
            spotlight.invalidate()
            placeCard(r)
        }

        /** Прямоугольник цели в координатах наложения, обрезанный по экрану. */
        private fun visibleRect(target: View?): RectF {
            if (target == null || target.width <= 0 || target.height <= 0) return toolbarRect()
            val t = IntArray(2)
            target.getLocationInWindow(t)
            val o = IntArray(2)
            overlay.getLocationInWindow(o)
            if (overlay.width <= 0 || overlay.height <= 0) return RectF()
            val pad = dp(4)
            val r = RectF(
                (t[0] - o[0] - pad).toFloat(),
                (t[1] - o[1] - pad).toFloat(),
                (t[0] - o[0] + target.width + pad).toFloat(),
                (t[1] - o[1] + target.height + pad).toFloat(),
            )
            r.left = r.left.coerceIn(0f, overlay.width.toFloat())
            r.right = r.right.coerceIn(0f, overlay.width.toFloat())
            r.top = r.top.coerceIn(0f, overlay.height.toFloat())
            r.bottom = r.bottom.coerceIn(0f, overlay.height.toFloat())
            // Если от цели ничего не видно — подсвечиваем верхнюю панель.
            if (r.height() < dp(28) || r.width() < dp(28)) return toolbarRect()
            return r
        }

        private fun toolbarRect(): RectF {
            val t = IntArray(2)
            b.heading.getLocationInWindow(t)
            val o = IntArray(2)
            overlay.getLocationInWindow(o)
            if (b.heading.width <= 0 || b.heading.height <= 0) return RectF()
            val pad = dp(6)
            return RectF(
                (t[0] - o[0] - pad).toFloat(),
                (t[1] - o[1] - pad).toFloat(),
                (t[0] - o[0] + b.heading.width + pad).toFloat(),
                (t[1] - o[1] + b.heading.height + pad).toFloat(),
            )
        }

        /** Подпись ставится под целью, а если места нет — над ней. */
        private fun placeCard(r: RectF) {
            val lp = card.layoutParams as FrameLayout.LayoutParams
            card.post {
                val fitsBelow = !r.isEmpty &&
                    r.bottom + dp(12) + card.height + dp(16) < overlay.height
                lp.topMargin = when {
                    r.isEmpty -> (overlay.height - card.height) / 2
                    fitsBelow -> (r.bottom + dp(12)).toInt()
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
}
