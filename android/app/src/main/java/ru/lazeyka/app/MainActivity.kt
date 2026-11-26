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
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.drawerlayout.widget.DrawerLayout
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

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

    private fun pageConnect() {
        val st = label(if (AppState.enabled) "Подключено" else "Выключено", 28, if (AppState.enabled) OK else AMBER, true)
        st.tag = "conn-status"
        st.gravity = Gravity.CENTER
        st.setPadding(0, dp(48), 0, dp(24))
        pageRoot.addView(st)
        val power = button(if (AppState.enabled) "Отключить" else "Подключить", true)
        power.tag = "conn-power"
        power.setOnClickListener { toggle() }
        val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        lp.leftMargin = dp(24); lp.rightMargin = dp(24)
        power.layoutParams = lp
        pageRoot.addView(power)
    }

    private fun pageServers() {
        if (AppState.servers.isEmpty()) pageRoot.addView(muted("Серверов пока нет."))
        for (s in AppState.servers.toList()) {
            val box = col()
            val key = Probe.key(s)
            val top = row()
            val flag = label(Probe.flag(AppState.country[key]), 22, INK, false)
            flag.tag = "flag-$key"
            flag.setPadding(0, 0, dp(10), 0)
            top.addView(flag)
            top.addView(label(s.title(), 16, INK, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            box.addView(top)
            val ping = AppState.pingMs[key]
            val line = label(serverLine(ping), 14, MUTED, false)
            line.tag = "ping-$key"
            box.addView(line)
            val del = button("Удалить", false)
            del.setOnClickListener {
                AppState.servers.remove(s)
                AppState.touch(); AppState.save(this); show()
            }
            box.addView(del)
            pageRoot.addView(card(box))
        }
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
        val box = col()
        val head = row()
        val open = openChains.contains(c.uid)
        head.addView(label(if (open) "▾" else "▸", 18, ACCENT, true).apply { setPadding(0, 0, dp(8), 0) })
        val name = label(c.name, 16, INK, true)
        name.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        head.addView(name)
        val phase = label(c.phase, 13, AMBER, false)
        phase.tag = "phase-${c.uid}"
        head.addView(phase)
        head.setOnClickListener {
            if (!openChains.add(c.uid)) openChains.remove(c.uid)
            show()
        }
        box.addView(head)
        if (open) box.addView(chainEditor(c))
        return card(box)
    }

    private fun chainEditor(c: Chain): View {
        val box = col()
        val name = edit(c.name, "Название")
        name.setOnFocusChangeListener { _, has ->
            if (!has) {
                val next = name.text.toString().trim()
                if (next.isNotEmpty()) c.name = next
                AppState.save(this)
            }
        }
        box.addView(label("Название", 14, INK, true))
        box.addView(name)

        val hide = CheckBox(this)
        hide.text = "Скрыть системные"
        hide.setTextColor(INK)
        hide.isChecked = true
        val appsBox = col()
        fun fill(apps: List<ApplicationInfo>) {
            appsBox.removeAllViews()
            val shown = apps.filter { info ->
                val pkg = info.packageName
                val system = info.flags and ApplicationInfo.FLAG_SYSTEM != 0 &&
                    info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
                c.apps.contains(pkg) || !hide.isChecked || !system
            }.sortedBy { it.loadLabel(packageManager).toString().lowercase() }
            for (info in shown) {
                val check = CheckBox(this)
                check.text = info.loadLabel(packageManager).toString() + "\n" + info.packageName
                check.setTextColor(INK)
                check.isChecked = c.apps.contains(info.packageName)
                check.setOnCheckedChangeListener { _, on ->
                    if (on) { if (!c.apps.contains(info.packageName)) c.apps.add(info.packageName) }
                    else c.apps.remove(info.packageName)
                    AppState.save(this)
                }
                appsBox.addView(check)
            }
        }
        var loaded: List<ApplicationInfo> = emptyList()
        hide.setOnCheckedChangeListener { _, _ -> fill(loaded) }
        threadApps { list ->
            loaded = list
            ui.post { if (openChains.contains(c.uid)) fill(list) }
        }
        box.addView(label("Приложения", 14, INK, true))
        box.addView(hide)
        val appScroll = ScrollView(this)
        appScroll.isNestedScrollingEnabled = true
        appScroll.addView(appsBox)
        appScroll.layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(240))
        box.addView(appScroll)

        box.addView(label("Домены", 14, INK, true))
        val domainRow = row()
        val domainEdit = edit("", "example.com")
        domainEdit.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        val addDomain = button("Добавить", true)
        domainRow.addView(domainEdit); domainRow.addView(addDomain)
        box.addView(domainRow)
        val domainList = col()
        box.addView(domainList)
        fun paintDomains() {
            domainList.removeAllViews()
            for (d in c.domains.toList()) {
                if (d.isBlank()) continue
                val line = row()
                line.addView(label(d, 14, INK, false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                val rm = button("Убрать", false)
                rm.setOnClickListener { c.domains.remove(d); AppState.save(this); paintDomains() }
                line.addView(rm)
                domainList.addView(line)
            }
        }
        addDomain.setOnClickListener {
            val v = domainEdit.text.toString().trim()
            if (v.isNotEmpty() && !c.domains.contains(v)) c.domains.add(v)
            domainEdit.setText("")
            AppState.save(this)
            paintDomains()
        }
        paintDomains()

        box.addView(label("Адреса", 14, INK, true))
        val ipRow = row()
        val ipEdit = edit("", "1.2.3.4")
        ipEdit.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        val addIp = button("Добавить", true)
        ipRow.addView(ipEdit); ipRow.addView(addIp)
        box.addView(ipRow)
        val ipList = col()
        box.addView(ipList)
        fun paintIps() {
            ipList.removeAllViews()
            for (d in c.ips.toList()) {
                if (d.isBlank()) continue
                val line = row()
                line.addView(label(d, 14, INK, false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                val rm = button("Убрать", false)
                rm.setOnClickListener { c.ips.remove(d); AppState.save(this); paintIps() }
                line.addView(rm)
                ipList.addView(line)
            }
        }
        addIp.setOnClickListener {
            val v = ipEdit.text.toString().trim()
            if (v.isNotEmpty() && !c.ips.contains(v)) c.ips.add(v)
            ipEdit.setText("")
            AppState.save(this)
            paintIps()
        }
        paintIps()

        box.addView(label("Звенья", 14, INK, true))
        for (h in c.hops.toList()) {
            val line = row()
            line.addView(label(h.domain.ifBlank { "сервер" }, 14, INK, false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            val rm = button("Убрать", false)
            rm.setOnClickListener { c.hops.remove(h); AppState.touch(); AppState.save(this); show() }
            line.addView(rm)
            box.addView(line)
        }
        val addHop = button("Добавить звено", false)
        addHop.setOnClickListener { addHop(c) }
        box.addView(addHop)
        val rest = CheckBox(this)
        rest.text = "Весь остальной трафик, который не забрали цепочки выше"
        rest.setTextColor(INK)
        rest.isChecked = c.fallback
        rest.setOnCheckedChangeListener { _, on -> c.fallback = on; AppState.save(this) }
        box.addView(rest)
        val del = button("Удалить цепочку", false)
        del.setOnClickListener {
            AppState.chains.remove(c); openChains.remove(c.uid); AppState.touch(); AppState.save(this); show()
        }
        box.addView(del)
        return box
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
        val bypass = CheckBox(this)
        bypass.text = "Разрешить обход"
        bypass.setTextColor(INK)
        bypass.isChecked = AppState.bypass
        pageRoot.addView(bypass)
        pageRoot.addView(muted("Если сервер в звене не отвечает, соединение может пойти через следующий."))
        pageRoot.addView(label("Смена сервера", 14, INK, true))
        val sec = edit(AppState.reannounce.toString(), "60")
        sec.inputType = InputType.TYPE_CLASS_NUMBER
        pageRoot.addView(sec)
        pageRoot.addView(muted("Как часто переключаться на следующий сервер в звене, если их несколько. От 15 до 600 секунд."))
        val save = button("Сохранить", true)
        save.setOnClickListener {
            AppState.bypass = bypass.isChecked
            AppState.reannounce = sec.text.toString().toIntOrNull()?.coerceIn(15, 600) ?: 60
            sec.setText(AppState.reannounce.toString())
            AppState.save(this)
            AppState.note("Настройки сохранены.")
        }
        pageRoot.addView(save)
        pageRoot.addView(label("Справка", 18, INK, true).apply { setPadding(0, dp(20), 0, dp(8)) })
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
        val st = pageRoot.findViewWithTag<TextView>("conn-status")
        if (st != null) {
            st.text = if (AppState.enabled) "Подключено" else "Выключено"
            st.setTextColor(if (AppState.enabled) OK else AMBER)
        }
        val power = pageRoot.findViewWithTag<Button>("conn-power")
        if (power != null) power.text = if (AppState.enabled) "Отключить" else "Подключить"
        for (c in AppState.chains) pageRoot.findViewWithTag<TextView>("phase-${c.uid}")?.let { it.text = c.phase }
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

    private fun dialog(title: String, view: View, ok: () -> Unit) {
        AlertDialog.Builder(this).setTitle(title).setView(view)
            .setPositiveButton("ОК") { _, _ -> ok() }
            .setNegativeButton("Отмена", null).show()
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
        b.background = if (primary) round(ACCENT) else null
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
        private val FIELD = Color.parseColor("#10141c")
        private val INK = Color.parseColor("#e8edf5")
        private val MUTED = Color.parseColor("#a9b4c4")
        private val AMBER = Color.parseColor("#e0a15a")
        private val ACCENT = Color.parseColor("#e0a15a")
        private val OK = Color.parseColor("#9ddeb6")
    }
}
