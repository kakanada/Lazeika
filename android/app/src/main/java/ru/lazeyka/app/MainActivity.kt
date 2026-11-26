package ru.lazeyka.app

import android.Manifest
import android.content.ClipboardManager
import android.content.Intent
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
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : AppCompatActivity() {
    private val ui = Handler(Looper.getMainLooper())
    private lateinit var root: LinearLayout
    private lateinit var status: TextView
    private lateinit var power: Button
    private lateinit var logView: TextView
    private var drawn = -1

    private val scanCode = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents
        if (text.isNullOrBlank()) return@registerForActivityResult
        if (!addServers(text)) askServer(text)
    }
    private val askCamera = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) openScanner() else AppState.note("Камера не разрешена, QR не прочитать.")
        refreshStatus()
    }
    private val vpnAsk = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) startService(Intent(this, TunnelService::class.java))
        else AppState.note("Подключение не включено. Сеть телефона не менялась.")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppState.load(this)
        if (!Crypto.ready) AppState.note("Проверка шифрования не прошла. Подключение отключено.")
        if (AppState.crashedBefore) AppState.note("Прошлое подключение оборвалось. Сеть телефона уже обычная.")
        val scroll = ScrollView(this)
        root = col()
        scroll.addView(root)
        scroll.setBackgroundColor(BG)
        setContentView(scroll)
        build()
        ui.post(tick)
    }

    override fun onDestroy() {
        ui.removeCallbacks(tick)
        super.onDestroy()
    }

    private val tick = object : Runnable {
        override fun run() {
            if (drawn != AppState.gen) build()
            else refreshStatus()
            ui.postDelayed(this, 1000)
        }
    }

    private fun build() {
        drawn = AppState.gen
        root.removeAllViews()
        val head = row()
        head.addView(label("Лазейка", 26, INK, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        power = button(if (AppState.enabled) "Отключить" else "Подключить", true)
        power.setOnClickListener { toggle() }
        head.addView(power)
        root.addView(head)
        status = label(if (AppState.enabled) "Подключено" else "Выключено", 18, AMBER, true)
        root.addView(status)
        root.addView(muted("Часы телефона не переключаются. Так время не застрянет, если приложение закроется."))

        root.addView(title("Серверы"))
        if (AppState.servers.isEmpty()) root.addView(muted("Серверов пока нет. Вставьте ключ из кабинета на сайте."))
        for (s in AppState.servers.toList()) {
            val line = row()
            line.addView(label(s.title() + "\n" + s.host(), 15, INK, false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            val del = button("Удалить", false)
            del.setOnClickListener {
                AppState.servers.remove(s)
                AppState.touch(); AppState.save(this); build()
            }
            line.addView(del)
            root.addView(card(line))
        }
        val addRow = row()
        val paste = button("Вставить ключ", true)
        paste.setOnClickListener { pasteKey() }
        val qr = button("Сканировать QR", false)
        qr.setOnClickListener { scanKey() }
        addRow.addView(paste)
        addRow.addView(qr)
        root.addView(addRow)

        root.addView(title("Цепочки"))
        if (AppState.chains.isEmpty()) root.addView(muted("Цепочек пока нет."))
        for (c in AppState.chains.toList()) root.addView(chainCard(c))
        val newer = button("Новая цепочка", true)
        newer.setOnClickListener {
            AppState.addChain(); AppState.save(this); build()
        }
        root.addView(newer)

        root.addView(title("Журнал"))
        logView = label("", 13, MUTED, false)
        logView.typeface = Typeface.MONOSPACE
        root.addView(logView)
        refreshStatus()
    }

    private fun chainCard(c: Chain): View {
        val box = col()
        val head = row()
        head.addView(label(c.name, 16, INK, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val del = button("Удалить", false)
        del.setOnClickListener {
            AppState.chains.remove(c); AppState.touch(); AppState.save(this); build()
        }
        head.addView(del)
        box.addView(head)
        val phase = label(c.phase, 14, AMBER, false)
        phase.tag = "phase-${c.uid}"
        box.addView(phase)
        val rules = AppState.ruleCount(c)
        val entryText = if (rules == 0) "ничего не забирает" else "$rules правил"
        val entry = button("Вход: " + (if (c.fallback) "$entryText, затем остальное" else entryText), false)
        entry.setOnClickListener { editEntry(c) }
        box.addView(entry)
        for (h in c.hops) {
            val line = row()
            line.addView(label(h.domain.ifBlank { "сервер" }, 14, INK, false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            val rm = button("Убрать", false)
            rm.setOnClickListener {
                c.hops.remove(h); AppState.touch(); AppState.save(this); build()
            }
            line.addView(rm)
            box.addView(line)
        }
        val hop = button("Добавить звено", false)
        hop.setOnClickListener { addHop(c) }
        box.addView(hop)
        return card(box)
    }

    private fun refreshStatus() {
        if (!::status.isInitialized) return
        status.text = if (AppState.enabled) "Подключено" else "Выключено"
        if (::power.isInitialized) power.text = if (AppState.enabled) "Отключить" else "Подключить"
        for (c in AppState.chains) {
            val v = root.findViewWithTag<TextView>("phase-${c.uid}")
            if (v != null) v.text = c.phase
        }
        if (::logView.isInitialized) logView.text = AppState.log.takeLast(12).joinToString("\n")
    }

    private fun toggle() {
        if (!Crypto.ready) return
        if (AppState.enabled) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            AppState.enabled = false
            refreshStatus()
            return
        }
        if (AppState.chains.none { it.hops.isNotEmpty() }) {
            AppState.note("Сначала соберите цепочку.")
            refreshStatus()
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) vpnAsk.launch(prep)
        else startService(Intent(this, TunnelService::class.java))
    }

    private fun pasteKey() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip
        val text = clip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty().trim()
        if (text.isEmpty()) {
            AppState.note("Буфер пуст. Скопируйте ключ на сайте.")
            askServer("")
            refreshStatus()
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
            refreshStatus()
            return false
        }
        for (s in list) {
            val i = AppState.servers.indexOfFirst { it.id == s.id && it.slot == s.slot }
            if (i >= 0) AppState.servers[i] = s else AppState.servers.add(s)
        }
        AppState.touch()
        AppState.save(this)
        AppState.note(if (list.size == 1) "Сервер добавлен." else "Серверы добавлены.")
        build()
        return true
    }

    private fun askServer(prefill: String) {
        val edit = edit(prefill, "Ключ сервера из кабинета")
        edit.minLines = 6
        dialog("Добавить сервер", edit) { addServers(edit.text.toString()) }
    }

    private fun editEntry(c: Chain) {
        val box = col()
        box.addView(muted("По одному значению на строку. Строка с # — заметка. Для приложения укажите имя пакета, например com.android.chrome."))
        val apps = edit(c.apps.joinToString("\n"), "Приложения")
        val domains = edit(c.domains.joinToString("\n"), "Домены")
        val ips = edit(c.ips.joinToString("\n"), "IP")
        val rest = CheckBox(this)
        rest.text = "Весь остальной трафик, который не забрали цепочки выше"
        rest.setTextColor(INK)
        rest.isChecked = c.fallback
        box.addView(label("Приложения", 14, INK, true)); box.addView(apps)
        box.addView(label("Домены", 14, INK, true)); box.addView(domains)
        box.addView(label("IP", 14, INK, true)); box.addView(ips)
        box.addView(rest)
        val scroll = ScrollView(this); scroll.addView(box)
        dialog("Вход цепочки", scroll) {
            c.apps = lines(apps); c.domains = lines(domains); c.ips = lines(ips)
            c.fallback = rest.isChecked
            AppState.touch(); AppState.save(this); build()
        }
    }

    private fun addHop(c: Chain) {
        val servers = AppState.servers.toList()
        if (servers.isEmpty()) {
            AppState.note("Сначала добавьте сервер."); refreshStatus(); return
        }
        val names = servers.map { it.title() }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Звено цепочки")
            .setItems(names) { _, which ->
                val s = servers[which]
                val hop = Hop(s.id, s.host(), s.slot)
                hop.choices.add(Choice(s.id, s.host(), s.slot))
                c.hops.add(hop)
                AppState.touch(); AppState.save(this); build()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun lines(e: EditText) = e.text.toString().split('\n').map { it.trim() }.toMutableList()

    private fun dialog(title: String, view: View, ok: () -> Unit) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(view)
            .setPositiveButton("ОК") { _, _ -> ok() }
            .setNegativeButton("Отмена", null)
            .show()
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
        v.setPadding(dp(16), dp(16), dp(16), dp(28))
        return v
    }

    private fun row(): LinearLayout {
        val v = LinearLayout(this)
        v.orientation = LinearLayout.HORIZONTAL
        v.gravity = Gravity.CENTER_VERTICAL
        return v
    }

    private fun title(s: String): TextView {
        val t = label(s, 18, INK, true)
        t.setPadding(0, dp(16), 0, dp(8))
        return t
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
        e.minLines = 3
        e.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        e.setPadding(dp(8), dp(8), dp(8), dp(8))
        return e
    }

    private fun button(text: String, primary: Boolean): Button {
        val b = Button(this)
        b.text = text
        b.isAllCaps = false
        b.setTextColor(if (primary) Color.parseColor("#24180d") else INK)
        b.background = round(if (primary) ACCENT else Color.TRANSPARENT)
        if (!primary) b.background = null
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
    }
}
