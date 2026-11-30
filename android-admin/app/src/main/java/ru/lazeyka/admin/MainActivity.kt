package ru.lazeyka.admin

import android.content.res.Configuration
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.drawerlayout.widget.DrawerLayout
import androidx.fragment.app.Fragment
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.navigation.NavigationView
import ru.lazeyka.admin.databinding.ActivityMainBinding
import java.io.File

class MainActivity : AppCompatActivity() {

    private lateinit var b: ActivityMainBinding
    private var currentScreen = R.id.nav_dashboard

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
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)
        setSupportActionBar(b.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(false)
        // Иконку меню ставим после setSupportActionBar: иначе ActionBar
        // может затереть navigationIcon из разметки.
        b.toolbar.setNavigationIcon(R.drawable.ic_menu)
        androidx.appcompat.content.res.AppCompatResources.getDrawable(this, R.drawable.ic_menu)?.let { d ->
            val tinted = androidx.core.graphics.drawable.DrawableCompat.wrap(d.mutate())
            androidx.core.graphics.drawable.DrawableCompat.setTint(tinted, Ui.color(this, R.color.text))
            b.toolbar.navigationIcon = tinted
        }
        b.toolbar.setNavigationOnClickListener { b.drawer.openDrawer(b.nav) }
        b.drawer.addDrawerListener(object : DrawerLayout.SimpleDrawerListener() {
            override fun onDrawerOpened(drawerView: android.view.View) {
                paintHeader()
            }
        })
        b.nav.setNavigationItemSelectedListener { item ->
            b.drawer.closeDrawers()
            openScreen(item.itemId)
            true
        }
        handleImport()
        applyIntentExtras(intent)
        paintHeader()
        val initial = if (savedInstanceState != null) currentScreen else R.id.nav_dashboard
        openScreen(initial, force = true)
        pendingScreen?.let { openScreen(it) }
    }

    /**
     * Отладочные переходы: `adb shell am start -n ru.lazeyka.admin/.MainActivity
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
            "logs" -> R.id.nav_logs
            "update" -> R.id.nav_update
            "config" -> R.id.nav_config
            "filter" -> R.id.nav_filter
            "servers" -> R.id.nav_servers
            "webaccess" -> R.id.nav_webaccess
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
        val fragment: Fragment = when (id) {
            R.id.nav_servers -> ServersFragment()
            R.id.nav_clients -> ClientsFragment()
            R.id.nav_connections -> ConnectionsFragment()
            R.id.nav_logs -> LogsFragment()
            R.id.nav_update -> UpdateFragment()
            R.id.nav_config -> ConfigFragment()
            R.id.nav_filter -> FilterFragment()
            R.id.nav_webaccess -> WebAccessFragment()
            else -> DashboardFragment()
        }
        val title = when (id) {
            R.id.nav_servers -> getString(R.string.nav_servers)
            R.id.nav_clients -> getString(R.string.nav_clients)
            R.id.nav_connections -> getString(R.string.nav_connections)
            R.id.nav_logs -> getString(R.string.nav_logs)
            R.id.nav_update -> getString(R.string.nav_update)
            R.id.nav_config -> getString(R.string.nav_config)
            R.id.nav_filter -> getString(R.string.nav_filter)
            R.id.nav_webaccess -> getString(R.string.nav_webaccess)
            else -> getString(R.string.nav_dashboard)
        }
        b.toolbar.title = title
        paintSubtitle()
        b.nav.setCheckedItem(if (id == R.id.nav_dashboard) R.id.nav_dashboard else id)
        supportFragmentManager.beginTransaction()
            .setReorderingAllowed(true)
            .replace(R.id.content, fragment)
            .commitAllowingStateLoss()
    }

    fun paintSubtitle() {
        val servers = Store.servers()
        val active = Store.activeServer()
        val subtitle = when {
            (currentScreen == R.id.nav_dashboard || currentScreen == R.id.nav_connections) && servers.size > 1 ->
                "Все серверы · ${servers.size}"
            active != null -> active.name
            else -> "Серверов нет"
        }
        b.toolbar.subtitle = subtitle
        b.toolbar.setSubtitleTextColor(Ui.color(this, R.color.muted))
        paintHeader()
    }

    private fun paintHeader() {
        b.nav.getHeaderView(0).findViewById<android.widget.TextView>(R.id.nav_sub)?.text =
            Store.activeServer()?.let { "${it.name} · ${it.host}" } ?: getString(R.string.all_servers)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.main, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.itemId) {
            R.id.action_switch_server -> {
                val servers = Store.servers()
                if (servers.isEmpty()) {
                Ui.toast(this, "Серверов нет — добавьте в разделе «Серверы»")
                    return true
                }
                val active = Store.activeId()
                val names = servers.map { (if (it.id == active) "● " else "○ ") + it.name + " · " + it.host }.toTypedArray()
                MaterialAlertDialogBuilder(this)
                    .setTitle("Активный сервер")
                    .setItems(names) { _, which ->
                        Store.setActiveId(servers[which].id)
                        paintSubtitle()
                        (supportFragmentManager.findFragmentById(R.id.content) as? BaseFragment)?.refresh()
                    }
                    .show()
                return true
            }
            R.id.action_theme -> {
                showThemeDialog()
                return true
            }
        }
        return super.onOptionsItemSelected(item)
    }

    private fun showThemeDialog() {
        val modes = arrayOf("Как в системе", "Светлая", "Тёмная")
        MaterialAlertDialogBuilder(this)
            .setTitle("Тема оформления")
            .setSingleChoiceItems(modes, Store.themeMode()) { d, which ->
                Store.setThemeMode(which)
                d.dismiss()
                applyThemeMode(which)
                recreate()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onBackPressed() {
        if (b.drawer.isDrawerOpen(b.nav)) {
            b.drawer.closeDrawers()
            return
        }
        if (currentScreen != R.id.nav_dashboard) {
            openScreen(R.id.nav_dashboard)
            return
        }
        super.onBackPressed()
    }

    override fun onResume() {
        super.onResume()
        paintSubtitle()
    }
}
