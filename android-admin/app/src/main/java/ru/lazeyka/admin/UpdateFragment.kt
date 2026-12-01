package ru.lazeyka.admin

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import androidx.core.content.FileProvider
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.admin.databinding.FragmentUpdateBinding
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Обновление: самой админки (APK с узла, прогресс, проверка sha256/размера,
 * системный установщик через FileProvider) и программы узла (как раньше —
 * узел скачивает обновление и перезапускает службу).
 */
class UpdateFragment : BaseFragment(R.layout.fragment_update) {

    private lateinit var b: FragmentUpdateBinding
    private val handler = Handler(Looper.getMainLooper())
    private var server: Server? = null
    private var adminVersion: AdminAppVersion? = null
    private var downloading = false

    override fun onReady(view: View) {
        b = FragmentUpdateBinding.bind(view)
        b.switchServer.setOnClickListener { pickServer { refresh() } }
        b.check.setOnClickListener { refresh() }
        b.update.setOnClickListener { askUpdate() }
        b.appCheck.setOnClickListener { checkApp() }
        b.appUpdate.setOnClickListener { askAppUpdate() }
        b.appCurrent.text = installedText()
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        b.appCurrent.text = installedText()
        val s = Store.activeServer()
        server = s
        if (s == null) {
            b.serverLabel.text = "Сервер не выбран"
            b.current.text = "—"
            b.source.text = getString(R.string.no_servers)
            b.sourceUrl.text = ""
            b.available.text = ""
            b.update.visibility = View.GONE
            b.appServer.text = ""
            b.appAvailable.text = ""
            b.appUpdate.visibility = View.GONE
            setAppMsg(if (downloading) "Идёт скачивание обновления…" else "")
            return
        }
        b.serverLabel.text = s.name
        b.msg.text = "Проверка…"
        requestWithTrust(s, { Api.version(it) }) { v ->
            if (!isAdded) return@requestWithTrust
            render(v)
        }
        checkApp()
    }

    // ── программа узла ────────────────────────────────────────────────────

    private fun render(v: VersionInfo) {
        b.current.text = v.current.ifBlank { "Неизвестно" }
        b.source.text = if (v.sourceOk && v.source.isNotBlank()) {
            "Версия на сервере обновлений: ${v.source}"
        } else {
            "Сервер обновлений недоступен"
        }
        b.sourceUrl.text = "Источник обновлений (общий для всех серверов): ${v.sourceUrl}"
        if (v.updateAvailable) {
            b.available.text = "Есть новая версия ${v.source}"
            b.available.setTextColor(Ui.color(requireContext(), R.color.warn))
            b.update.visibility = View.VISIBLE
        } else {
            b.available.text = "Новых версий нет — установлена последняя"
            b.available.setTextColor(Ui.color(requireContext(), R.color.ok))
            b.update.visibility = View.GONE
        }
        b.log.text = if (v.updateLog.isEmpty()) {
            "Записей пока нет."
        } else {
            v.updateLog.joinToString("\n") { Fmt.localLogLine(it) }
        }
        b.msg.text = "Проверено " + fileTimeNow()
    }

    private fun askUpdate() {
        val s = server ?: return
        Ui.confirm(
            requireContext(),
            "Обновить программу?",
            "Сервер скачает обновление, проверит его и ненадолго перезапустит службу. База, ключи и доступы сохранятся.",
            "Обновить",
        ) {
            b.msg.text = "Запускаю обновление…"
            load({ Api.update(s); Unit }, {
                if (!isAdded) return@load
                Ui.toast(requireContext(), "Обновление запущено")
                b.msg.text = "Обновление запущено. Жду перезапуска…"
                handler.removeCallbacksAndMessages(null)
                handler.postDelayed({ refresh() }, 10_000)
                handler.postDelayed({ refresh() }, 20_000)
            }, { e ->
                b.msg.text = "Не удалось: " + Ui.errorText(e)
            })
        }
    }

    // ── приложение админки ────────────────────────────────────────────────

    private fun installedText(): String = "Версия ${BuildConfig.VERSION_NAME} (код ${BuildConfig.VERSION_CODE})"

    /** Строка состояния под кнопками: цвет зависит от того, что произошло. */
    private fun setAppMsg(text: String, tone: Int = R.color.muted) {
        if (!isAdded || !::b.isInitialized) return
        b.appMsg.text = text
        b.appMsg.setTextColor(Ui.color(requireContext(), tone))
    }

    private fun checkApp() {
        if (!isAdded || !::b.isInitialized || downloading) return
        val s = Store.activeServer()
        if (s == null) {
            adminVersion = null
            b.appServer.text = ""
            b.appAvailable.text = "Сервер не выбран"
            b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.muted))
            b.appUpdate.visibility = View.GONE
            setAppMsg(
                "Добавьте сервер в разделе «Серверы» — обновление админки берётся с узла.",
            )
            return
        }
        setAppMsg("Проверка обновления приложения…")
        requestWithTrust(
            s,
            { Api.adminAppVersion(it) },
            { v ->
                if (!isAdded) return@requestWithTrust
                renderApp(v)
            },
            { e ->
                if (!isAdded) return@requestWithTrust
                adminVersion = null
                b.appUpdate.visibility = View.GONE
                if (e is Api.ApiException && e.httpCode == 404) {
                    b.appServer.text = ""
                    b.appAvailable.text = "Сервер не раздаёт обновление админки"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.muted))
                    setAppMsg(
                        "Узел пока не раздаёт обновление админки. Обновление появится, когда " +
                            "его выложат на сервер.",
                    )
                } else {
                    b.appServer.text = ""
                    b.appAvailable.text = "Не удалось проверить обновление"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.bad))
                    setAppMsg(Ui.errorText(e), R.color.bad)
                }
            },
        )
    }

    private fun renderApp(v: AdminAppVersion) {
        adminVersion = v
        val newer = v.versionCode > BuildConfig.VERSION_CODE
        val size = if (v.size > 0) " · ${Fmt.bytes(v.size)}" else ""
        b.appServer.text = if (v.version.isNotBlank()) {
            "На сервере: ${v.version} (код ${v.versionCode})$size"
        } else {
            "На сервере: код ${v.versionCode}$size"
        }
        if (newer) {
            b.appAvailable.text = "Есть новая версия ${v.version.ifBlank { "код ${v.versionCode}" }}"
            b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.warn))
            b.appUpdate.visibility = View.VISIBLE
        } else {
            b.appAvailable.text = "Установлена последняя версия"
            b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.ok))
            b.appUpdate.visibility = View.GONE
        }
        setAppMsg("Проверено " + fileTimeNow(), R.color.ok)
    }

    private fun askAppUpdate() {
        val s = Store.activeServer() ?: return
        val v = adminVersion ?: return
        Ui.confirm(
            requireContext(),
            "Обновить приложение?",
            "Скачать версию ${v.version.ifBlank { "код ${v.versionCode}" }} с узла и открыть установщик? " +
                "Файл проверится по размеру и контрольной сумме.",
            "Скачать",
        ) {
            if (canInstall()) downloadAndInstall(s, v) else askInstallPermission()
        }
    }

    /** Android 8+ требует отдельное разрешение «установка из этого приложения».
     *  Если разрешение не объявлено в манифесте, canRequestPackageInstalls()
     *  бросает SecurityException — тогда считаем, что разрешения нет, и
     *  уводим пользователя в настройки, а не падаем. */
    private fun canInstall(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
            runCatching { requireContext().packageManager.canRequestPackageInstalls() }.getOrDefault(false)

    private fun askInstallPermission() {
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Нужно разрешение")
            .setMessage("Чтобы установить обновление, разрешите этому приложению установку программ. Откроются настройки — включите «Разрешить установку из этого источника» и вернитесь сюда.")
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton("Открыть настройки") { _, _ ->
                try {
                    startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${requireContext().packageName}"),
                        ),
                    )
                } catch (_: Exception) {
                    Ui.toast(requireContext(), "Не удалось открыть настройки разрешений")
                }
            }
            .show()
    }

    private fun downloadAndInstall(s: Server, v: AdminAppVersion) {
        if (downloading) return
        downloading = true
        val ctx = requireContext().applicationContext
        val lastPct = AtomicInteger(-2)
        b.appCheck.isEnabled = false
        b.appUpdate.isEnabled = false
        b.appAvailable.text = "Скачивание обновления…"
        b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.muted))
        b.appProgress.visibility = View.VISIBLE
        b.appProgress.progress = 0
        setAppMsg("0%")
        Bg.io {
            try {
                val got = Api.downloadApk(ctx, s, v.apk, v.size) { pct, done ->
                    if (pct != lastPct.get()) {
                        lastPct.set(pct)
                        Bg.ui { if (isAdded) showProgress(pct, done) }
                    }
                }
                // Целостность решает контрольная сумма. Размер из описания —
                // запасная проверка: на узлах поле size одно время расходилось
                // с самим файлом и зря обрывало исправное обновление.
                if (v.sha256.isNotBlank()) {
                    if (!got.sha256.equals(v.sha256.trim(), ignoreCase = true)) {
                        got.file.delete()
                        throw Api.ApiException(
                            "Скачанный файл не совпал с описанием обновления (контрольная сумма). " +
                                "Повторите позже или обновите программу на сервере.",
                        )
                    }
                } else if (v.size > 0 && got.size != v.size) {
                    got.file.delete()
                    throw Api.ApiException(
                        "Скачалось не всё: ${Fmt.bytes(got.size)} из ${Fmt.bytes(v.size)}. Повторите попытку.",
                    )
                }
                Bg.ui {
                    if (!isAdded) return@ui
                    finishDownload()
                    setAppMsg("Файл проверен. Открываю установщик…", R.color.ok)
                    openInstaller(got.file)
                }
            } catch (e: Throwable) {
                Bg.ui {
                    if (!isAdded) return@ui
                    finishDownload()
                    b.appAvailable.text = "Обновление не удалось"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.bad))
                    setAppMsg(Ui.errorText(e), R.color.bad)
                }
            }
        }
    }

    private fun showProgress(pct: Int, done: Long) {
        if (pct >= 0) {
            b.appProgress.progress = pct
            setAppMsg("Скачивание: $pct% · ${Fmt.bytes(done)}")
        } else {
            setAppMsg("Скачивание: ${Fmt.bytes(done)}")
        }
    }

    private fun finishDownload() {
        downloading = false
        if (!::b.isInitialized) return
        b.appProgress.visibility = View.GONE
        b.appCheck.isEnabled = true
        b.appUpdate.isEnabled = true
    }

    /**
     * Намерение установки APK. Обычный ACTION_VIEW на части телефонов
     * открывает не установщик, а выбор программы: на ACTION_VIEW отвечают
     * ещё магазин приложений и файловый менеджер (на realme это было именно
     * так — вместо установки появлялся «чем открыть»). Поэтому, если
     * системный установщик виден среди обработчиков, адресуем запрос ему.
     */
    private fun installerIntent(uri: Uri): Intent {
        val base = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        val candidates = try {
            requireContext().packageManager.queryIntentActivities(base, 0)
        } catch (_: Exception) {
            emptyList()
        }
        val installer = candidates.firstOrNull { ri ->
            val pkg = ri.activityInfo.packageName.lowercase()
            val cls = ri.activityInfo.name.lowercase()
            pkg.contains("packageinstaller") || cls.contains("installstart") ||
                cls.contains("packageinstaller")
        }
        if (installer != null) base.setPackage(installer.activityInfo.packageName)
        return base
    }

    private fun openInstaller(file: File) {
        try {
            val ctx = requireContext()
            val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
            val intent = installerIntent(uri)
            // Явно отдаём право чтения тому, кому запускаем установку.
            intent.`package`?.let { pkg ->
                try {
                    ctx.grantUriPermission(pkg, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                } catch (_: Exception) {
                }
            }
            startActivity(intent)
            setAppMsg("Установщик открыт. Подтвердите установку.", R.color.ok)
        } catch (e: Throwable) {
            b.appAvailable.text = "Не удалось открыть установщик"
            b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.bad))
            setAppMsg(
                "Разрешите установку из этого приложения в настройках телефона и повторите. " +
                    (e.message ?: ""),
                R.color.bad,
            )
        }
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacksAndMessages(null)
    }
}
