package ru.lazeyka.admin

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import androidx.core.content.IntentCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.admin.databinding.FragmentUpdateBinding
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * «Обновления»: две независимые вещи в одном разделе — сама админка (APK с
 * узла, прогресс, проверка sha256/размера, установка через штатный
 * PackageInstaller Session API) и программа узла (узел скачивает обновление и
 * перезапускает службу). Кнопки подписаны явно: «…админки» и «…программу
 * узла», чтобы их нельзя было перепутать.
 *
 * Установка идёт сессией установщика: приложение пишет APK прямо в сессию
 * PackageInstaller и не отдаёт файл наружу — ни FileProvider, ни
 * ACTION_VIEW на «пакет APK» не нужны, поэтому в манифесте нет ни <queries>,
 * ни провайдера.
 */
class UpdateFragment : BaseFragment(R.layout.fragment_update) {

    private lateinit var b: FragmentUpdateBinding
    private val handler = Handler(Looper.getMainLooper())
    private var server: Server? = null
    private var adminVersion: AdminAppVersion? = null
    private var downloading = false

    /** Приёмник итога сессии PackageInstaller; живёт, пока живёт экран. */
    private var installReceiver: BroadcastReceiver? = null

    /** Номер текущей сессии установки; -1 — сессии нет. Пишется из фона. */
    @Volatile
    private var installSessionId = -1

    override fun onReady(view: View) {
        b = FragmentUpdateBinding.bind(view)
        b.check.setOnClickListener { refresh() }
        b.update.setOnClickListener { askUpdate() }
        b.appCheck.setOnClickListener { checkApp() }
        b.appUpdate.setOnClickListener { askAppUpdate() }
        b.appCurrent.text = installedText()
        registerInstallReceiver()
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
            "Обновить программу узла?",
            "Сервер скачает обновление, проверит его и ненадолго перезапустит службу. База, ключи и доступы сохранятся.",
            "Обновить программу узла",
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
        // Метка о только что установленном обновлении важнее строки «проверено»:
        // после перезапуска приложения человек должен увидеть, что всё встало.
        checkInstalledAfterUpdate()
    }

    private fun askAppUpdate() {
        val s = Store.activeServer() ?: return
        val v = adminVersion ?: return
        Ui.confirm(
            requireContext(),
            "Обновить админку?",
            "Скачать версию ${v.version.ifBlank { "код ${v.versionCode}" }} с узла и установить? " +
                "Файл проверится по размеру и контрольной сумме, установку вы подтвердите сами.",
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
                    setAppMsg("Файл проверен. Передаю установщику…", R.color.ok)
                    b.appAvailable.text = "Установка…"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.muted))
                }
                // Пишем APK в сессию установщика; дальше итог придёт в
                // приёмник (подтверждение установки, успех или ошибка).
                installApk(ctx, got.file, v.versionCode)
                got.file.delete()
                // Сессия передана установщику — шкалу убираем. Кнопки вернём
                // здесь же, чтобы экран не остался заблокированным, если итог
                // от установщика не придёт (например, процесс обновят).
                Bg.ui { if (isAdded) finishDownload() }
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

    // ── установка через PackageInstaller ──────────────────────────────────

    /**
     * Приёмник итога сессии установки. Регистрируется динамически и не
     * экспортируется: рассылку шлёт наш же PendingIntent, поэтому наружу
     * приёмник открывать незачем.
     */
    private fun registerInstallReceiver() {
        if (installReceiver != null) return
        val ctx = requireContext().applicationContext
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == ACTION_INSTALL_RESULT) handleInstallStatus(intent)
            }
        }
        val filter = IntentFilter(ACTION_INSTALL_RESULT)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ctx.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            ctx.registerReceiver(receiver, filter)
        }
        installReceiver = receiver
    }

    private fun unregisterInstallReceiver() {
        val receiver = installReceiver ?: return
        installReceiver = null
        runCatching { requireContext().applicationContext.unregisterReceiver(receiver) }
    }

    /**
     * Итог сессии установки: подтверждение пользователя, успех или ошибка.
     * Приходит от системного установщика через наш PendingIntent.
     */
    private fun handleInstallStatus(intent: Intent) {
        val sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        // Итог чужой сессии (если он когда-нибудь придёт) экрану не интересен.
        if (installSessionId >= 0 && sessionId >= 0 && sessionId != installSessionId) return
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> showInstallConfirm(intent)
            PackageInstaller.STATUS_SUCCESS -> showInstallSuccess()
            else -> showInstallFailure(status, message)
        }
    }

    /**
     * Установка скачанного APK штатной сессией PackageInstaller: приложение
     * пишет файл прямо в сессию установщика и не отдаёт его наружу. Поэтому
     * не нужны ни FileProvider, ни ACTION_VIEW на «пакет APK», ни <queries> —
     * именно эта связка и давала системе профиль «загрузчика APK».
     *
     * Метод выполняется в фоновом потоке (Bg.io): пишет файл в сессию, поэтому
     * контекст приходит параметром, а не через requireContext().
     */
    private fun installApk(ctx: Context, file: File, versionCode: Int) {
        val installer = ctx.packageManager.packageInstaller
        var sessionId = -1
        try {
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setAppPackageName(ctx.packageName)
            params.setSize(file.length())
            sessionId = installer.createSession(params)
            installSessionId = sessionId
            val session = installer.openSession(sessionId)
            try {
                session.openWrite("admin-update.apk", 0, file.length()).use { out ->
                    file.inputStream().use { input -> input.copyTo(out, 64 * 1024) }
                    session.fsync(out)
                }
                // При обновлении самой себя система убивает процесс, поэтому
                // сообщение об успехе покажем при следующем запуске. Метку
                // пишем синхронно: процесс может умереть сразу после commit.
                installPrefs(ctx).edit().putInt(KEY_INSTALLING_CODE, versionCode).commit()
                session.commit(resultIntent(ctx, sessionId).intentSender)
            } finally {
                runCatching { session.close() }
            }
        } catch (e: Throwable) {
            installSessionId = -1
            if (sessionId >= 0) runCatching { installer.abandonSession(sessionId) }
            throw e
        }
    }

    /** PendingIntent на итог сессии; mutable нужен установщику для extras. */
    private fun resultIntent(ctx: Context, sessionId: Int): PendingIntent {
        val intent = Intent(ACTION_INSTALL_RESULT).setPackage(ctx.packageName)
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            flags = flags or PendingIntent.FLAG_MUTABLE
        }
        return PendingIntent.getBroadcast(ctx, sessionId, intent, flags)
    }

    /** Система просит показать окно подтверждения установки. */
    private fun showInstallConfirm(intent: Intent) {
        val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
        if (confirm == null) {
            showInstallFailure(PackageInstaller.STATUS_FAILURE, "установщик не прислал окно подтверждения")
            return
        }
        try {
            confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(confirm)
            if (isAdded && ::b.isInitialized) {
                setAppMsg("Подтвердите установку в открывшемся окне.", R.color.ok)
            }
        } catch (e: Throwable) {
            showInstallFailure(PackageInstaller.STATUS_FAILURE, e.message ?: "не удалось открыть подтверждение")
        }
    }

    private fun showInstallSuccess() {
        installSessionId = -1
        clearInstallMarker()
        if (!isAdded || !::b.isInitialized) return
        finishDownload()
        b.appAvailable.text = "Обновление установлено"
        b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.ok))
        setAppMsg("Обновление установлено. Откройте админку заново.", R.color.ok)
    }

    private fun showInstallFailure(status: Int, message: String?) {
        installSessionId = -1
        clearInstallMarker()
        if (!isAdded || !::b.isInitialized) return
        finishDownload()
        b.appAvailable.text = "Установка не удалась"
        b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.bad))
        setAppMsg(installErrorText(status, message), R.color.bad)
    }

    /** Понятный текст вместо кода статуса PackageInstaller. */
    private fun installErrorText(status: Int, message: String?): String {
        val reason = when (status) {
            PackageInstaller.STATUS_FAILURE_BLOCKED ->
                "система заблокировала установку — разрешите установку из этого приложения"
            PackageInstaller.STATUS_FAILURE_ABORTED -> "установка отменена"
            PackageInstaller.STATUS_FAILURE_CONFLICT ->
                "конфликт версий — установленная версия новее или подписана другим ключом"
            PackageInstaller.STATUS_FAILURE_STORAGE -> "на телефоне не хватило места"
            PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "файл не подходит этому телефону"
            PackageInstaller.STATUS_FAILURE_INVALID -> "файл обновления повреждён"
            else -> "установщик вернул ошибку $status"
        }
        val detail = message?.trim().orEmpty()
        return "Установка не удалась: $reason." + if (detail.isEmpty()) "" else " ($detail)"
    }

    /**
     * После обновления самой себя процесс убивается, и сообщение об успехе
     * из приёмника увидеть нельзя. Поэтому метка «ставили версию N» хранится
     * в настройках: при следующем запуске экран сам скажет, что обновление
     * установилось.
     */
    private fun checkInstalledAfterUpdate() {
        if (!isAdded || !::b.isInitialized) return
        val prefs = installPrefs(requireContext())
        val wanted = prefs.getInt(KEY_INSTALLING_CODE, 0)
        if (wanted <= 0) return
        val installed = try {
            @Suppress("DEPRECATION")
            requireContext().packageManager
                .getPackageInfo(requireContext().packageName, 0).versionCode
        } catch (_: Throwable) {
            return
        }
        if (installed >= wanted) {
            clearInstallMarker()
            setAppMsg(
                "Обновление установлено: версия ${BuildConfig.VERSION_NAME} (код $installed).",
                R.color.ok,
            )
            // Подпись переживает перезагрузку экрана, а сообщение ниже может
            // смениться результатом проверки версии — поэтому ещё и тост.
            if (isAdded) Ui.toast(requireContext(), "Админка обновлена до $installed")
        }
    }

    private fun installPrefs(ctx: Context) =
        ctx.getSharedPreferences(PREFS_INSTALL, Context.MODE_PRIVATE)

    private fun clearInstallMarker() {
        if (!isAdded) return
        runCatching { installPrefs(requireContext()).edit().remove(KEY_INSTALLING_CODE).apply() }
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacksAndMessages(null)
    }

    override fun onDestroyView() {
        unregisterInstallReceiver()
        super.onDestroyView()
    }

    private companion object {
        const val ACTION_INSTALL_RESULT = "ru.lazeyka.admin.INSTALL_RESULT"
        const val PREFS_INSTALL = "admin_install"
        const val KEY_INSTALLING_CODE = "installing_version_code"
    }
}
