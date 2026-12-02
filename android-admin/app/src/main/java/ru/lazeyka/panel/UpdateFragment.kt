package ru.lazeyka.panel

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.view.View
import androidx.core.content.FileProvider
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.panel.databinding.FragmentUpdateBinding
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * «Обновление»: две независимые вещи в одном разделе — сама админка (APK с
 * узла, прогресс, проверка sha256/размера, передача системному установщику) и
 * программа узла (узел скачивает обновление и перезапускает службу). Кнопки
 * подписаны явно: «…админку» и «…программу узла», чтобы их нельзя было
 * перепутать.
 *
 * Админка ставит обновление сама — той же схемой, что клиентское приложение
 * ru.lazeyka.app: APK качается в cacheDir/update, отдаётся через FileProvider
 * и открывается ACTION_VIEW на application/vnd.android.package-archive. Для
 * этого в манифесте есть REQUEST_INSTALL_PACKAGES. Если системный установщик
 * почему-то не открылся, файл кладётся в «Загрузки» — прежнее поведение
 * остаётся запасным путём.
 */
class UpdateFragment : BaseFragment(R.layout.fragment_update) {

    private lateinit var b: FragmentUpdateBinding
    private val handler = Handler(Looper.getMainLooper())
    private var server: Server? = null
    private var adminVersion: AdminAppVersion? = null
    private var downloading = false

    override fun onReady(view: View) {
        b = FragmentUpdateBinding.bind(view)
        b.check.setOnClickListener { refresh() }
        b.update.setOnClickListener { askUpdate() }
        // Как в клиенте: одна кнопка на карточку. Если на узле есть версия
        // поновее — она ставит её, иначе просто проверяет обновление.
        b.appCheck.setOnClickListener {
            if (!downloading && (adminVersion?.versionCode ?: 0) > BuildConfig.VERSION_CODE) {
                askAppUpdate()
            } else {
                checkApp()
            }
        }
        b.appUpdate.setOnClickListener { askAppUpdate() }
        // Вторая кнопка в карточке не нужна: её работу делает «Обновить».
        b.appUpdate.visibility = View.GONE
        b.appOpenDownloads.setOnClickListener { openDownloads() }
        b.appUpdate.text = "Установить"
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

    private fun installedText(): String = "Версия ${BuildConfig.VERSION_NAME} (сборка ${BuildConfig.VERSION_CODE})"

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
            "На сервере: ${v.version} (сборка ${v.versionCode})$size"
        } else {
            "На сервере: сборка ${v.versionCode}$size"
        }
        if (newer) {
            b.appAvailable.text = "Есть новая версия ${v.version.ifBlank { "сборка ${v.versionCode}" }}"
            b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.warn))
            // Отдельную кнопку не показываем — её роль играет «Обновить».
            b.appUpdate.visibility = View.GONE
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
            "Обновить админку?",
            "Скачать версию ${v.version.ifBlank { "сборка ${v.versionCode}" }} с узла и установить её? " +
                "Файл проверится по контрольной сумме, после чего откроется системный установщик — " +
                "останется подтвердить установку.",
            "Обновить",
        ) {
            downloadAndInstall(s, v)
        }
    }

    private fun downloadAndInstall(s: Server, v: AdminAppVersion) {
        if (downloading) return
        downloading = true
        val ctx = requireContext().applicationContext
        val lastPct = AtomicInteger(-2)
        b.appCheck.isEnabled = false
        b.appUpdate.isEnabled = false
        b.appOpenDownloads.visibility = View.GONE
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
                // Дальше — установка. startActivity из фонового потока можно,
                // но флаг NEW_TASK в интенте обязателен (он там есть).
                val opened = try {
                    openInstaller(ctx, got.file)
                    true
                } catch (_: Throwable) {
                    false
                }
                if (!opened) {
                    // Запасной путь: кладём файл в «Загрузки», как раньше.
                    val name = savedFileName(v)
                    saveToDownloads(ctx, got.file, name)
                    got.file.delete()
                    Bg.ui {
                        if (!isAdded) return@ui
                        finishDownload()
                        b.appAvailable.text = "Файл сохранён в «Загрузки»"
                        b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.ok))
                        b.appOpenDownloads.visibility = View.VISIBLE
                        setAppMsg(
                            "Установщик не открылся. Файл сохранён в «Загрузки»: $name\n" +
                                "Разрешите установку из этой программы в настройках телефона и откройте файл.",
                            R.color.warn,
                        )
                        Ui.toast(requireContext(), "Файл сохранён в «Загрузки»")
                    }
                    return@io
                }
                Bg.ui {
                    if (!isAdded) return@ui
                    finishDownload()
                    b.appAvailable.text = "Открыт системный установщик"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.ok))
                    setAppMsg(
                        "Подтвердите установку в системном окне. Если система просит разрешение " +
                            "«Установка неизвестных приложений», включите его для этой программы и повторите.",
                        R.color.ok,
                    )
                }
            } catch (e: Throwable) {
                Bg.ui {
                    if (!isAdded) return@ui
                    finishDownload()
                    b.appAvailable.text = "Обновить не удалось"
                    b.appAvailable.setTextColor(Ui.color(requireContext(), R.color.bad))
                    setAppMsg(Ui.errorText(e), R.color.bad)
                }
            }
        }
    }

    /**
     * Отдать скачанный APK системному установщику: FileProvider + ACTION_VIEW
     * на application/vnd.android.package-archive. Ровно так же это делает
     * клиентское приложение (Updater.install). Бросит исключение, если
     * открыть установщик не удалось, — вызывающий сохранит файл в «Загрузки».
     */
    private fun openInstaller(ctx: Context, file: File) {
        val uri: Uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(intent)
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

    private fun savedFileName(v: AdminAppVersion): String {
        val version = v.version.ifBlank { "code-${v.versionCode}" }.replace(Regex("[^0-9A-Za-z._-]"), "-")
        return "lazeyka-panel-$version.apk"
    }

    /**
     * Кладёт скачанный APK в общую папку «Загрузки», чтобы человек мог открыть
     * его из файлового менеджера. На Android 10+ — через MediaStore (без
     * разрешений на хранилище), на более старых — прямо в каталог.
     */
    private fun saveToDownloads(ctx: Context, src: File, name: String): Uri? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, "application/vnd.android.package-archive")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val resolver = ctx.contentResolver
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw Api.ApiException("Не удалось создать файл в «Загрузках».")
            try {
                resolver.openOutputStream(uri)?.use { out ->
                    src.inputStream().use { input -> input.copyTo(out, 64 * 1024) }
                } ?: throw Api.ApiException("Не удалось записать файл в «Загрузки».")
            } catch (e: Throwable) {
                runCatching { resolver.delete(uri, null, null) }
                throw e
            }
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
            return uri
        }
        @Suppress("DEPRECATION")
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!dir.exists() && !dir.mkdirs()) throw Api.ApiException("Не удалось открыть папку «Загрузки».")
        val dst = File(dir, name)
        src.inputStream().use { input -> dst.outputStream().use { out -> input.copyTo(out, 64 * 1024) } }
        return Uri.fromFile(dst)
    }

    /** Открыть системный экран «Загрузки» — оттуда файл устанавливают вручную. */
    private fun openDownloads() {
        val intents = listOf(
            Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            Intent(Intent.ACTION_VIEW)
                .setDataAndType(
                    Uri.parse("content://com.android.externalstorage.documents/root/primary"),
                    "vnd.android.document/root",
                )
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        for (i in intents) {
            try {
                startActivity(i)
                return
            } catch (_: Throwable) {
            }
        }
        Ui.toast(requireContext(), "Откройте файловый менеджер и раздел «Загрузки»")
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacksAndMessages(null)
    }

    private companion object {
        const val TAG = "UpdateFragment"
    }
}
