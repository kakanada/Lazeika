package ru.lazeyka.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Обновление приложения с того же сервера, что обновляет узлы (третий узел,
 * 45.83.26.150 / llight3d.ru). Источник и пути повторяют серверную
 * автообновлялку (`/api/v1/version`, `/api/v1/release`), только для APK.
 *
 * Ожидаемые эндпоинты на узле (сейчас их нет, их нужно добавить в server.cpp):
 *
 *   GET /api/v1/app/version   — JSON
 *       {"app":"lazeyka-android","version":"0.4","version_code":4,
 *        "apk":"/api/v1/app/release.apk","sha256":"<hex>","size":12345678}
 *   GET /api/v1/app/release.apk — сам APK (application/vnd.android.package-archive)
 *
 * `apk` может быть и полным https-адресом. Если поля `sha256` нет, проверка
 * контрольной суммы пропускается. APK должен быть подписан тем же ключом, что
 * и установленный: иначе Android откажется ставить обновление.
 */
object Updater {
    // Тот же источник, что у обновления серверов: третий узел.
    private const val BASE = "https://llight3d.ru:18443"
    private const val VERSION_PATH = "/api/v1/app/version"
    private const val APK_PATH = "/api/v1/app/release.apk"
    private const val FILE_NAME = "lazeyka-update.apk"

    data class Info(
        val versionName: String,
        val versionCode: Int,
        val apkUrl: String,
        val sha256: String,
        val size: Long
    )

    class UpdateError(message: String) : Exception(message)

    /** Версия на сервере новее текущей; null — обновляться не нужно. */
    fun check(currentVersionCode: Int): Info? {
        val text = try {
            getText(BASE + VERSION_PATH)
        } catch (e: UpdateError) {
            throw e
        } catch (_: Exception) {
            throw UpdateError("Нет связи с сервером обновлений. Проверьте интернет и повторите.")
        }
        val json = try {
            JSONObject(text)
        } catch (_: Exception) {
            throw UpdateError("Сервер обновлений ответил непонятно. Попробуйте позже.")
        }
        val code = json.optInt("version_code", 0)
        val name = json.optString("version").ifBlank { if (code > 0) "код $code" else "" }
        if (code <= 0) {
            throw UpdateError("Сервер обновлений не сообщил номер версии приложения.")
        }
        if (code <= currentVersionCode) return null
        val apk = json.optString("apk").ifBlank { APK_PATH }
        val url = if (apk.startsWith("http://") || apk.startsWith("https://")) apk else BASE + apk
        return Info(name, code, url, json.optString("sha256"), json.optLong("size", 0L))
    }

    /**
     * Скачать APK во временный файл. progress(процент, килобайты), процент -1,
     * если сервер не сообщил размер.
     */
    fun download(ctx: Context, info: Info, progress: (Int, Int) -> Unit): File {
        val conn = try {
            open(info.apkUrl)
        } catch (_: Exception) {
            throw UpdateError("Не удалось подключиться к серверу обновлений.")
        }
        try {
            val code = conn.responseCode
            if (code == 404) throw UpdateError("На сервере нет файла обновления.")
            if (code != 200) throw UpdateError("Сервер обновлений ответил ошибкой $code.")
            val total = conn.contentLengthLong.takeIf { it > 0 } ?: info.size
            val dir = File(ctx.cacheDir, "update")
            if (!dir.exists() && !dir.mkdirs()) throw UpdateError("Не удалось создать папку для обновления.")
            val tmp = File(dir, FILE_NAME)
            val digest = MessageDigest.getInstance("SHA-256")
            var done = 0L
            val buf = ByteArray(16 * 1024)
            try {
                conn.inputStream.use { input ->
                    FileOutputStream(tmp).use { out ->
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            out.write(buf, 0, n)
                            digest.update(buf, 0, n)
                            done += n
                            if (total > 0 && done > total + 4096) {
                                throw UpdateError("Файл обновления больше заявленного размера.")
                            }
                            val pct = if (total > 0) ((done * 100) / total).toInt() else -1
                            progress(pct, (done / 1024).toInt())
                        }
                    }
                }
            } catch (e: UpdateError) {
                tmp.delete()
                throw e
            } catch (_: Exception) {
                tmp.delete()
                throw UpdateError("Скачивание прервалось. Попробуйте ещё раз.")
            }
            if (total > 0 && done != total) {
                tmp.delete()
                throw UpdateError("Скачалось не всё. Попробуйте ещё раз.")
            }
            if (info.sha256.isNotBlank()) {
                val hash = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
                if (!hash.equals(info.sha256.trim(), true)) {
                    tmp.delete()
                    throw UpdateError("Файл обновления повреждён (не совпала контрольная сумма).")
                }
            }
            return tmp
        } finally {
            conn.disconnect()
        }
    }

    /** Открыть системный установщик через FileProvider. */
    fun install(ctx: Context, file: File) {
        val uri: Uri = try {
            FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
        } catch (_: Exception) {
            throw UpdateError("Не удалось подготовить файл к установке.")
        }
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            ctx.startActivity(intent)
        } catch (_: Exception) {
            throw UpdateError("Не удалось открыть установщик. Разрешите установку из этого приложения в настройках телефона.")
        }
    }

    private fun getText(url: String): String {
        val conn = open(url)
        try {
            val code = conn.responseCode
            if (code == 404) {
                throw UpdateError("Сервер обновлений не сообщает версию приложения.")
            }
            if (code != 200) throw UpdateError("Сервер обновлений ответил кодом $code.")
            return conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun open(url: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 8000
        conn.readTimeout = 15000
        conn.instanceFollowRedirects = true
        conn.setRequestProperty("User-Agent", "Lazeyka/" + BuildConfig.VERSION_NAME)
        conn.setRequestProperty("Accept", "*/*")
        return conn
    }
}
