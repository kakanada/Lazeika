package ru.lazeyka.admin

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import java.net.URL

/**
 * HTTP-клиент админ-API. Работает по HTTPS на :18443.
 *
 * Сертификаты узлов — Let's Encrypt или самоподписанные, поэтому вместо
 * проверки цепочки до корневого ЦС применяется pinning (TOFU):
 * при первом подключении отпечаток SHA-256 листового сертификата спрашивается
 * у пользователя и сохраняется в EncryptedSharedPreferences. Дальше любой
 * другой сертификат считается подменой. Проверка имени хоста при этом
 * отключена: узлы принимают подключение по IP, а сертификат выписан на домен.
 */
object Api {
    class ApiException(message: String, val httpCode: Int = 0) : Exception(message)
    class PinRequired(val fingerprint: String) : Exception("Нужно подтвердить сертификат")
    class PinMismatch(val fingerprint: String) : Exception("Сертификат сервера изменился")

    private const val CONNECT_TIMEOUT = 10_000
    private const val READ_TIMEOUT = 30_000

    fun settings(server: Server): JSONObject = JSONObject(call(server, "GET", "/admin/api/settings", null))

    fun dashboard(server: Server): Dashboard =
        Dashboard.fromJson(JSONObject(call(server, "GET", "/admin/api/dashboard", null)))

    fun clients(server: Server): List<Client> {
        val arr = JSONArray(call(server, "GET", "/admin/api/clients", null))
        val out = ArrayList<Client>()
        for (i in 0 until arr.length()) arr.optJSONObject(i)?.let { out.add(Client.fromJson(it)) }
        return out
    }

    fun log(server: Server): List<LogEntry> {
        val arr = JSONArray(call(server, "GET", "/admin/api/log", null))
        val out = ArrayList<LogEntry>()
        for (i in 0 until arr.length()) arr.optJSONObject(i)?.let { out.add(LogEntry.fromJson(it)) }
        return out
    }

    fun version(server: Server): VersionInfo =
        VersionInfo.fromJson(JSONObject(call(server, "GET", "/admin/api/version", null)))

    fun update(server: Server) {
        call(server, "POST", "/admin/api/update", "{}")
    }

    fun filter(server: Server): FilterInfo =
        FilterInfo.fromJson(JSONObject(call(server, "GET", "/admin/api/filter", null)))

    fun saveFilter(server: Server, f: FilterInfo) {
        val body = JSONObject()
            .put("pass_domains", f.passDomains)
            .put("pass_ips", f.passIps)
            .put("exit_domains", f.exitDomains)
            .put("exit_ips", f.exitIps)
        call(server, "POST", "/admin/api/filter", body.toString())
    }

    /** Возвращает выданные ключи слотов. */
    fun createClient(server: Server, username: String, password: String, note: String, slots: Int): List<String> {
        val body = JSONObject()
            .put("username", username)
            .put("password", password)
            .put("note", note)
            .put("slots", slots.coerceAtLeast(1))
        val out = JSONObject(call(server, "POST", "/admin/api/clients", body.toString()))
        return keysOf(out)
    }

    fun addSlots(server: Server, clientId: Long, count: Int): List<String> {
        val body = JSONObject().put("client_id", clientId).put("slots", count.coerceAtLeast(1))
        val out = JSONObject(call(server, "POST", "/admin/api/slots", body.toString()))
        return keysOf(out)
    }

    fun deleteSlot(server: Server, publicId: String) {
        call(server, "POST", "/admin/api/slots/delete", JSONObject().put("public_id", publicId).toString())
    }

    fun deleteClient(server: Server, id: Long) {
        call(server, "POST", "/admin/api/clients/delete", JSONObject().put("id", id).toString())
    }

    /**
     * Переименование подключения админом и админская заметка (сервер 0.5.6+).
     * Меняются только admin_label/admin_note; label пользователя не трогаем.
     * null — поле не отправляется, пустая строка — снимает подпись.
     */
    fun setSlotLabel(server: Server, publicId: String, adminLabel: String, adminNote: String) {
        val body = JSONObject()
            .put("public_id", publicId)
            .put("admin_label", adminLabel)
            .put("admin_note", adminNote)
        call(server, "POST", "/admin/api/clients/label", body.toString())
    }

    private fun keysOf(o: JSONObject): List<String> {
        val out = ArrayList<String>()
        val arr = o.optJSONArray("keys") ?: JSONArray()
        for (i in 0 until arr.length()) out.add(arr.optString(i))
        return out
    }

    private fun call(server: Server, method: String, path: String, body: String?): String {
        val ctx = sslContext(server)
        var conn: HttpsURLConnection? = null
        try {
            val url = URL("${server.baseUrl}$path")
            conn = url.openConnection() as HttpsURLConnection
            conn.sslSocketFactory = ctx.socketFactory
            conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
            conn.connectTimeout = CONNECT_TIMEOUT
            conn.readTimeout = READ_TIMEOUT
            conn.requestMethod = method
            conn.setRequestProperty("X-API-Key", server.apiKey)
            conn.setRequestProperty("Accept", "application/json")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val text = (if (code in 200..299) conn.inputStream else conn.errorStream)?.use {
                BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText()
            } ?: ""
            if (code in 200..299) return text
            if (code == 401) throw ApiException("Ключ доступа не подошёл. Проверьте ключ сервера.", code)
            throw ApiException(humanError(code, text), code)
        } catch (e: ApiException) {
            throw e
        } catch (e: Exception) {
            findCause<PinRequired>(e)?.let { throw it }
            findCause<PinMismatch>(e)?.let { throw it }
            throw ApiException(networkError(server, e))
        } finally {
            conn?.disconnect()
        }
    }

    private fun humanError(code: Int, text: String): String {
        val body = text.trim()
        val detail = when {
            body.isEmpty() -> ""
            body.startsWith("{") -> {
                try {
                    JSONObject(body).optString("error")
                } catch (_: Exception) {
                    body
                }
            }
            else -> body
        }
        val prefix = when (code) {
            400 -> "Сервер отклонил запрос"
            403 -> "Доступ запрещён"
            404 -> "Сервер не поддерживает это действие (возможно, старая версия программы)"
            429 -> "Слишком много попыток входа"
            in 500..599 -> "Ошибка на сервере"
            else -> "Ошибка $code"
        }
        return if (detail.isBlank()) prefix else "$prefix: $detail"
    }

    private fun networkError(server: Server, e: Exception): String = when (e) {
        is UnknownHostException -> "Адрес «${server.host}» не найден."
        is SocketTimeoutException -> "Сервер ${server.host}:${server.port} не ответил вовремя."
        is ConnectException -> "Не удалось подключиться к ${server.host}:${server.port}."
        is javax.net.ssl.SSLHandshakeException -> "Не удалось установить защищённое соединение: ${e.message ?: "ошибка рукопожатия"}."
        else -> e.message ?: e.javaClass.simpleName
    }

    private inline fun <reified T : Throwable> findCause(t: Throwable?): T? {
        var c = t
        var guard = 0
        while (c != null && guard < 12) {
            if (c is T) return c
            c = c.cause
            guard++
        }
        return null
    }

    private fun sslContext(server: Server): SSLContext {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as java.security.KeyStore?)
        val system = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()

        val pinning = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                system.checkClientTrusted(chain, authType)
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("пустая цепочка сертификатов")
                val fp = sha256(leaf.encoded)
                val pin = server.pin
                if (pin.isNullOrBlank()) throw PinRequired(fp)
                if (!pin.equals(fp, ignoreCase = true)) throw PinMismatch(fp)
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = system.acceptedIssuers
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(pinning), SecureRandom())
        return ctx
    }

    private fun sha256(bytes: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    /** Короткий читаемый отпечаток: первые и последние группы hex. */
    fun shortFingerprint(fp: String): String {
        if (fp.length <= 20) return fp
        return "${fp.substring(0, 8)}…${fp.substring(fp.length - 8)}"
    }
}
