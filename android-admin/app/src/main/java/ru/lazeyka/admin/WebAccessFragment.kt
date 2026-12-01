package ru.lazeyka.admin

import android.content.Intent
import android.net.Uri
import android.view.View
import ru.lazeyka.admin.databinding.FragmentWebaccessBinding

/**
 * «Веб-панель»: адреса панели и кабинета, логин и пароль или ключ, чтобы
 * войти в панель с компьютера.
 *
 * Адреса собираются из выбранного сервера и работают всегда. Данные для входа
 * берутся из GET /admin/api/web-access под админ-ключом. Экран только
 * показывает то, что прислал узел: пароль панели здесь не меняется — он
 * меняется в самой веб-панели. Карточек QR-кодов, смены пароля и ключа API в
 * разметке больше нет: их элементы были спрятаны и только путали.
 */
class WebAccessFragment : BaseFragment(R.layout.fragment_webaccess) {

    private lateinit var b: FragmentWebaccessBinding
    private var server: Server? = null
    private var access: WebAccess? = null
    private var showingSecret = false

    override fun onReady(view: View) {
        b = FragmentWebaccessBinding.bind(view)
        b.webCheck.setOnClickListener { refresh() }
        b.webShow.setOnClickListener { toggleSecret() }
        b.webCopy.setOnClickListener { copySecret() }
        b.openAdmin.setOnClickListener { openUrl(b.webAdminUrl.text.toString()) }
        b.openPortal.setOnClickListener { openUrl(b.webPortalUrl.text.toString()) }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val s = Store.activeServer()
        server = s
        access = null
        showingSecret = false
        b.webShow.text = "Показать"
        b.webShow.isEnabled = false
        b.webCopy.isEnabled = false
        if (s == null) {
            b.serverLabel.text = "Сервер не выбран"
            b.webAdminUrl.text = "—"
            b.webPortalUrl.text = "—"
            b.openAdmin.isEnabled = false
            b.openPortal.isEnabled = false
            b.webStatus.text = "Сервер не выбран"
            b.webStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
            b.webLogin.text = "—"
            b.webSecret.text = "—"
            b.webHint.text = getString(R.string.no_servers)
            return
        }
        b.serverLabel.text = s.name
        val adminUrl = s.baseUrl + "/admin"
        val portalUrl = s.baseUrl + "/portal"
        b.webAdminUrl.text = adminUrl
        b.webPortalUrl.text = portalUrl
        b.openAdmin.isEnabled = true
        b.openPortal.isEnabled = true
        b.webLogin.text = "—"
        b.webSecret.text = "—"
        b.webStatus.text = "Запрос данных для входа…"
        b.webStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
        b.webHint.text = ""
        requestWithTrust(s, { Api.webAccess(it) }, { a ->
            if (!isAdded) return@requestWithTrust
            renderAccess(a)
        }, { e ->
            if (!isAdded) return@requestWithTrust
            renderUnavailable(e)
        })
    }

    private fun renderAccess(a: WebAccess) {
        access = a
        val adminUrl = a.adminUrl.ifBlank { server?.let { it.baseUrl + "/admin" } ?: "" }
        val portalUrl = a.portalUrl.ifBlank { server?.let { it.baseUrl + "/portal" } ?: "" }
        if (adminUrl.isNotBlank()) b.webAdminUrl.text = adminUrl
        if (portalUrl.isNotBlank()) b.webPortalUrl.text = portalUrl
        val login = a.login.ifBlank { "admin" }
        b.webLogin.text = login
        val password = a.password.trim()
        val key = a.key.trim()
        b.webShow.isEnabled = password.isNotBlank() || key.isNotBlank()
        b.webCopy.isEnabled = password.isNotBlank() || key.isNotBlank()
        renderSecret()
        b.webStatus.text = if (password.isNotBlank() || key.isNotBlank()) {
            "Сервер сообщил данные для входа."
        } else {
            "Сервер сообщил логин, но не прислал пароль или ключ."
        }
        b.webStatus.setTextColor(
            Ui.color(requireContext(), if (password.isNotBlank() || key.isNotBlank()) R.color.ok else R.color.muted),
        )
        b.webHint.text = when {
            password.isNotBlank() -> "Пароль показан так, как его хранит узел. Сменить его можно в самой веб-панели."
            key.isNotBlank() -> "Сервер не прислал пароль, зато прислал ключ администратора — с ним тоже можно войти."
            else -> "Узел не прислал ни пароля, ни ключа. Пароль задаётся при установке узла и меняется в самой веб-панели."
        }
    }

    /** Заглушка, пока эндпоинта на узле нет. */
    private fun renderUnavailable(e: Throwable) {
        val missing = missingEndpoint(e)
        b.webStatus.text = if (missing) {
            "Сервер пока не отдаёт данные для входа"
        } else {
            "Не удалось получить данные для входа"
        }
        b.webStatus.setTextColor(Ui.color(requireContext(), R.color.warn))
        b.webHint.text = buildString {
            if (missing) {
                append("Похоже, на узле пока нет эндпоинта GET /admin/api/web-access: ")
                append("сервер не ответил на этот запрос. ")
            }
            append("Данные для входа появятся здесь после добавления на узел эндпоинта ")
            append("GET /admin/api/web-access (заголовок X-API-Key). Он должен вернуть JSON:\n\n")
            append("{\n")
            append("  \"admin_url\": \"https://адрес:18443/admin\",\n")
            append("  \"portal_url\": \"https://адрес:18443/portal\",\n")
            append("  \"login\": \"admin\",\n")
            append("  \"password\": \"…\",   // если сервер может показать\n")
            append("  \"key\": \"…\"         // management.key\n")
            append("}\n\n")
            append("Поля password и key необязательны. Адреса выше уже рабочие.")
            if (!missing) {
                append("\n\nПричина: ").append(Ui.errorText(e))
            }
        }
    }

    /**
     * Узел без этого эндпоинта может не ответить 404, а просто закрыть
     * соединение (так ведёт себя 0.5.7). Считаем такой обрыв тем же
     * «эндпоинта нет», иначе экран пугал бы технической ошибкой.
     */
    private fun missingEndpoint(e: Throwable): Boolean {
        if (e !is Api.ApiException) return false
        if (e.httpCode == 404) return true
        if (e.httpCode != 0) return false
        val text = (e.message ?: "").lowercase()
        return text.contains("end of stream") ||
            text.contains("connection reset") ||
            text.contains("unexpected end") ||
            text.contains("не ответил") ||
            text.contains("соединение")
    }

    private fun toggleSecret() {
        showingSecret = !showingSecret
        b.webShow.text = if (showingSecret) "Скрыть" else "Показать"
        renderSecret()
    }

    private fun renderSecret() {
        val a = access ?: return
        val password = a.password.trim()
        val key = a.key.trim()
        val value = password.ifBlank { key }
        b.webSecret.text = when {
            value.isBlank() -> "—"
            showingSecret -> value
            else -> mask(value)
        }
    }

    private fun copySecret() {
        val a = access ?: return
        val value = a.password.trim().ifBlank { a.key.trim() }
        if (value.isBlank()) {
            Ui.toast(requireContext(), "Сервер не прислал пароль или ключ")
            return
        }
        Ui.copy(requireContext(), "Вход в веб-панель", value)
    }

    private fun mask(value: String): String {
        if (value.isEmpty()) return "—"
        val dots = "•".repeat(value.length.coerceIn(6, 16))
        return if (value.length > 20) dots + "…" + value.takeLast(4) else dots
    }

    private fun openUrl(url: String) {
        if (url.isBlank() || url == "—") {
            Ui.toast(requireContext(), "Адрес пока неизвестен")
            return
        }
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            Ui.toast(requireContext(), "Нет приложения, чтобы открыть ссылку")
        }
    }
}
