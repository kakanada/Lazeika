package ru.lazeyka.admin

import android.content.Intent
import android.net.Uri
import android.view.View
import android.widget.LinearLayout
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.admin.databinding.FragmentWebaccessBinding

/**
 * «Доступ к веб-панели»: адреса панели и кабинета, логин и пароль/ключ,
 * QR-коды для входа и смена пароля.
 *
 * Адреса собираются из выбранного сервера и работают всегда. Данные для входа
 * берутся из GET /admin/api/web-access под админ-ключом, пароль задаётся через
 * POST /admin/api/web-access `{"password"}`. Пока эндпоинта на узле нет, экран
 * показывает заглушку и список нужных полей, а ключ приложения (он уже
 * сохранён в админке) показывает отдельной карточкой.
 */
class WebAccessFragment : BaseFragment(R.layout.fragment_webaccess) {

    private lateinit var b: FragmentWebaccessBinding
    private var server: Server? = null
    private var access: WebAccess? = null
    private var showingSecret = false
    private var showingKey = false

    override fun onReady(view: View) {
        b = FragmentWebaccessBinding.bind(view)
        // По просьбе пользователя на экране только нужное: адрес панели,
        // логин и пароль. QR, смену пароля и показ API-ключа убираем.
        listOf(
            R.id.password_status, R.id.password_set, R.id.qr_address,
            R.id.qr_login, R.id.api_key, R.id.api_show, R.id.api_copy,
        ).forEach { id -> view.findViewById<View>(id)?.visibility = View.GONE }
        b.switchServer.setOnClickListener { pickServer { refresh() } }
        b.webCheck.setOnClickListener { refresh() }
        b.webShow.setOnClickListener { toggleSecret() }
        b.webCopy.setOnClickListener { copySecret() }
        b.apiShow.setOnClickListener { toggleKey() }
        b.apiCopy.setOnClickListener {
            val s = server ?: return@setOnClickListener
            Ui.copy(requireContext(), "API-ключ", s.apiKey)
        }
        b.openAdmin.setOnClickListener { openUrl(b.webAdminUrl.text.toString()) }
        b.openPortal.setOnClickListener { openUrl(b.webPortalUrl.text.toString()) }
        b.qrAddress.setOnClickListener { qrAddress() }
        b.qrLogin.setOnClickListener { qrLogin() }
        b.passwordSet.setOnClickListener { askPassword() }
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
        showingKey = false
        b.webShow.text = "Показать"
        b.apiShow.text = "Показать"
        b.webShow.isEnabled = false
        b.webCopy.isEnabled = false
        b.apiShow.isEnabled = s != null
        b.apiCopy.isEnabled = s != null
        b.apiKey.text = if (s == null) "—" else mask(s.apiKey)
        if (s == null) {
            b.serverLabel.text = "Сервер не выбран"
            b.webAdminUrl.text = "—"
            b.webPortalUrl.text = "—"
            b.openAdmin.isEnabled = false
            b.openPortal.isEnabled = false
            b.qrAddress.isEnabled = false
            b.qrLogin.isEnabled = false
            b.passwordSet.isEnabled = false
            b.passwordStatus.text = "Сервер не выбран"
            b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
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
        b.qrAddress.isEnabled = true
        b.qrLogin.isEnabled = true
        b.passwordSet.isEnabled = true
        b.passwordStatus.text = "Запрос данных для входа…"
        b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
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
            password.isNotBlank() -> ""
            a.hasPassword ->
                "Сервер не показывает пароль: в базе хранится только хеш. Входите паролем, который задали; " +
                    "API-ключ ниже — для управления узлом из админки."
            else ->
                "Пароль панели ещё не задан — задайте его карточкой «Пароль веб-панели». " +
                    "API-ключ ниже — для управления узлом из админки."
        }
        b.passwordSet.isEnabled = true
        b.passwordStatus.text = when {
            password.isNotBlank() -> "Пароль обновлён на этом экране — можно задать другой."
            a.hasPassword -> "Пароль веб-панели задан. Сменить его можно отсюда, старый спрашивать не нужно."
            else -> "Пароль веб-панели не задан. Задайте его, чтобы входить в панель."
        }
        b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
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
        if (missing) {
            b.passwordSet.isEnabled = false
            b.passwordStatus.text = "Узел пока не умеет менять пароль: нет эндпоинта /admin/api/web-access."
        } else {
            b.passwordSet.isEnabled = true
            b.passwordStatus.text = "Не удалось узнать состояние пароля: " + Ui.errorText(e)
        }
        b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.warn))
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
            append("Поля password и key необязательны. Адреса выше уже рабочие, а API-ключ ниже — ")
            append("это тот же ключ, которым админка управляет узлом.")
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
        Ui.copy(requireContext(), "Доступ к веб-панели", value)
    }

    private fun toggleKey() {
        val s = server ?: return
        showingKey = !showingKey
        b.apiShow.text = if (showingKey) "Скрыть" else "Показать"
        b.apiKey.text = if (showingKey) s.apiKey else mask(s.apiKey)
    }

    private fun mask(value: String): String {
        if (value.isEmpty()) return "—"
        val dots = "•".repeat(value.length.coerceIn(6, 16))
        return if (value.length > 20) dots + "…" + value.takeLast(4) else dots
    }

    // ── QR ────────────────────────────────────────────────────────────────

    private fun qrAddress() {
        val s = server ?: return
        val url = b.webAdminUrl.text.toString().ifBlank { s.baseUrl + "/admin" }
        if (url.isBlank() || url == "—") {
            Ui.toast(requireContext(), "Адрес пока неизвестен")
            return
        }
        Ui.showQr(requireContext(), "Адрес веб-панели", url)
    }

    private fun qrLogin() {
        val s = server ?: return
        val a = access
        val url = a?.adminUrl?.takeIf { it.isNotBlank() } ?: b.webAdminUrl.text.toString()
        val login = a?.login?.takeIf { it.isNotBlank() } ?: "admin"
        val password = a?.password?.trim().orEmpty()
        val key = a?.key?.trim().orEmpty().ifBlank { s.apiKey }
        val text = buildString {
            if (url.isNotBlank() && url != "—") append("Адрес: ").append(url).append('\n')
            append("Логин: ").append(login).append('\n')
            if (password.isNotBlank()) append("Пароль: ").append(password)
            else append("Ключ: ").append(key)
        }
        Ui.showQr(requireContext(), "Вход в веб-панель", text)
    }

    // ── пароль ────────────────────────────────────────────────────────────

    private fun askPassword() {
        val s = server ?: return
        val ctx = requireContext()
        val pad = Ui.dp(ctx, 20)
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, Ui.dp(ctx, 8), pad, 0)
        }
        val first = Ui.field(ctx, "Новый пароль", password = true)
        val second = Ui.field(ctx, "Повторите пароль", password = true)
        box.addView(first.root)
        box.addView(second.root)
        box.addView(
            Ui.muted(
                ctx,
                "Пароль нужен для входа в веб-панель администратора по адресу ${b.webAdminUrl.text}. Не короче 8 символов.",
            ).apply { setPadding(0, Ui.dp(ctx, 8), 0, 0) },
        )
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle("Пароль веб-панели")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.save, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val p1 = first.edit.text?.toString().orEmpty()
                val p2 = second.edit.text?.toString().orEmpty()
                if (p1.length < 8) {
                    first.error = "Пароль короче 8 символов"
                    return@setOnClickListener
                }
                if (p1 != p2) {
                    second.error = "Пароли не совпадают"
                    return@setOnClickListener
                }
                first.error = null
                second.error = null
                dialog.dismiss()
                savePassword(s, p1)
            }
        }
        dialog.show()
    }

    private fun savePassword(s: Server, password: String) {
        b.passwordSet.isEnabled = false
        b.passwordStatus.text = "Сохраняю пароль…"
        b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.muted))
        requestWithTrust(
            s,
            {
                Api.setWebPassword(it, password)
                Unit
            },
            {
                if (!isAdded) return@requestWithTrust
                b.passwordSet.isEnabled = true
                // Сервер пароль не показывает, но мы только что его задали —
                // держим локально для показа/копирования на этом экране.
                access = access?.copy(password = password, hasPassword = true)
                b.passwordStatus.text = "Пароль обновлён. Проверьте вход в веб-панель."
                b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.ok))
                renderSecret()
                b.webShow.isEnabled = true
                b.webCopy.isEnabled = true
                Ui.toast(requireContext(), "Пароль сохранён")
            },
            { e ->
                if (!isAdded) return@requestWithTrust
                b.passwordSet.isEnabled = true
                b.passwordStatus.text = if (e is Api.ApiException && e.httpCode == 404) {
                    "Сервер пока не умеет менять пароль: нет эндпоинта /admin/api/web-access."
                } else {
                    "Не удалось сменить пароль: " + Ui.errorText(e)
                }
                b.passwordStatus.setTextColor(Ui.color(requireContext(), R.color.warn))
            },
        )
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
