package ru.lazeyka.panel

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import com.google.android.material.button.MaterialButton
import ru.lazeyka.panel.databinding.FragmentSettingsBinding

/**
 * «Настройки» — контейнер для всего, что не управляет узлом напрямую. Сделан
 * по образцу клиентского приложения: одна прокрутка, в ней карточки, в каждой
 * карточке — заголовок, пояснение и кнопка во всю ширину (главное действие
 * янтарное, второстепенные — плашкой с рамкой).
 *
 * Раньше тема, обновление, справка, веб-панель и фильтр были отдельными
 * пунктами шторки — теперь шторка совпадает с клиентской: шесть разделов.
 * Логика экранов не менялась: карточки просто открывают прежние экраны.
 */
class SettingsFragment : BaseFragment(R.layout.fragment_settings) {

    private lateinit var b: FragmentSettingsBinding

    override fun onReady(view: View) {
        b = FragmentSettingsBinding.bind(view)
        build()
    }

    override fun onResume() {
        super.onResume()
        build()
    }

    override fun refresh() {
        if (!::b.isInitialized) return
        build()
    }

    /** Пересобрать страницу: тема и версия показываются в тексте кнопок. */
    private fun build() {
        if (!isAdded) return
        val ctx = requireContext()
        b.content.removeAllViews()
        b.content.addView(themeCard(ctx))
        b.content.addView(updateCard(ctx))
        b.content.addView(helpCard(ctx))
        b.content.addView(tourCard(ctx))
        b.content.addView(webCard(ctx))
        b.content.addView(filterCard(ctx))
    }

    // ── карточки ──────────────────────────────────────────────────────────

    private fun themeCard(ctx: Context): View {
        val box = cardBox(ctx, "Тема оформления")
        val theme = action(ctx, themeTitle(), primary = false)
        // Цель обучения: тема — первая карточка настроек.
        theme.tag = "tour-settings-theme"
        theme.setOnClickListener { (activity as? MainActivity)?.showThemeDialog() }
        box.addView(theme)
        box.addView(note(ctx, "«Системная» — как на телефоне. Выбор сохраняется и применяется сразу."))
        return wrap(ctx, box)
    }

    private fun updateCard(ctx: Context): View {
        val box = cardBox(ctx, "Обновление")
        box.addView(
            Ui.text(ctx, "Версия ${BuildConfig.VERSION_NAME} (сборка ${BuildConfig.VERSION_CODE})", 15f, R.color.text),
        )
        box.addView(
            note(
                ctx,
                "Обновление скачивается с сервера обновлений и ставится поверх приложения. " +
                    "Настройки и ключи сохраняются.",
            ),
        )
        val open = action(ctx, "Обновить", primary = true)
        open.tag = "tour-appcheck"
        open.setOnClickListener {
            (activity as? MainActivity)?.openScreenFrom(R.id.nav_settings, R.id.nav_update)
        }
        box.addView(open)
        return wrap(ctx, box)
    }

    private fun helpCard(ctx: Context): View {
        val box = cardBox(ctx, "Справка")
        // Три строки, как в клиенте: название крупно, версия и автор обычно.
        box.addView(
            Ui.text(ctx, "Лазейка", 20f, R.color.text).apply {
                typeface = Typeface.DEFAULT_BOLD
                tag = "tour-help"
            },
        )
        box.addView(Ui.text(ctx, "Версия ${BuildConfig.VERSION_NAME}", 15f, R.color.text))
        box.addView(Ui.text(ctx, "Автор Mechanic", 15f, R.color.text))
        box.addView(
            note(
                ctx,
                "Приложение управляет вашими серверами. Настройки и ключи хранятся на телефоне " +
                    "в зашифрованном виде; часы телефона приложение не меняет.",
                8,
            ),
        )

        val more = action(ctx, "Подробнее о разделах", primary = true)
        more.setOnClickListener {
            (activity as? MainActivity)?.openScreenFrom(R.id.nav_settings, R.id.nav_help)
        }
        box.addView(more)

        val github = action(ctx, "Скачать и обновления на GitHub", primary = false)
        github.setOnClickListener { openUrl(ctx, GITHUB_URL) }
        box.addView(github)
        box.addView(
            note(
                ctx,
                "Готовые APK клиента и админки лежат в релизах репозитория: их можно скачать " +
                    "вручную, если обновление через сервер недоступно.",
                10,
            ),
        )
        return wrap(ctx, box)
    }

    private fun tourCard(ctx: Context): View {
        val box = cardBox(ctx, "Обучение")
        box.addView(
            note(
                ctx,
                "Короткий тур по приложению: что за кнопки и разделы, простыми словами. " +
                    "Его можно пройти сколько угодно раз.",
                0,
            ),
        )
        val tour = action(ctx, "Обучение", primary = true)
        tour.tag = "tour-training"
        tour.setOnClickListener { (activity as? MainActivity)?.startTour() }
        box.addView(tour)
        return wrap(ctx, box)
    }

    private fun webCard(ctx: Context): View {
        val box = cardBox(ctx, "Веб-панель")
        box.addView(
            note(
                ctx,
                "Адреса панели и кабинета, пароль для входа и ключ администратора — чтобы " +
                    "войти в панель узла с компьютера.",
                0,
            ),
        )
        val web = action(ctx, "Веб-панель", primary = true)
        web.tag = "tour-web"
        web.setOnClickListener {
            (activity as? MainActivity)?.openScreenFrom(R.id.nav_settings, R.id.nav_webaccess)
        }
        box.addView(web)
        return wrap(ctx, box)
    }

    private fun filterCard(ctx: Context): View {
        val box = cardBox(ctx, "Фильтр")
        box.addView(
            note(
                ctx,
                "Какие адреса узел пропускает дальше по цепочке, а какие открывает сам. " +
                    "Списки хранятся на сервере.",
                0,
            ),
        )
        val filter = action(ctx, "Фильтр", primary = true)
        filter.setOnClickListener {
            (activity as? MainActivity)?.openScreenFrom(R.id.nav_settings, R.id.nav_filter)
        }
        box.addView(filter)
        return wrap(ctx, box)
    }

    // ── помощники ─────────────────────────────────────────────────────────

    /** Карточка с заголовком и местом под содержимое. */
    private fun cardBox(ctx: Context, title: String): LinearLayout {
        val box = Ui.cardBox(ctx)
        // Заголовок карточки — те же 15sp полужирным, что у section() в клиенте.
        box.addView(
            Ui.text(ctx, title, 15f, R.color.text).apply {
                typeface = Typeface.DEFAULT_BOLD
                setPadding(0, 0, 0, Ui.dp(ctx, 6))
            },
        )
        return box
    }

    private fun wrap(ctx: Context, box: LinearLayout): View {
        val card = Ui.card(ctx)
        card.addView(box)
        return card
    }

    /** Кнопка во всю ширину: янтарная для главного действия, плашка — для второго. */
    private fun action(ctx: Context, text: String, primary: Boolean): MaterialButton =
        MaterialButton(ctx, null, com.google.android.material.R.attr.materialButtonStyle).apply {
            this.text = text
            if (primary) {
                backgroundTintList = android.content.res.ColorStateList.valueOf(Ui.color(ctx, R.color.brand))
                setTextColor(Ui.color(ctx, R.color.on_brand))
                // У основной кнопки клиента рамки нет — она только у второй.
                strokeWidth = 0
            }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = Ui.dp(ctx, 12) }
        }

    private fun note(ctx: Context, text: String, top: Int = 6): TextView =
        Ui.muted(ctx, text).apply {
            setLineSpacing(0f, 1.15f)
            setPadding(0, Ui.dp(ctx, top), 0, 0)
        }

    /** Открывает ссылку в браузере; если браузера нет — просто сообщаем об этом. */
    private fun openUrl(ctx: Context, url: String) {
        try {
            ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            Ui.toast(ctx, "Не удалось открыть браузер")
        }
    }

    /** Режим темы для подписи кнопки: та же подпись, что в клиенте. */
    private fun themeTitle(): String = when (Store.themeMode()) {
        1 -> "Светлая"
        0 -> "Системная"
        else -> "Тёмная"
    }

    private companion object {
        /** Публичный репозиторий мобильных приложений «Лазейки». */
        const val GITHUB_URL = "https://github.com/kakanada/lazeyka-mobile"
    }
}
