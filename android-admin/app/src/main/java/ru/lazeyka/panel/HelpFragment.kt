package ru.lazeyka.panel

import android.graphics.Typeface
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Справка: полноценный рассказ о приложении по разделам — тем же языком и в
 * той же вёрстке, что основной клиент «Лазейки»: карточки, заголовки,
 * спокойные пояснения без технического жаргона.
 */
class HelpFragment : BaseFragment(R.layout.fragment_help) {

    override fun onReady(view: View) {
        val content = view.findViewById<LinearLayout>(R.id.content) ?: return
        val ctx = requireContext()

        // Шапка как в клиенте: название, версия и автор тремя строками
        // одного размера — «Лазейка» крупно, остальное обычным текстом.
        val title = Ui.text(ctx, "Лазейка", 20f, R.color.text).apply {
            typeface = Typeface.DEFAULT_BOLD
            // Цель обучения: заголовок справки.
            tag = "tour-help"
        }
        content.addView(title)
        content.addView(
            Ui.text(
                ctx,
                "Версия ${BuildConfig.VERSION_NAME}",
                15f,
                R.color.text,
            ),
        )
        content.addView(Ui.text(ctx, "Автор Mechanic", 15f, R.color.text))
        content.addView(
            Ui.muted(
                ctx,
                "Приложение управляет вашими серверами. Настройки и ключи хранятся на телефоне " +
                    "в зашифрованном виде; часы телефона приложение не меняет.",
                13f,
            ).apply { setPadding(0, Ui.dp(ctx, 8), 0, Ui.dp(ctx, 6)) },
        )

        content.addView(
            card(
                ctx,
                "Как этим пользоваться",
                "Здесь видно, что происходит с серверами, ключи выдаются клиентам, ключи с разных " +
                    "серверов собираются в текст для приложения, а программа узлов обновляется. " +
                    "Всё хранится на телефоне, ключи — в зашифрованном виде.",
                "Начните с раздела «Серверы»: без добавленного сервера остальные разделы будут пустыми.",
            ),
        )

        content.addView(startCard(ctx))
        content.addView(sectionsCard(ctx))
        content.addView(themeCard(ctx))
        content.addView(securityCard(ctx))
        content.addView(updateCard(ctx))
        content.addView(githubCard(ctx))
        content.addView(problemsCard(ctx))
        content.addView(tourCard(ctx))

        content.addView(
            Ui.muted(
                ctx,
                "Лазейка · админ · версия ${BuildConfig.VERSION_NAME} (сборка ${BuildConfig.VERSION_CODE}). " +
                    "Оформление повторяет приложение-клиент: тёмная или светлая тема, карточки, " +
                    "один и тот же оранжевый акцент.",
                12f,
            ).apply { setPadding(0, Ui.dp(ctx, 16), 0, 0) },
        )
    }

    override fun refresh() {}

    // ── карточки ──────────────────────────────────────────────────────────

    /** Карточка с заголовком и абзацами. */
    private fun card(ctx: android.content.Context, title: String, vararg paragraphs: String): View {
        val card = Ui.card(ctx)
        val box = Ui.cardBox(ctx)
        box.addView(Ui.text(ctx, title, 16f, R.color.text).apply { typeface = Typeface.DEFAULT_BOLD })
        for (p in paragraphs) {
            box.addView(
                Ui.text(ctx, p, 13.5f, R.color.text).apply {
                    setLineSpacing(0f, 1.2f)
                    setPadding(0, Ui.dp(ctx, 8), 0, 0)
                },
            )
        }
        card.addView(box)
        return card
    }

    private fun cardWith(ctx: android.content.Context, title: String, body: (LinearLayout) -> Unit): View {
        val card = Ui.card(ctx)
        val box = Ui.cardBox(ctx)
        box.addView(Ui.text(ctx, title, 16f, R.color.text).apply { typeface = Typeface.DEFAULT_BOLD })
        body(box)
        card.addView(box)
        return card
    }

    private fun paragraph(ctx: android.content.Context, text: String, top: Int = 8): TextView =
        Ui.text(ctx, text, 13.5f, R.color.text).apply {
            setLineSpacing(0f, 1.2f)
            setPadding(0, Ui.dp(ctx, top), 0, 0)
        }

    /** Пункт списка: жирное начало и продолжение обычным текстом. */
    private fun bullet(ctx: android.content.Context, head: String, text: String, top: Int = 8): TextView {
        val tv = Ui.text(ctx, "", 13.5f, R.color.text)
        tv.text = android.text.SpannableStringBuilder().apply {
            append("• ")
            val start = length
            append(head)
            setSpan(
                android.text.style.StyleSpan(Typeface.BOLD),
                start,
                length,
                android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
            append(" — ")
            append(text)
        }
        tv.setLineSpacing(0f, 1.2f)
        tv.setPadding(0, Ui.dp(ctx, top), 0, 0)
        return tv
    }

    private fun startCard(ctx: android.content.Context): View = cardWith(ctx, "С чего начать") { box ->
        box.addView(paragraph(ctx, "Шаг 1. Откройте «Серверы» и нажмите «Добавить сервер».", 10))
        box.addView(
            paragraph(
                ctx,
                "Шаг 2. Заполните четыре поля: имя (как вам удобно, например «Узел 3»), адрес (домен " +
                    "или IP), порт — обычно 18443 — и ключ администратора. Ключ — это строка из " +
                    "файла management.key на сервере; им приложение управляет узлом.",
            ),
        )
        box.addView(
            paragraph(
                ctx,
                "Шаг 3. При первом подключении приложение покажет отпечаток сертификата и спросит " +
                    "доверие. Если сервер ставили вы — подтвердите. Если не уверены — сравните " +
                    "отпечаток на сервере и не подтверждайте чужой сертификат.",
            ),
        )
        box.addView(
            paragraph(
                ctx,
                "Шаг 4. Готово. «Обзор» покажет сервер. Если серверов несколько, активный меняется " +
                    "кнопкой «Сменить сервер» в меню слева.",
            ),
        )
    }

    private fun sectionsCard(ctx: android.content.Context): View = cardWith(ctx, "Разделы приложения") { box ->
        box.addView(
            bullet(
                ctx, "Обзор",
                "сводка по всем серверам сразу: на связи ли, версия программы, аптайм, нагрузка, " +
                    "память, диск, swap и трафик. Обновляется сам.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Серверы",
                "добавить, изменить или удалить сервер, выбрать активный; подробности узла — " +
                    "адреса, домены, система, память.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Клиенты",
                "доступы пользователей на выбранном сервере: создать клиента, выдать ему ключи, " +
                    "отозвать лишние, задать имя подключения и заметку администратора. Ключи " +
                    "создаются и отзываются именно здесь; здесь же кнопка «Собрать цепочку».",
            ),
        )
        box.addView(
            bullet(
                ctx, "Собрать цепочку",
                "открывается из «Клиентов» и только читает ключи: отмечаете по одному ключу с " +
                    "разных серверов (порядок отметки — порядок звеньев) и копируете текст. Здесь " +
                    "ничего не создаётся и на сервер не пишется.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Подключения",
                "кто сейчас подключён: клиент, IP, место, скорости и трафик. Сверху карта — " +
                    "нажмите на строку, чтобы приблизить точку подключения.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Настройки",
                "тема оформления, обновление, справка и обучение — всё карточками в одном " +
                    "разделе, как в приложении-клиенте.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Журнал",
                "события выбранного узла; уровни важности включаются и выключаются, есть поиск " +
                    "и копирование журнала.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Фильтр",
                "какие адреса и домены узел не передаёт дальше по цепочке, а какие не открывает " +
                    "сам. Активный сервер меняется прямо на экране — кнопкой с его именем, " +
                    "списки сразу приходят с нового узла.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Обновление",
                "две независимые вещи: скачать новую версию самой админки (APK с узла) и " +
                    "обновить программу узла. И то и другое проверяется по контрольной сумме.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Веб-панель",
                "адреса панели и кабинета, пароль для входа и ключ администратора, чтобы войти " +
                    "с компьютера. Панель спрашивает только пароль; меняется он в самой панели.",
            ),
        )
    }

    private fun themeCard(ctx: android.content.Context): View = cardWith(ctx, "Тема и активный сервер") { box ->
        box.addView(
            paragraph(
                ctx,
                "Все разделы собраны в меню слева — его открывает кнопка «Меню» вверху. Разделов " +
                    "восемь: обзор, серверы, клиенты, подключения, фильтр, веб-панель, настройки и " +
                    "журнал. Внизу меню закреплён активный сервер и кнопка «Сменить сервер»; на " +
                    "экране «Фильтр» такой же выбор есть вверху, без похода в меню.",
                10,
            ),
        )
        box.addView(
            paragraph(
                ctx,
                "Тема оформления переехала в «Настройки» — там она первой карточкой. Бывает тёмная " +
                    "и светлая; выбор запоминается и применяется сразу на всех экранах.",
            ),
        )
        box.addView(
            paragraph(
                ctx,
                "Оформление совпадает с приложением-клиентом «Лазейка»: тот же фон, те же карточки " +
                    "и тот же акцент, чтобы обоими приложениями было удобно пользоваться попеременно.",
            ),
        )
    }

    private fun securityCard(ctx: android.content.Context): View = cardWith(ctx, "Ключи и безопасность") { box ->
        box.addView(
            bullet(
                ctx, "Зашифровано на телефоне",
                "адреса и ключи серверов лежат в защищённых настройках; открытым текстом на диск " +
                    "ничего не пишется.",
                10,
            ),
        )
        box.addView(
            bullet(
                ctx, "Сертификат запоминается",
                "при первом подключении приложение закрепляет сертификат сервера. Если он " +
                    "сменится, появится предупреждение, а не тихое подключение.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Заметки — только для вас",
                "имя, которое задаёт администратор, и заметка в клиентский API не передаются.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Пароль панели отдельно",
                "для управления узлом приложению хватает ключа администратора. Пароль веб-панели " +
                    "приложение у себя не хранит: оно спрашивает его у узла, когда вы открываете " +
                    "раздел «Веб-панель», и меняется он только в самой панели.",
            ),
        )
    }

    private fun updateCard(ctx: android.content.Context): View = cardWith(ctx, "Обновление") { box ->
        box.addView(
            paragraph(
                ctx,
                "В разделе «Обновление» две независимые вещи. «Обновить» в карточке админки — про " +
                    "это приложение: оно сравнивает свою версию с той, что раздаёт узел, скачивает APK, " +
                    "сверяет контрольную сумму и сразу передаёт файл системному установщику — останется " +
                    "подтвердить установку в системном окне. Обновление ставится поверх текущей версии, " +
                    "настройки и ключи сохраняются.",
                10,
            ),
        )
        box.addView(
            paragraph(
                ctx,
                "«Обновить программу узла» — про сервер: он сам скачивает новую версию с общего " +
                    "источника, проверяет её и ненадолго перезапускает службу — база, ключи и " +
                    "доступы сохраняются.",
            ),
        )
    }

    private fun githubCard(ctx: android.content.Context): View = cardWith(ctx, "GitHub") { box ->
        box.addView(
            paragraph(
                ctx,
                "Обе программы «Лазейки» для телефона — клиент и эта админка — лежат в одном " +
                    "публичном репозитории. Там же выкладываются готовые APK: их можно скачать и " +
                    "поставить вручную, если обновление через узел недоступно.",
                10,
            ),
        )
        // Вторая кнопка в стиле Lazeyka (materialButtonStyle темы): плашка с рамкой.
        val link = com.google.android.material.button.MaterialButton(
            ctx,
            null,
            com.google.android.material.R.attr.materialButtonStyle,
        ).apply {
            text = "Скачать и обновления на GitHub"
            setOnClickListener { openUrl(ctx, GITHUB_URL) }
        }
        box.addView(
            link,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = Ui.dp(ctx, 12) },
        )
        // Подпись под кнопкой — слово в слово как в клиенте.
        box.addView(
            Ui.muted(
                ctx,
                "Готовые APK клиента и админки лежат в релизах репозитория: их можно скачать " +
                    "вручную, если обновление через сервер недоступно.",
                13f,
            ).apply { setPadding(0, Ui.dp(ctx, 10), 0, 0) },
        )
    }

    /** Открывает ссылку в браузере; если браузера нет — просто сообщаем об этом. */
    private fun openUrl(ctx: android.content.Context, url: String) {
        try {
            ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(url)))
        } catch (_: Exception) {
            Ui.toast(ctx, "Не удалось открыть браузер")
        }
    }

    private fun problemsCard(ctx: android.content.Context): View = cardWith(ctx, "Если что-то не работает") { box ->
        box.addView(
            bullet(
                ctx, "Сервер не отвечает",
                "проверьте, что узел запущен и доступен из интернета, а телефон в сети.",
                10,
            ),
        )
        box.addView(
            bullet(
                ctx, "Ключ не принят",
                "скопируйте ключ из файла management.key на сервере заново: лишние пробелы и " +
                    "переводы строк недопустимы.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Сертификат сервера",
                "проверяется штатно, как в браузере, поэтому сервер добавляйте по доменному имени " +
                    "из его сертификата (например llight3d.ru), а не по IP-адресу.",
            ),
        )
        box.addView(
            bullet(
                ctx, "Ошибки",
                "текст ошибки или журнал можно скопировать долгим нажатием и показать администратору " +
                    "узла. История журнала на сервере живёт до перезапуска службы.",
            ),
        )
    }

    private fun tourCard(ctx: android.content.Context): View {
        val card = Ui.card(ctx)
        val box = Ui.cardBox(ctx)
        box.addView(Ui.text(ctx, "Обучение", 16f, R.color.text).apply { typeface = Typeface.DEFAULT_BOLD })
        box.addView(
            paragraph(
                ctx,
                "Короткий тур с подсветкой: что где находится и что делает каждая кнопка. Его можно " +
                    "проходить сколько угодно раз — например, чтобы вспомнить раздел.",
                10,
            ),
        )
        // Основная кнопка в стиле Lazeyka (как Widget.Lazeyka.Button): высота
        // 48dp и 15sp берутся из базового стиля, здесь — заливка бренда.
        val button = com.google.android.material.button.MaterialButton(
            ctx,
            null,
            com.google.android.material.R.attr.materialButtonStyle,
        ).apply {
            text = "Обучение"
            backgroundTintList = android.content.res.ColorStateList.valueOf(Ui.color(ctx, R.color.brand))
            setTextColor(Ui.color(ctx, R.color.on_brand))
            // Основная кнопка клиента — без рамки (у второй кнопки стиля она есть).
            strokeWidth = 0
            setOnClickListener { (activity as? MainActivity)?.startTour() }
        }
        box.addView(
            button,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = Ui.dp(ctx, 12) },
        )
        card.addView(box)
        return card
    }

    private companion object {
        /** Публичный репозиторий мобильных приложений «Лазейки». */
        const val GITHUB_URL = "https://github.com/kakanada/lazeyka-mobile"
    }
}
