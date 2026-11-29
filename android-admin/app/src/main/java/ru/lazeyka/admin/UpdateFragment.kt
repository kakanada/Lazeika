package ru.lazeyka.admin

import android.os.Handler
import android.os.Looper
import android.view.View
import ru.lazeyka.admin.databinding.FragmentUpdateBinding

/** Версия ПО узла и запуск обновления с узла-источника. */
class UpdateFragment : BaseFragment(R.layout.fragment_update) {

    private lateinit var b: FragmentUpdateBinding
    private val handler = Handler(Looper.getMainLooper())
    private var server: Server? = null

    override fun onReady(view: View) {
        b = FragmentUpdateBinding.bind(view)
        b.switchServer.setOnClickListener { pickServer { refresh() } }
        b.check.setOnClickListener { refresh() }
        b.update.setOnClickListener { askUpdate() }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val s = Store.activeServer()
        server = s
        if (s == null) {
            b.serverLabel.text = "Сервер не выбран"
            b.current.text = "—"
            b.source.text = getString(R.string.no_servers)
            b.sourceUrl.text = ""
            b.available.text = ""
            b.update.visibility = View.GONE
            return
        }
        b.serverLabel.text = s.name
        b.msg.text = "Проверка…"
        requestWithTrust(s, { Api.version(it) }) { v ->
            if (!isAdded) return@requestWithTrust
            render(v)
        }
    }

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

    override fun onPause() {
        super.onPause()
        handler.removeCallbacksAndMessages(null)
    }
}
