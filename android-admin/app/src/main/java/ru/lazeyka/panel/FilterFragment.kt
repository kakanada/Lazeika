package ru.lazeyka.panel

import android.view.View
import ru.lazeyka.panel.databinding.FragmentFilterBinding

/**
 * Фильтр на узле: какие адреса проходят через цепочку, а какие нет.
 *
 * Активный сервер меняется тут же, вверху экрана: кнопка с именем узла
 * открывает общий диалог выбора (тот же, что в шторке). После смены списки
 * перечитываются с нового узла — в меню за этим ходить не нужно.
 */
class FilterFragment : BaseFragment(R.layout.fragment_filter) {

    private lateinit var b: FragmentFilterBinding
    private var server: Server? = null

    /** С какого узла сейчас показаны списки: по нему понимаем, что сервер сменился. */
    private var shownServerId: String? = null

    override fun onReady(view: View) {
        b = FragmentFilterBinding.bind(view)
        b.save.setOnClickListener { save() }
        b.serverPick.setOnClickListener {
            (activity as? MainActivity)?.pickServer { reloadAfterSwitch() }
        }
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
            shownServerId = null
            b.serverPick.text = "Сервер не выбран"
            b.status.text = getString(R.string.no_servers)
            return
        }
        b.serverPick.text = "Сервер: ${s.name} · ${s.host} · сменить"
        b.status.text = "Загрузка…"
        shownServerId = s.id
        requestWithTrust(s, { Api.filter(it) }, { f ->
            if (!isAdded) return@requestWithTrust
            // Пока запрос шёл, сервер могли сменить ещё раз — чужие списки
            // в поля не пишем, иначе они перекроют уже загруженные новые.
            if (shownServerId != s.id) return@requestWithTrust
            b.passDomains.setText(f.passDomains)
            b.passIps.setText(f.passIps)
            b.exitDomains.setText(f.exitDomains)
            b.exitIps.setText(f.exitIps)
            b.status.text = "Правил: проходящих — ${f.passRules} · исходящих — ${f.exitRules}"
        }, { e ->
            if (!isAdded) return@requestWithTrust
            if (shownServerId != s.id) return@requestWithTrust
            b.status.text = "Не удалось: " + Ui.errorText(e)
        })
    }

    /**
     * Перечитать фильтр после смены сервера: старые списки сразу гасим, чтобы
     * не выдать правила одного узла за правила другого, а новые придут с
     * выбранного.
     */
    private fun reloadAfterSwitch() {
        if (!isAdded || !::b.isInitialized) return
        b.passDomains.setText("")
        b.passIps.setText("")
        b.exitDomains.setText("")
        b.exitIps.setText("")
        b.status.text = "Загрузка…"
        refresh()
    }

    private fun save() {
        val s = server ?: return
        val f = FilterInfo(
            passDomains = b.passDomains.text?.toString().orEmpty(),
            passIps = b.passIps.text?.toString().orEmpty(),
            exitDomains = b.exitDomains.text?.toString().orEmpty(),
            exitIps = b.exitIps.text?.toString().orEmpty(),
            passRules = 0,
            exitRules = 0,
        )
        b.status.text = "Сохраняю…"
        load({ Api.saveFilter(s, f); Unit }, {
            if (!isAdded) return@load
            Ui.toast(requireContext(), "Фильтр применён")
            refresh()
        }, { e ->
            b.status.text = "Не удалось: " + Ui.errorText(e)
        })
    }
}
