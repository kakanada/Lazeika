package ru.lazeyka.admin

import android.view.View
import ru.lazeyka.admin.databinding.FragmentFilterBinding

/** Фильтр адресов на узле: проходящий и выходящий трафик. */
class FilterFragment : BaseFragment(R.layout.fragment_filter) {

    private lateinit var b: FragmentFilterBinding
    private var server: Server? = null

    override fun onReady(view: View) {
        b = FragmentFilterBinding.bind(view)
        b.switchServer.setOnClickListener { pickServer { refresh() } }
        b.reload.setOnClickListener { refresh() }
        b.save.setOnClickListener { save() }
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
            b.status.text = getString(R.string.no_servers)
            return
        }
        b.serverLabel.text = s.name
        b.status.text = "Загрузка…"
        requestWithTrust(s, { Api.filter(it) }) { f ->
            if (!isAdded) return@requestWithTrust
            b.passDomains.setText(f.passDomains)
            b.passIps.setText(f.passIps)
            b.exitDomains.setText(f.exitDomains)
            b.exitIps.setText(f.exitIps)
            b.status.text = "Правил: проходящих ${f.passRules}, исходящих ${f.exitRules}"
        }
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
