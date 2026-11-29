package ru.lazeyka.admin

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import org.json.JSONObject
import ru.lazeyka.admin.databinding.FragmentServersBinding
import ru.lazeyka.admin.databinding.ItemServerBinding

/** Список серверов: добавить, изменить, выбрать активный, удалить. */
class ServersFragment : BaseFragment(R.layout.fragment_servers) {

    private lateinit var b: FragmentServersBinding
    private val adapter = ServersAdapter()
    private val status = mutableMapOf<String, String>()

    override fun onReady(view: View) {
        b = FragmentServersBinding.bind(view)
        b.list.layoutManager = LinearLayoutManager(requireContext())
        b.list.adapter = adapter
        b.addServer.setOnClickListener { showEditDialog(null) }
        adapter.onPick = { s ->
            Store.setActiveId(s.id)
            (activity as? MainActivity)?.paintSubtitle()
            refresh()
        }
        adapter.onEdit = { s -> showEditDialog(s) }
        adapter.onDelete = { s ->
            Ui.confirm(requireContext(), "Удалить сервер?", "«${s.name}» будет убран из приложения. На самом сервере ничего не изменится.") {
                Store.deleteServer(s.id)
                (activity as? MainActivity)?.paintSubtitle()
                refresh()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun refresh() {
        if (!isAdded || !::b.isInitialized) return
        val servers = Store.servers()
        b.empty.visibility = if (servers.isEmpty()) View.VISIBLE else View.GONE
        adapter.submit(servers, Store.activeId(), status)
        if (servers.isEmpty()) return
        mapServers(servers, { s ->
            try {
                val st = Api.settings(s)
                val ver = st.optString("version")
                val nodeName = st.optString("display_name")
                val dom = st.optString("domains")
                val ip = st.optString("connect_ip")
                buildString {
                    append("Версия $ver")
                    if (nodeName.isNotBlank()) append(" · сервер отвечает как «$nodeName»")
                    if (dom.isNotBlank()) append("\nДомен сервера: $dom")
                    if (ip.isNotBlank()) append("\nАдрес для клиентов: $ip")
                }
            } catch (e: Throwable) {
                if (e is Api.PinRequired) "Нужно подтвердить сертификат"
                else Ui.errorText(e)
            }
        }) { results ->
            if (!isAdded) return@mapServers
            status.clear()
            for ((server, r) in results) {
                status[server.id] = r.getOrNull() ?: "Нет данных"
            }
            adapter.submit(Store.servers(), Store.activeId(), status)
        }
    }

    private fun showEditDialog(existing: Server?) {
        val ctx = requireContext()
        val box = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            val p = Ui.dp(ctx, 20)
            setPadding(p, Ui.dp(ctx, 8), p, 0)
        }
        val nameField = Ui.field(ctx, "Название сервера", existing?.name ?: "")
        val addrField = Ui.field(
            ctx,
            "Адрес: IP или домен, можно указать порт",
            existing?.let { it.host + ":" + it.port } ?: "",
        )
        val keyField = Ui.field(ctx, "Ключ доступа к серверу", existing?.apiKey ?: "", password = false)
        box.addView(nameField.first)
        box.addView(addrField.first)
        box.addView(keyField.first)
        if (existing?.pin != null) {
            box.addView(Ui.muted(ctx, "Сертификат запомнен:\n${existing.pin}").apply {
                setPadding(0, Ui.dp(ctx, 8), 0, 0)
            })
        }
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle(if (existing == null) "Новый сервер" else "Изменить сервер")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.save, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val name = nameField.second.text?.toString()?.trim().orEmpty()
                val addrRaw = addrField.second.text?.toString()?.trim().orEmpty()
                val apiKey = keyField.second.text?.toString()?.trim().orEmpty()
                if (addrRaw.isBlank()) {
                    addrField.first.error = "Укажите адрес"
                    return@setOnClickListener
                }
                if (apiKey.isBlank()) {
                    keyField.first.error = "Укажите ключ доступа"
                    return@setOnClickListener
                }
                val (host, port) = Server.parseAddress(addrRaw)
                if (host.isBlank()) {
                    addrField.first.error = "Проверьте адрес"
                    return@setOnClickListener
                }
                addrField.first.error = null
                keyField.first.error = null
                dialog.dismiss()
                if (existing == null) {
                    val s = Store.addServer(name, host, port, apiKey)
                    (activity as? MainActivity)?.paintSubtitle()
                    verifyAndRefresh(s)
                } else {
                    val updated = existing.copy(
                        name = name.ifBlank { host },
                        host = host,
                        port = port,
                        apiKey = apiKey,
                        pin = if (existing.host == host) existing.pin else null,
                    )
                    Store.updateServer(updated)
                    verifyAndRefresh(updated)
                }
            }
        }
        dialog.show()
    }

    /** Проверяет ключ и предлагает довериться сертификату, затем обновляет список. */
    private fun verifyAndRefresh(server: Server) {
        requestWithTrust(server, { s -> Api.settings(s) }) { st ->
            if (!isAdded) return@requestWithTrust
            Ui.toast(requireContext(), "Связь есть: «${st.optString("display_name")}», версия ${st.optString("version")}")
            refresh()
        }
    }
}

class ServersAdapter : RecyclerView.Adapter<ServersAdapter.VH>() {
    var onPick: (Server) -> Unit = {}
    var onEdit: (Server) -> Unit = {}
    var onDelete: (Server) -> Unit = {}

    private var items: List<Server> = emptyList()
    private var activeId: String? = null
    private var statuses: Map<String, String> = emptyMap()

    fun submit(items: List<Server>, activeId: String?, statuses: Map<String, String>) {
        this.items = items
        this.activeId = activeId
        this.statuses = statuses
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val b = ItemServerBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return VH(b)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val s = items[position]
        with(holder.b) {
            name.text = s.name
            host.text = s.host + ":" + s.port
            active.visibility = if (s.id == activeId) View.VISIBLE else View.GONE
            status.text = when {
                s.id == activeId && !statuses.containsKey(s.id) -> "Проверка…"
                statuses[s.id] != null -> statuses[s.id]
                s.pin == null -> "Сертификат ещё не подтверждён"
                else -> "Проверка…"
            }
            activate.setOnClickListener { onPick(s) }
            edit.setOnClickListener { onEdit(s) }
            delete.setOnClickListener { onDelete(s) }
        }
    }

    class VH(val b: ItemServerBinding) : RecyclerView.ViewHolder(b.root)
}
