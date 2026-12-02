package ru.lazeyka.panel

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import ru.lazeyka.panel.databinding.FragmentServersBinding
import ru.lazeyka.panel.databinding.ItemServerBinding

/** Строка адаптера серверов: сервер и его данные с узла. */
data class ServerRow(
    val server: Server,
    val dash: Dashboard?,
    val error: String?,
    val loading: Boolean = false,
)

/**
 * Список серверов: добавить, изменить, выбрать активный, удалить. В карточке —
 * версия, аптайм, swap, все адреса и домены узла (если сервер их присылает).
 */
class ServersFragment : BaseFragment(R.layout.fragment_servers) {

    private lateinit var b: FragmentServersBinding
    private val adapter = ServersAdapter()
    private var rows: List<ServerRow> = emptyList()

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
        if (servers.isEmpty()) {
            rows = emptyList()
            adapter.submit(rows, Store.activeId())
            return
        }
        rows = servers.map { ServerRow(it, null, null, loading = true) }
        adapter.submit(rows, Store.activeId())
        mapServers(servers, { s ->
            try {
                ServerRow(s, Api.dashboard(s), null)
            } catch (e: Throwable) {
                ServerRow(s, null, Ui.errorText(e))
            }
        }) { results ->
            if (!isAdded) return@mapServers
            rows = results.map { (server, r) -> r.getOrNull() ?: ServerRow(server, null, "Нет данных") }
            adapter.submit(rows, Store.activeId())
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
            "Адрес: домен или IP, порт можно указать через двоеточие",
            existing?.let { it.host + ":" + it.port } ?: "",
        )
        val keyField = Ui.field(ctx, "Ключ доступа к серверу", existing?.apiKey ?: "", password = false)
        box.addView(nameField.root)
        box.addView(addrField.root)
        box.addView(keyField.root)
        box.addView(
            Ui.muted(
                ctx,
                "Адрес указывайте по доменному имени из сертификата узла " +
                    "(например llight3d.ru): сертификат проверяется штатно, по IP он не подойдёт.",
            ).apply { setPadding(0, Ui.dp(ctx, 8), 0, 0) },
        )
        val dialog = MaterialAlertDialogBuilder(ctx)
            .setTitle(if (existing == null) "Новый сервер" else "Изменить сервер")
            .setView(box)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.save, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val name = nameField.edit.text?.toString()?.trim().orEmpty()
                val addrRaw = addrField.edit.text?.toString()?.trim().orEmpty()
                val apiKey = keyField.edit.text?.toString()?.trim().orEmpty()
                if (addrRaw.isBlank()) {
                    addrField.error = "Укажите адрес"
                    return@setOnClickListener
                }
                if (apiKey.isBlank()) {
                    keyField.error = "Укажите ключ доступа"
                    return@setOnClickListener
                }
                val (host, port) = Server.parseAddress(addrRaw)
                if (host.isBlank()) {
                    addrField.error = "Проверьте адрес"
                    return@setOnClickListener
                }
                addrField.error = null
                keyField.error = null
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

    private var items: List<ServerRow> = emptyList()
    private var activeId: String? = null

    fun submit(rows: List<ServerRow>, activeId: String?) {
        this.items = rows
        this.activeId = activeId
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val b = ItemServerBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return VH(b)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val row = items[position]
        val s = row.server
        val ctx = holder.b.root.context
        with(holder.b) {
            name.text = s.name
            host.text = s.host + ":" + s.port
            active.visibility = if (s.id == activeId) View.VISIBLE else View.GONE
            val dash = row.dash
            val statusText = when {
                row.loading -> "Проверка…"
                dash == null -> row.error ?: "Нет данных"
                else -> ServerDetails.versionLine(dash)
            }
            status.text = statusText
            status.setTextColor(Ui.color(ctx, if (dash == null && !row.loading) R.color.bad else R.color.muted))
            details.removeAllViews()
            if (dash != null) ServerDetails.fillServerCard(ctx, details, dash)
            activate.setOnClickListener { onPick(s) }
            edit.setOnClickListener { onEdit(s) }
            delete.setOnClickListener { onDelete(s) }
        }
    }

    class VH(val b: ItemServerBinding) : RecyclerView.ViewHolder(b.root)
}

