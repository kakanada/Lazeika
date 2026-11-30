package ru.lazeyka.admin

import android.content.Context
import android.os.Bundle
import android.view.View
import androidx.fragment.app.Fragment
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Общая основа экранов: фоновые запросы, выбор сервера и подтверждение
 * сертификата (TOFU-pinning). Всё, что нужно сделать в UI-потоке, выполняется
 * через Bg.ui; фрагмент проверяет isAdded перед обращением к view.
 */
abstract class BaseFragment(layout: Int) : Fragment(layout) {

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        onReady(view)
        refresh()
    }

    protected abstract fun onReady(view: View)

    /** Перечитать данные экрана. */
    abstract fun refresh()

    protected fun activeServer(): Server? = Store.activeServer()

    protected fun io(work: () -> Unit) {
        Bg.io { if (isAdded) work() }
    }

    protected fun <T> load(
        work: () -> T,
        done: (T) -> Unit,
        fail: (Throwable) -> Unit = { if (isAdded) Ui.error(requireContext(), it) },
    ) {
        Bg.io {
            try {
                val r = work()
                Bg.ui { if (isAdded) done(r) }
            } catch (e: Throwable) {
                Bg.ui { if (isAdded) fail(e) }
            }
        }
    }

    /** Запрос с автоматическим предложением доверия сертификату. */
    protected fun <T> requestWithTrust(server: Server, work: (Server) -> T, done: (T) -> Unit) {
        requestWithTrust(server, work, done, null)
    }

    /**
     * То же, но с собственным обработчиком ошибки. Перегрузка нужна, чтобы
     * привычная запись `requestWithTrust(s, work) { ... }` (лямбда в конце —
     * это `done`) продолжала работать: в четырёхпараметрической версии
     * последним стоит `fail`.
     */
    protected fun <T> requestWithTrust(
        server: Server,
        work: (Server) -> T,
        done: (T) -> Unit,
        fail: ((Throwable) -> Unit)?,
    ) {
        load({ work(server) }, done) { e ->
            if (!isAdded) return@load
            when (e) {
                is Api.PinRequired -> showTrust(server, e.fingerprint) {
                    val fresh = Store.servers().firstOrNull { it.id == server.id } ?: return@showTrust
                    requestWithTrust(fresh, work, done, fail)
                }
                is Api.PinMismatch -> {
                    MaterialAlertDialogBuilder(requireContext())
                        .setTitle("Сертификат изменился")
                        .setMessage(
                            "У сервера «${server.name}» другой сертификат, чем раньше.\n\n" +
                                "Новый отпечаток:\n${e.fingerprint}\n\n" +
                                "Если сервер переустанавливали — обновите доверие. Если нет — это может быть подмена.",
                        )
                        .setNegativeButton("Отмена", null)
                        .setPositiveButton("Доверять новому") { _, _ ->
                            Store.updatePin(server.id, e.fingerprint)
                            val fresh = Store.servers().firstOrNull { it.id == server.id } ?: return@setPositiveButton
                            requestWithTrust(fresh, work, done, fail)
                        }
                        .show()
                }
                else -> (fail ?: { Ui.error(requireContext(), it) }).invoke(e)
            }
        }
    }

    protected fun showTrust(server: Server, fingerprint: String, onTrust: () -> Unit) {
        if (!isAdded) return
        MaterialAlertDialogBuilder(requireContext())
            .setTitle("Подключение к ${server.name}")
            .setMessage(
                "Адрес: ${server.host}:${server.port}\n\n" +
                    "Отпечаток сертификата:\n$fingerprint\n\n" +
                    "Запомнить этот сертификат и доверять только ему?",
            )
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Довериться") { _, _ ->
                Store.updatePin(server.id, fingerprint)
                onTrust()
            }
            .show()
    }

    /** Диалог выбора активного сервера (общий для всех экранов). */
    protected fun pickServer(onPicked: () -> Unit = { refresh() }) {
        val ctx = context ?: return
        val servers = Store.servers()
        if (servers.isEmpty()) {
            Ui.toast(ctx, "Серверов нет — добавьте в разделе «Серверы»")
            return
        }
        val active = Store.activeId()
        val names = servers.map { (if (it.id == active) "● " else "○ ") + it.name + " · " + it.host }.toTypedArray()
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Сервер")
            .setItems(names) { _, which ->
                Store.setActiveId(servers[which].id)
                (activity as? MainActivity)?.paintSubtitle()
                onPicked()
            }
            .show()
    }

    /** Параллельно выполнить запросы по всем серверам. */
    protected fun <T> mapServers(
        servers: List<Server>,
        work: (Server) -> T,
        done: (List<Pair<Server, Result<T>>>) -> Unit,
    ) {
        load({
            val pool = Executors.newFixedThreadPool(servers.size.coerceAtLeast(1))
            try {
                val futures = servers.map { s ->
                    s to pool.submit(java.util.concurrent.Callable { work(s) })
                }
                futures.map { (s, f) ->
                    s to try {
                        Result.success(f.get(45, TimeUnit.SECONDS))
                    } catch (e: Throwable) {
                        Result.failure<T>(e.cause ?: e)
                    }
                }
            } finally {
                pool.shutdown()
            }
        }, done)
    }

    protected fun fileTimeNow(): String {
        val t = android.text.format.DateFormat.getTimeFormat(requireContext())
        return t.format(java.util.Date()) + " " + Fmt.zoneLabel()
    }
}
