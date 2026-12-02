package ru.lazeyka.panel

import android.os.Bundle
import android.view.View
import androidx.fragment.app.Fragment
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Общая основа экранов: фоновые запросы. Всё, что нужно сделать в UI-потоке,
 * выполняется через Bg.ui; фрагмент проверяет isAdded перед обращением к view.
 *
 * Подтверждения сертификата здесь больше нет: TLS штатный, проверку цепочки и
 * имени хоста делает система, а запоминать отпечатки незачем.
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

    /** Запрос к серверу; ошибки уходят в общий обработчик (или в свой). */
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
            (fail ?: { Ui.error(requireContext(), it) }).invoke(e)
        }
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
