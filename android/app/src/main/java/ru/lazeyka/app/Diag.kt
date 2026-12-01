package ru.lazeyka.app

import android.util.Log
import kotlin.concurrent.thread

/**
 * Диагностика скорости и задержек через рабочую цепочку. Запускается только
 * по Intent extra `diag` (adb shell am start -n ru.lazeyka.app/.MainActivity
 * --ez diag true), в интерфейсе её не видно. Нужна, чтобы сравнивать «до» и
 * «после» правок транспорта на одном и том же эмуляторе.
 *
 * Три нагрузки:
 *  - long   — одно большое скачивание: пропускная способность;
 *  - burst  — несколько мелких скачиваний разом, несколько кругов: похоже на
 *             YouTube Shorts (много коротких сегментов на разные потоки);
 *  - small  — много мелких запросов подряд: задержка установки потока и TTFB.
 */
object Diag {
    private const val TAG = "LazeykaDiag"
    private const val HOST = "speed.cloudflare.com"

    private data class Result(val connectMs: Long, val ttfbMs: Long, val totalMs: Long, val bytes: Int)

    fun run() = thread(name = "diag", isDaemon = true) {
        try {
            if (!waitReady(40_000)) {
                Log.w(TAG, "DIAG нет готовой цепочки")
                return@thread
            }
            longTest()
            bigTargetTest()
            burstTest(flows = 6, bytes = 64 * 1024, rounds = 3)
            smallTest(count = 20, bytes = 8 * 1024)
        } catch (e: Throwable) {
            Log.e(TAG, "DIAG ошибка: ${e.javaClass.simpleName}: ${e.message}")
        }
        Log.i(TAG, "DIAG-DONE")
    }

    private fun waitReady(timeoutMs: Long): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (synchronized(AppState) { AppState.chains.any { it.ready } }) return true
            Thread.sleep(250)
        }
        return false
    }

    private fun chain(): Chain = synchronized(AppState) { AppState.chains.first { it.ready } }

    private fun get(c: Chain, bytes: Int, timeoutMs: Long = 30_000, host: String = HOST, path: String? = null): Result {
        val t0 = System.currentTimeMillis()
        val flow = Engine.openFlow(c, host, 80)
        val connect = System.currentTimeMillis() - t0
        if (flow == null) return Result(connect, -1, connect, 0)
        var first = -1L
        var got = 0
        return try {
            val p = path ?: "/__down?bytes=$bytes"
            flow.send(
                ("GET $p HTTP/1.0\r\nHost: $host\r\n" +
                    "User-Agent: Mozilla/5.0\r\n\r\n").toByteArray(Charsets.US_ASCII)
            )
            val buf = ByteArray(16384)
            while (System.currentTimeMillis() - t0 < timeoutMs) {
                val n = flow.read(buf.size, 100)
                if (n.isNotEmpty()) {
                    if (first < 0) first = System.currentTimeMillis() - t0
                    got += n.size
                    if (got >= bytes) break
                }
                if (!flow.alive) break
            }
            Result(connect, if (first < 0) -1 else first, System.currentTimeMillis() - t0, got)
        } catch (_: Exception) {
            Result(connect, first, System.currentTimeMillis() - t0, got)
        } finally {
            flow.close()
        }
    }

    private fun bigTargetTest() {
        val c = chain()
        val r = get(c, 10 * 1024 * 1024, 60_000, "cachefly.cachefly.net", "/10mb.test")
        val kbps = if (r.totalMs > 0) r.bytes * 1000L / r.totalMs else 0
        Log.i(TAG, "DIAG big bytes=${r.bytes} connect=${r.connectMs} ttfb=${r.ttfbMs} total=${r.totalMs} kbps=$kbps")
    }

    private fun longTest() {
        val c = chain()
        // Прогрев: первый поток поднимает общее соединение, если его ещё нет.
        get(c, 256 * 1024)
        val r = get(c, 5 * 1024 * 1024)
        val kbps = if (r.totalMs > 0) r.bytes * 1000L / r.totalMs else 0
        Log.i(TAG, "DIAG long bytes=${r.bytes} connect=${r.connectMs} ttfb=${r.ttfbMs} " +
            "total=${r.totalMs} kbps=$kbps")
    }

    private fun burstTest(flows: Int, bytes: Int, rounds: Int) {
        val c = chain()
        for (round in 1..rounds) {
            val t0 = System.currentTimeMillis()
            val results = arrayOfNulls<Result>(flows)
            val threads = (0 until flows).map { i ->
                thread(name = "diag-burst-$i", isDaemon = true) {
                    results[i] = get(c, bytes)
                }
            }
            threads.forEach { it.join() }
            results.forEachIndexed { i, r ->
                Log.i(TAG, "DIAG burst flow=$i connect=${r?.connectMs ?: -1} ttfb=${r?.ttfbMs ?: -1} total=${r?.totalMs ?: -1} bytes=${r?.bytes ?: 0}")
            }
            val total = System.currentTimeMillis() - t0
            val ttfb = results.filterNotNull().map { it.ttfbMs }.filter { it >= 0 }
            val got = results.filterNotNull().sumOf { it.bytes }
            Log.i(TAG, "DIAG burst round=$round flows=$flows bytes=$got total=$total " +
                "ttfb_min=${ttfb.minOrNull() ?: -1} ttfb_avg=${if (ttfb.isEmpty()) -1 else ttfb.average().toLong()} " +
                "ttfb_max=${ttfb.maxOrNull() ?: -1}")
        }
    }

    private fun smallTest(count: Int, bytes: Int) {
        val c = chain()
        val t0 = System.currentTimeMillis()
        val ttfb = ArrayList<Long>()
        val connect = ArrayList<Long>()
        var got = 0
        for (i in 0 until count) {
            val r = get(c, bytes)
            got += r.bytes
            connect.add(r.connectMs)
            if (r.ttfbMs >= 0) ttfb.add(r.ttfbMs)
        }
        val total = System.currentTimeMillis() - t0
        Log.i(TAG, "DIAG small count=$count bytes=$got total=$total " +
            "connect_avg=${connect.average().toLong()} " +
            "ttfb_min=${ttfb.minOrNull() ?: -1} ttfb_avg=${if (ttfb.isEmpty()) -1 else ttfb.average().toLong()} " +
            "ttfb_max=${ttfb.maxOrNull() ?: -1}")
    }
}


