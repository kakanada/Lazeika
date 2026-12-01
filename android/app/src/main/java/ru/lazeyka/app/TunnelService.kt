package ru.lazeyka.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.File
import kotlin.concurrent.thread

class TunnelService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var nat: TunNat? = null
    @Volatile private var worker: Thread? = null
    private val life = Any()
    @Volatile private var stopped = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown()
            return START_NOT_STICKY
        }
        startForeground(1, note())
        guardBackgroundThreads()
        if (worker?.isAlive == true) return START_NOT_STICKY
        instance = this
        worker = thread(name = "tunnel", isDaemon = false) {
            try {
                runTunnel()
            } catch (_: Exception) {
                AppState.warn("Подключение оборвалось. Телефон снова в обычной сети.")
            } finally {
                shutdown()
            }
        }
        return START_NOT_STICKY
    }

    private fun runTunnel() {
        File(filesDir, "tunnel-clean").delete()
        File(filesDir, "tunnel-armed").writeText("1")
        val b = Builder()
            .setSession("Лазейка")
            .setMtu(1280)
            .addAddress("10.77.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.77.0.1")
            .addDisallowedApplication(packageName)
            .setBlocking(true)
        val fd = b.establish()
        if (fd == null) {
            AppState.enabled = false
            AppState.error("Система не разрешила подключение. Телефон остался в обычной сети.")
            Tile.request(this)
            return
        }
        tun = fd
        AppState.enabled = true
        Tile.request(this)
        val nat = TunNat(this, java.io.FileInputStream(fd.fileDescriptor), java.io.FileOutputStream(fd.fileDescriptor))
        this.nat = nat
        nat.start()
        AppState.info("Подключение включено. Жду ответа цепочки.")
        while (AppState.enabled && nat.running) {
            Engine.tick()
            // Узел забывает цепочку через 150 секунд без объявлений, поэтому
            // даже при большой «смене сервера» объявляемся не реже раза в минуту.
            // После неудачи повторяем быстро, как замороженный Windows-клиент.
            // Интервал немного случайный: ровный метроном — машинный признак.
            val wait = if (Engine.consumeFastRetry()) 3 else nextRound(AppState.reannounce.coerceIn(15, 600))
            var left = wait * 1000
            while (left > 0 && AppState.enabled && nat.running) {
                Thread.sleep(500)
                left -= 500
                // Сервер ответил «unknown chain» на поток данных — не ждём
                // конца минутной паузы, объявляемся заново сразу.
                if (Engine.consumeFastRetry()) break
            }
        }
    }

    override fun onRevoke() {
        AppState.warn("Система забрала подключение. Телефон снова в обычной сети.")
        shutdown()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun shutdown() {
        synchronized(life) {
            if (stopped) return
            stopped = true
            AppState.enabled = false
            Engine.reset()
            try { nat?.stop() } catch (_: Exception) {}
            nat = null
            try { tun?.close() } catch (_: Exception) {}
            tun = null
            File(filesDir, "tunnel-armed").delete()
            File(filesDir, "tunnel-clean").writeText("1")
            Tile.request(this)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (instance === this) instance = null
        stopSelf()
    }

    private fun note(): Notification {
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.createNotificationChannel(NotificationChannel("lazeyka", "Лазейка", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "lazeyka")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Лазейка")
            .setContentText("Подключение включено")
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_STOP = "stop"
        @Volatile var instance: TunnelService? = null
        fun protect(socket: java.net.Socket): Boolean = instance?.protect(socket) ?: false

        /**
         * Период до следующего объявления, секунды. Верхняя граница — 60 с:
         * узел забывает цепочку через 150 с. Интервал слегка случайный
         * (45–60 с), чтобы в трафике не было ровного метронома.
         */
        fun nextRound(setting: Int): Int {
            val cap = minOf(setting, 60).coerceAtLeast(15)
            val low = maxOf(45, cap * 3 / 4).coerceAtMost(cap)
            return low + kotlin.random.Random.nextInt(cap - low + 1)
        }

        @Volatile private var guarded = false

        /**
         * Неожиданный сбой в фоновом потоке не должен ронять процесс и снимать
         * VPN: поток завершается, подключение продолжает работать.
         */
        fun guardBackgroundThreads() {
            if (guarded) return
            guarded = true
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { t, e ->
                if (t.name == "main") {
                    previous?.uncaughtException(t, e)
                } else {
                    android.util.Log.e("Lazeyka", "сбой в потоке ${t.name}: ${e.javaClass.simpleName}", e)
                    AppState.error("Произошёл сбой, но подключение продолжает работать.")
                }
            }
        }
    }
}
