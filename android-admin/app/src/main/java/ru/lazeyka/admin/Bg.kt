package ru.lazeyka.admin

import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

/** Небольшой пул фоновых потоков и мост в UI-поток. */
object Bg {
    private val pool = Executors.newFixedThreadPool(6)
    private val main = Handler(Looper.getMainLooper())

    fun io(task: () -> Unit) {
        pool.execute {
            try {
                task()
            } catch (_: Throwable) {
            }
        }
    }

    fun ui(task: () -> Unit) {
        main.post(task)
    }
}
