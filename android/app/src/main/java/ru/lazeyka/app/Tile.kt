package ru.lazeyka.app

import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Плитка «Лазейка» в шторке быстрых настроек: один тап включает и выключает
 * подключение. Если цепочек ещё нет, тап открывает приложение — там проще
 * понять, чего не хватает.
 */
class Tile : TileService() {
    private val ui = Handler(Looper.getMainLooper())
    private var looking = false

    private val pulse = object : Runnable {
        override fun run() {
            paint()
            if (looking) ui.postDelayed(this, 1000)
        }
    }

    override fun onTileAdded() {
        super.onTileAdded()
        paint()
    }

    override fun onStartListening() {
        super.onStartListening()
        // Пока шторка открыта, подпись «Подключается…» должна смениться сама.
        looking = true
        ui.removeCallbacks(pulse)
        ui.post(pulse)
    }

    override fun onStopListening() {
        looking = false
        ui.removeCallbacks(pulse)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (AppState.enabled) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.ACTION_STOP))
            AppState.info("Плитка в шторке: выключаю подключение.")
            paint()
            return
        }
        // Состояние могло не загрузиться, если процесс давно не работал.
        AppState.load(this)
        val readyChains = synchronized(AppState) { AppState.chains.count { it.hops.isNotEmpty() } }
        if (AppState.servers.isEmpty() || readyChains == 0) {
            AppState.warn("Плитка: подключение не настроено. Открываю приложение.")
            openApp("connect")
            return
        }
        if (VpnService.prepare(this) != null) {
            // Разрешение на VPN ещё не выдано — согласование показывает приложение.
            AppState.info("Плитка: нужно разрешить подключение. Открываю приложение.")
            openApp("connect")
            return
        }
        try {
            startForegroundService(Intent(this, TunnelService::class.java))
            AppState.info("Плитка в шторке: включаю подключение.")
            paint()
        } catch (e: Exception) {
            AppState.warn("Плитка не смогла включить подключение. Открываю приложение.")
            openApp("connect")
        }
    }

    private fun openApp(how: String) {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra(MainActivity.EXTRA_ACTION, how)
        try {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        } catch (e: Exception) {
            try {
                startActivity(intent)
            } catch (_: Exception) {
            }
        }
    }

    /** Иконка, подпись и цвет по текущему состоянию. */
    private fun paint() {
        val tile = qsTile ?: return
        val state = Engine.linkState()
        val connecting = AppState.enabled && state != "Подключено"
        tile.icon = Icon.createWithResource(this, R.drawable.ic_vpn)
        tile.label = "Лазейка"
        tile.state = when {
            AppState.enabled -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.subtitle = when {
            !AppState.enabled -> "Выключено"
            connecting -> "Подключается…"
            state == "Подключено" -> "Включено"
            else -> "Включено частично"
        }
        tile.updateTile()
    }

    companion object {
        /** Попросить систему обновить вид плитки после смены состояния. */
        fun request(ctx: android.content.Context) {
            try {
                requestListeningState(ctx, ComponentName(ctx, Tile::class.java))
            } catch (_: Exception) {
            }
        }
    }
}
