package ru.lazeyka.admin

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/**
 * Карта мира без сети и сторонних библиотек: равнопромежуточная проекция,
 * фон — сгенерированная карта мира (Natural Earth 110m land, public domain),
 * поверх — точки активных подключений по lat/lon с сервера.
 */
class WorldMapView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    data class Marker(val title: String, val place: String, val lat: Double, val lon: Double)

    var markers: List<Marker> = emptyList()
        set(value) {
            field = value
            invalidate()
        }

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val mapPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { isFilterBitmap = true }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val labelBg = Paint(Paint.ANTI_ALIAS_FLAG)
    private val labelText = Paint(Paint.ANTI_ALIAS_FLAG)
    private val emptyText = Paint(Paint.ANTI_ALIAS_FLAG)

    private val map: Bitmap? = try {
        BitmapFactory.decodeResource(resources, R.drawable.world_map)
    } catch (_: Throwable) {
        null
    }

    init {
        bgPaint.color = Ui.color(context, R.color.map_water)
        dotPaint.color = Ui.color(context, R.color.brand)
        ringPaint.color = Ui.color(context, R.color.surface)
        ringPaint.strokeWidth = Ui.dp(context, 2).toFloat()
        labelBg.color = Ui.color(context, R.color.surface)
        labelText.color = Ui.color(context, R.color.text)
        labelText.textSize = Ui.dp(context, 11).toFloat()
        emptyText.color = Ui.color(context, R.color.muted)
        emptyText.textSize = Ui.dp(context, 12).toFloat()
        emptyText.textAlign = Paint.Align.CENTER
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val r = Ui.dp(context, 14).toFloat()
        canvas.drawRoundRect(0f, 0f, w, h, r, r, bgPaint)

        val bmp = map
        if (bmp != null) {
            // Проекция 2:1 укладывается по ширине, по высоте может остаться поля.
            val scale = w / bmp.width.toFloat()
            val dh = bmp.height * scale
            val top = (h - dh) / 2f
            canvas.save()
            canvas.clipRect(0f, 0f, w, h)
            canvas.drawBitmap(bmp, null, RectF(0f, top, w, top + dh), mapPaint)
            canvas.restore()
        }

        if (markers.isEmpty()) {
            canvas.drawText(
                "Нет данных о местоположении подключений",
                w / 2f,
                h / 2f,
                emptyText,
            )
            return
        }

        val dot = Ui.dp(context, 6).toFloat()
        for (m in markers) {
            val x = ((m.lon + 180.0) / 360.0 * w).toFloat()
            val y = ((90.0 - m.lat) / 180.0 * h).toFloat()
            canvas.drawCircle(x, y, dot + Ui.dp(context, 2), ringPaint)
            canvas.drawCircle(x, y, dot, dotPaint)
        }

        // Подписи для первых точек: место и имя клиента.
        var labels = 0
        for (m in markers) {
            if (labels >= 8) break
            val x = ((m.lon + 180.0) / 360.0 * w).toFloat()
            val y = ((90.0 - m.lat) / 180.0 * h).toFloat()
            val text = if (m.place.isNotBlank()) "${m.title} · ${m.place}" else m.title
            val tw = labelText.measureText(text)
            val pad = Ui.dp(context, 4).toFloat()
            val ty = (y - dot - Ui.dp(context, 20)).coerceAtLeast(2f)
            val left = (x - tw / 2 - pad).coerceIn(2f, (w - tw - 2 * pad).coerceAtLeast(2f))
            canvas.drawRoundRect(left, ty, left + tw + 2 * pad, ty + Ui.dp(context, 15), pad, pad, labelBg)
            canvas.drawText(text, left + pad, ty + Ui.dp(context, 11), labelText)
            labels++
        }
    }
}
