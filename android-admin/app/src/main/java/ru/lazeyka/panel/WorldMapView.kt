package ru.lazeyka.panel

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View

/**
 * Карта мира без сети и сторонних библиотек: равнопромежуточная проекция,
 * фон — сгенерированная карта мира (Natural Earth 110m land, public domain),
 * поверх — точки активных подключений по lat/lon с сервера.
 *
 * Карта двигается пальцем, масштабируется щипком и двойным касанием; кнопки
 * «+»/«−»/«обзор» на экране подключений вызывают zoomIn/zoomOut/reset.
 * focus(i) приближает карту к конкретному подключению — это происходит при
 * нажатии на строку подключения внизу экрана.
 */
class WorldMapView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {

    data class Marker(
        val title: String,
        val place: String,
        val lat: Double,
        val lon: Double,
    )

    var markers: List<Marker> = emptyList()
        set(value) {
            field = value
            if (focusIndex !in value.indices) focusIndex = -1
            clamp()
            invalidate()
        }

    /** Нажали на точку на карте: сообщаем индекс, чтобы подсветить строку. */
    var onMarkerTap: ((Int) -> Unit)? = null

    private var focusIndex = -1
    private var scale = 1f
    private var tx = 0f
    private var ty = 0f
    private var contentW = 1f
    private var contentH = 1f

    private val minScale = 1f
    private val maxScale = 8f

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val mapPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { isFilterBitmap = true }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val focusRing = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val labelBg = Paint(Paint.ANTI_ALIAS_FLAG)
    private val labelText = Paint(Paint.ANTI_ALIAS_FLAG)
    private val emptyText = Paint(Paint.ANTI_ALIAS_FLAG)
    private val clipPath = Path()
    private val clipRect = RectF()

    private val map: Bitmap? = try {
        BitmapFactory.decodeResource(resources, R.drawable.world_map)
    } catch (_: Throwable) {
        null
    }

    private val gesture = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDown(e: MotionEvent): Boolean = true

        override fun onScroll(e1: MotionEvent?, e2: MotionEvent, dx: Float, dy: Float): Boolean {
            tx -= dx
            ty -= dy
            clamp()
            invalidate()
            return true
        }

        override fun onDoubleTap(e: MotionEvent): Boolean {
            if (scale > 2f) {
                reset()
            } else {
                zoomAt(3f, e.x, e.y)
            }
            return true
        }

        override fun onSingleTapUp(e: MotionEvent): Boolean {
            val hit = nearestMarker(e.x, e.y)
            if (hit >= 0) {
                onMarkerTap?.invoke(hit)
                return true
            }
            return false
        }
    })

    private val pinch = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScale(detector: ScaleGestureDetector): Boolean {
            zoomAt(scale * detector.scaleFactor, detector.focusX, detector.focusY)
            return true
        }
    })

    init {
        bgPaint.color = Ui.color(context, R.color.map_water)
        dotPaint.color = Ui.color(context, R.color.brand)
        ringPaint.color = Ui.color(context, R.color.surface)
        ringPaint.strokeWidth = Ui.dp(context, 2).toFloat()
        focusRing.color = Ui.color(context, R.color.brand)
        focusRing.strokeWidth = Ui.dp(context, 2.5f.toInt()).toFloat()
        labelBg.color = Ui.color(context, R.color.surface)
        labelText.color = Ui.color(context, R.color.text)
        labelText.textSize = Ui.dp(context, 11).toFloat()
        emptyText.color = Ui.color(context, R.color.muted)
        emptyText.textSize = Ui.dp(context, 12).toFloat()
        emptyText.textAlign = Paint.Align.CENTER
        isClickable = true
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        updateContentSize(w.toFloat(), h.toFloat())
        clamp()
    }

    /**
     * Карта вписывается по ширине: виден весь мир и все точки. Пустые полосы
     * сверху и снизу совпадают по цвету с водой на самой карте, поэтому шва
     * не видно ни в тёмной, ни в светлой теме.
     */
    private fun updateContentSize(w: Float, h: Float) {
        contentW = w
        contentH = w / 2f
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        parent?.requestDisallowInterceptTouchEvent(true)
        var used = gesture.onTouchEvent(event)
        used = pinch.onTouchEvent(event) || used
        if (event.actionMasked == MotionEvent.ACTION_DOWN && !isEnabled) return false
        if (event.actionMasked == MotionEvent.ACTION_UP ||
            event.actionMasked == MotionEvent.ACTION_CANCEL
        ) {
            parent?.requestDisallowInterceptTouchEvent(false)
        }
        if (!used && event.actionMasked == MotionEvent.ACTION_UP) performClick()
        return true
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    // --- управление масштабом -------------------------------------------------

    fun focus(index: Int) {
        focusIndex = index
        val m = markers.getOrNull(index) ?: return
        if (width == 0) return
        scale = 3.5f
        val (x, y) = project(m.lat, m.lon)
        tx = width / 2f - x * scale
        ty = height / 2f - y * scale
        clamp()
        invalidate()
    }

    /** Снять приближение к точке, оставив текущий масштаб. */
    fun clearMapFocus() {
        focusIndex = -1
        invalidate()
    }

    fun zoomIn() = zoomAt(scale * 1.6f, width / 2f, height / 2f)

    fun zoomOut() = zoomAt(scale / 1.6f, width / 2f, height / 2f)

    fun reset() {
        focusIndex = -1
        scale = 1f
        tx = 0f
        ty = 0f
        clamp()
        invalidate()
    }

    /** true — карта сейчас приближена или сдвинута (для кнопки «обзор»). */
    fun isMoved(): Boolean = focusIndex >= 0 || scale > 1.01f

    private fun zoomAt(target: Float, fx: Float, fy: Float) {
        val next = target.coerceIn(minScale, maxScale)
        if (next == scale) return
        val cx = (fx - tx) / scale
        val cy = (fy - ty) / scale
        scale = next
        tx = fx - cx * scale
        ty = fy - cy * scale
        clamp()
        invalidate()
    }

    private fun clamp() {
        if (width <= 0 || height <= 0) return
        val w = width.toFloat()
        val h = height.toFloat()
        val sw = contentW * scale
        val sh = contentH * scale
        tx = if (sw <= w) (w - sw) / 2f else tx.coerceIn(w - sw, 0f)
        ty = if (sh <= h) (h - sh) / 2f else ty.coerceIn(h - sh, 0f)
    }

    private fun project(lat: Double, lon: Double): Pair<Float, Float> {
        val x = ((lon + 180.0) / 360.0 * contentW).toFloat()
        val y = ((90.0 - lat) / 180.0 * contentH).toFloat()
        return x to y
    }

    private fun screenOf(m: Marker): Pair<Float, Float> {
        val (x, y) = project(m.lat, m.lon)
        return (x * scale + tx) to (y * scale + ty)
    }

    private fun nearestMarker(px: Float, py: Float): Int {
        var best = -1
        var bestDist = Ui.dp(context, 26).toFloat()
        for (i in markers.indices) {
            val (x, y) = screenOf(markers[i])
            val d = Math.hypot((px - x).toDouble(), (py - y).toDouble()).toFloat()
            if (d < bestDist) {
                bestDist = d
                best = i
            }
        }
        return best
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        updateContentSize(w, h)
        val r = Ui.dp(context, 12).toFloat()
        canvas.drawRoundRect(0f, 0f, w, h, r, r, bgPaint)

        clipRect.set(0f, 0f, w, h)
        clipPath.reset()
        clipPath.addRoundRect(clipRect, r, r, Path.Direction.CW)
        canvas.save()
        canvas.clipPath(clipPath)

        map?.let { bmp ->
            val dst = RectF(tx, ty, tx + contentW * scale, ty + contentH * scale)
            canvas.drawBitmap(bmp, null, dst, mapPaint)
        }

        if (markers.isEmpty()) {
            canvas.drawText("Нет данных о местоположении подключений", w / 2f, h / 2f, emptyText)
            canvas.restore()
            return
        }

        val dot = Ui.dp(context, 5).toFloat()
        val visible = ArrayList<Int>()
        for (i in markers.indices) {
            val (x, y) = screenOf(markers[i])
            if (x < -40f || x > w + 40f || y < -40f || y > h + 40f) continue
            visible.add(i)
        }
        if (visible.isEmpty()) {
            canvas.restore()
            return
        }

        // Подписи рисуем до точек: у приближённой карты — у всех, у общей — у первых,
        // приоритет у выбранной точки. Пересекающиеся подписи поднимаем выше.
        val labelLimit = if (scale >= 1.6f) markers.size else 8
        val ordered = visible.sortedBy { if (it == focusIndex) 0 else 1 }
        val placed = ArrayList<RectF>()
        val labelH = Ui.dp(context, 15).toFloat()
        for (i in ordered) {
            if (placed.size >= labelLimit) break
            val m = markers[i]
            val (x, y) = screenOf(m)
            val focused = i == focusIndex
            val text = if (m.place.isNotBlank()) "${m.title} · ${m.place}" else m.title
            val tw = labelText.measureText(text)
            val pad = Ui.dp(context, 4).toFloat()
            var top = (y - dot - Ui.dp(context, 20)).coerceAtLeast(2f)
            val left = (x - tw / 2 - pad).coerceIn(2f, (w - tw - 2 * pad).coerceAtLeast(2f))
            var rect = RectF(left, top, left + tw + 2 * pad, top + labelH)
            var tries = 0
            while (tries < 4 && placed.any { RectF.intersects(it, rect) }) {
                top -= labelH + Ui.dp(context, 2)
                if (top < 2f) {
                    top = (y + dot + Ui.dp(context, 6)).coerceAtMost(h - labelH - 2f)
                }
                rect = RectF(left, top, left + tw + 2 * pad, top + labelH)
                tries++
            }
            if (placed.any { RectF.intersects(it, rect) }) continue
            placed.add(rect)
            labelBg.alpha = if (focused) 255 else 220
            canvas.drawRoundRect(rect, pad, pad, labelBg)
            labelText.color = if (focused) {
                Ui.color(context, R.color.brand)
            } else {
                Ui.color(context, R.color.text)
            }
            canvas.drawText(text, left + pad, top + Ui.dp(context, 11), labelText)
        }

        for (i in visible) {
            val (x, y) = screenOf(markers[i])
            val focused = i == focusIndex
            canvas.drawCircle(x, y, dot + Ui.dp(context, if (focused) 5 else 2), ringPaint)
            canvas.drawCircle(x, y, if (focused) dot + 2 else dot, dotPaint)
            if (focused) {
                canvas.drawCircle(x, y, dot + Ui.dp(context, 8), focusRing)
            }
        }
        canvas.restore()
    }
}

