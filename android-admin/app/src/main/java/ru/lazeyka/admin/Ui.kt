package ru.lazeyka.admin

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.InputType
import android.text.method.ScrollingMovementMethod
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder

/** Мелкие помощники для экранов: тосты, ошибки, диалоги, карточки. */
object Ui {
    fun toast(ctx: Context, message: String) {
        Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
    }

    fun copy(ctx: Context, label: String, text: String) {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast(ctx, ctx.getString(R.string.copied))
    }

    fun errorText(e: Throwable): String = when (e) {
        is Api.PinRequired -> "Нужно подтвердить сертификат сервера. Отпечаток: ${Api.shortFingerprint(e.fingerprint)}"
        is Api.PinMismatch -> "Сертификат сервера не совпал с сохранённым — возможно, сервер переустановили. Откройте «Серверы» и обновите доверие."
        is Api.ApiException -> e.message ?: "Ошибка связи"
        else -> e.message ?: "Неизвестная ошибка"
    }

    fun error(ctx: Context, e: Throwable) {
        toast(ctx, errorText(e))
    }

    fun dp(ctx: Context, value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), ctx.resources.displayMetrics).toInt()

    fun color(ctx: Context, res: Int): Int = androidx.core.content.ContextCompat.getColor(ctx, res)

    fun text(ctx: Context, text: String, sizeSp: Float = 14f, colorRes: Int = R.color.text, mono: Boolean = false): TextView {
        val v = TextView(ctx)
        v.text = text
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
        v.setTextColor(color(ctx, colorRes))
        if (mono) v.typeface = Typeface.MONOSPACE
        v.setLineSpacing(0f, 1.15f)
        return v
    }

    fun title(ctx: Context, text: String): TextView =
        text(ctx, text, 16f, R.color.text).apply { typeface = Typeface.DEFAULT_BOLD }

    /** Заголовок группы внутри экрана: 15sp, полужирный, отступ сверху. */
    fun section(ctx: Context, text: String): TextView =
        text(ctx, text, 15f, R.color.text).apply {
            typeface = Typeface.DEFAULT_BOLD
            setPadding(0, dp(ctx, 16), 0, dp(ctx, 6))
        }

    fun muted(ctx: Context, text: String, sizeSp: Float = 13f): TextView =
        text(ctx, text, sizeSp, R.color.muted)

    /**
     * Строка «подпись — значение» в две строки. Фиксированных ширин нет,
     * поэтому при крупном системном шрифте ничего не наложится и не обрежется.
     */
    fun kv(ctx: Context, label: String, value: String, mono: Boolean = false): View {
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(ctx, 6), 0, 0)
        }
        box.addView(text(ctx, label, 11.5f, R.color.muted))
        box.addView(text(ctx, value, 12.5f, R.color.text, mono).apply {
            setLineSpacing(0f, 1.12f)
            setTextIsSelectable(true)
        })
        return box
    }

    /** Полоса ресурса: подпись и процент, подробность, шкала. */
    fun meter(ctx: Context, label: String, percent: Double, detail: String): View {
        val value = percent.coerceIn(0.0, 100.0)
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(ctx, 8), 0, 0)
        }
        val head = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        head.addView(text(ctx, label, 12.5f, R.color.text).apply {
            typeface = Typeface.DEFAULT_BOLD
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        head.addView(text(ctx, Fmt.pct(value), 12.5f, toneColor(value)).apply {
            typeface = Typeface.DEFAULT_BOLD
        })
        box.addView(head)
        if (detail.isNotBlank()) {
            box.addView(text(ctx, detail, 11.5f, R.color.muted).apply {
                setPadding(0, dp(ctx, 1), 0, 0)
            })
        }
        box.addView(ProgressBar(ctx, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = value.toInt()
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(ctx, 6),
            ).apply { topMargin = dp(ctx, 4) }
            progressTintList = android.content.res.ColorStateList.valueOf(color(ctx, toneColor(value)))
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(color(ctx, R.color.line))
        })
        return box
    }

    fun toneColor(value: Double): Int = when {
        value >= 88 -> R.color.bad
        value >= 65 -> R.color.warn
        else -> R.color.ok
    }

    fun card(ctx: Context): MaterialCardView = MaterialCardView(ctx).apply {
        radius = dp(ctx, 12).toFloat()
        cardElevation = 0f
        setCardBackgroundColor(color(ctx, R.color.surface))
        strokeWidth = dp(ctx, 1)
        strokeColor = color(ctx, R.color.line)
        // Отступ снизу, как у карточек в клиенте: между панелями 12dp.
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(ctx, 12) }
    }

    /** Содержимое карточки: поля 16dp со всех сторон, как в клиенте. */
    fun cardBox(ctx: Context): LinearLayout = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(ctx, 16), dp(ctx, 16), dp(ctx, 16), dp(ctx, 16))
    }

    /** Кнопка-действие в строке карточки (мелкая, текстовая). */
    fun smallButton(ctx: Context, text: String, colorRes: Int = R.color.brand): com.google.android.material.button.MaterialButton =
        com.google.android.material.button.MaterialButton(ctx, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
            this.text = text
            textSize = 12.5f
            minWidth = 0
            minimumWidth = 0
            minHeight = 0
            minimumHeight = 0
            setPadding(dp(ctx, 6), dp(ctx, 4), dp(ctx, 6), dp(ctx, 4))
            setTextColor(color(ctx, colorRes))
            isAllCaps = false
        }

    fun vpad(ctx: Context, v: View, p: Int): View {
        v.setPadding(dp(ctx, p), dp(ctx, p), dp(ctx, p), dp(ctx, p))
        return v
    }

    fun divider(ctx: Context): View = View(ctx).apply {
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(ctx, 1)).apply {
            topMargin = dp(ctx, 8)
            bottomMargin = dp(ctx, 8)
        }
        setBackgroundColor(color(ctx, R.color.line))
    }

    /** Диалог с многострочным текстом (ключи, QR-подпись, журнал). */
    fun showText(ctx: Context, title: String, text: String, copyLabel: String? = null) {
        val tv = text(ctx, text, 12.5f, R.color.text, mono = true).apply {
            setPadding(dp(ctx, 16), dp(ctx, 8), dp(ctx, 16), dp(ctx, 8))
            maxHeight = dp(ctx, 420)
            movementMethod = ScrollingMovementMethod()
            setTextIsSelectable(true)
        }
        val b = MaterialAlertDialogBuilder(ctx).setTitle(title).setView(tv).setPositiveButton(R.string.close, null)
        if (copyLabel != null) b.setNeutralButton(copyLabel) { _, _ -> copy(ctx, copyLabel, text) }
        b.show()
    }

    fun confirm(ctx: Context, title: String, message: String, okText: String = "Да", onOk: () -> Unit) {
        MaterialAlertDialogBuilder(ctx)
            .setTitle(title)
            .setMessage(message)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(okText) { _, _ -> onOk() }
            .show()
    }

    /** Показывает QR-код ключа; под ним — кнопка копирования текста. */
    fun showQr(ctx: Context, title: String, text: String) {
        val bmp = Qr.bitmap(text, dp(ctx, 300))
        if (bmp == null) {
            toast(ctx, "QR не построился")
            return
        }
        val iv = android.widget.ImageView(ctx).apply {
            setImageBitmap(bmp)
            setPadding(dp(ctx, 20), dp(ctx, 12), dp(ctx, 20), dp(ctx, 4))
            adjustViewBounds = true
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle(title)
            .setView(iv)
            .setNegativeButton(R.string.close, null)
            .setNeutralButton(R.string.copy) { _, _ -> copy(ctx, title, text) }
            .show()
    }

    fun field(ctx: Context, hint: String, value: String = "", password: Boolean = false, multiline: Boolean = false): Field {
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(ctx, 8), 0, 0)
        }
        box.addView(text(ctx, hint, 12f, R.color.muted).apply { setPadding(dp(ctx, 2), 0, 0, 0) })
        val edit = android.widget.EditText(ctx).apply {
            setText(value)
            setTextColor(color(ctx, R.color.text))
            setHintTextColor(color(ctx, R.color.muted))
            textSize = 15f
            setBackground(roundDrawable(ctx, R.color.field, R.color.line))
            setPadding(dp(ctx, 12), dp(ctx, 12), dp(ctx, 12), dp(ctx, 12))
            minHeight = dp(ctx, 48)
            if (password) inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            if (multiline) {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
                minLines = 3
                gravity = android.view.Gravity.TOP or android.view.Gravity.START
            }
            setSingleLine(!multiline)
        }
        box.addView(edit, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        val err = text(ctx, "", 11.5f, R.color.bad).apply {
            setPadding(dp(ctx, 2), dp(ctx, 4), 0, 0)
            visibility = View.GONE
        }
        box.addView(err)
        return Field(box, edit, err)
    }

    private fun roundDrawable(ctx: Context, fillRes: Int, strokeRes: Int): android.graphics.drawable.GradientDrawable =
        android.graphics.drawable.GradientDrawable().apply {
            setColor(color(ctx, fillRes))
            cornerRadius = dp(ctx, 12).toFloat()
            setStroke(dp(ctx, 1), color(ctx, strokeRes))
        }

    fun dialogBuilder(ctx: Context): MaterialAlertDialogBuilder = MaterialAlertDialogBuilder(ctx)

    fun alert(ctx: Context): AlertDialog.Builder = AlertDialog.Builder(ctx)
}

/** Поле ввода в диалоге: подпись, рамка и место для сообщения об ошибке. */
class Field(
    val root: android.widget.LinearLayout,
    val edit: android.widget.EditText,
    private val errorView: TextView,
) {
    var error: String?
        get() = if (errorView.visibility == View.VISIBLE) errorView.text?.toString() else null
        set(value) {
            if (value.isNullOrBlank()) {
                errorView.visibility = View.GONE
                errorView.text = ""
            } else {
                errorView.text = value
                errorView.visibility = View.VISIBLE
            }
        }
}

