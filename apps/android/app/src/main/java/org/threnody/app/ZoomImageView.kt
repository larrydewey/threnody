package org.threnody.app

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Matrix
import android.graphics.RectF
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.ViewConfiguration
import android.widget.ImageView
import kotlin.math.abs

/**
 * How far to move an image on one axis so it never leaves the view: its
 * edges stay at or past the view's when it is larger, and it is centred
 * when it is smaller. `start` and `end` are the image's edges now.
 */
fun panCorrection(start: Float, end: Float, view: Float): Float = when {
    end - start <= view -> (view - (end - start)) / 2 - start
    start > 0 -> -start
    end < view -> view - end
    else -> 0f
}

/**
 * One photo of the viewer: pinch or double-tap to zoom, drag to look
 * around when zoomed in. Not zoomed in, sideways drags are the pager's
 * (the next photo), and dragging up or down closes the viewer. Zoomed in,
 * the pager gets a sideways drag only at the photo's edge.
 */
class ZoomImageView(ctx: Context) : ImageView(ctx) {
    /** A single tap. */
    var onTap: () -> Unit = {}
    /** Zooming in started: a sharper picture is worth decoding. */
    var onZoom: () -> Unit = {}
    /** Dragged up or down by this much of the view's height (0 to 1). */
    var onDrag: (Float) -> Unit = {}
    /** Dragged far enough and let go. */
    var onDismiss: () -> Unit = {}

    /** Off for a video's still: it only closes and passes taps on. */
    var zoomable = true

    private val view = Matrix()
    private val slop = ViewConfiguration.get(ctx).scaledTouchSlop
    private var downX = 0f
    private var downY = 0f
    private var closing = false
    /** More than one finger touched since the first went down: not a drag to close. */
    private var pinched = false

    init {
        scaleType = ScaleType.MATRIX
    }

    private fun bounds(): RectF? {
        val d = drawable ?: return null
        if (d.intrinsicWidth <= 0 || d.intrinsicHeight <= 0 || width == 0 || height == 0) return null
        return RectF(0f, 0f, d.intrinsicWidth.toFloat(), d.intrinsicHeight.toFloat()).also { view.mapRect(it) }
    }

    private fun fittedScale(): Float {
        val d = drawable ?: return 1f
        return minOf(width.toFloat() / d.intrinsicWidth, height.toFloat() / d.intrinsicHeight)
    }

    private fun scale(): Float = FloatArray(9).also { view.getValues(it) }[Matrix.MSCALE_X]

    val zoomed: Boolean get() = drawable != null && scale() > fittedScale() * 1.01f

    /** Fits the whole photo in view. */
    fun fit() {
        val d = drawable ?: return
        if (width == 0 || height == 0 || d.intrinsicWidth <= 0 || d.intrinsicHeight <= 0) return
        view.setRectToRect(
            RectF(0f, 0f, d.intrinsicWidth.toFloat(), d.intrinsicHeight.toFloat()),
            RectF(0f, 0f, width.toFloat(), height.toFloat()),
            Matrix.ScaleToFit.CENTER,
        )
        imageMatrix = view
    }

    /** Shows the same photo decoded at another size, exactly where it is now. */
    fun replace(set: () -> Unit) {
        val at = bounds()
        set()
        val d = drawable ?: return
        if (at == null) return fit()
        view.setRectToRect(
            RectF(0f, 0f, d.intrinsicWidth.toFloat(), d.intrinsicHeight.toFloat()), at, Matrix.ScaleToFit.FILL,
        )
        imageMatrix = view
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        fit()
    }

    /** Keeps the photo over the view, and shows it there. */
    private fun settle() {
        bounds()?.let {
            view.postTranslate(panCorrection(it.left, it.right, width.toFloat()), panCorrection(it.top, it.bottom, height.toFloat()))
        }
        imageMatrix = view
    }

    private fun zoomBy(factor: Float, x: Float, y: Float) {
        if (drawable == null) return
        val fitted = fittedScale()
        val now = scale()
        val to = (now * factor).coerceIn(fitted, fitted * MAX_ZOOM)
        view.postScale(to / now, to / now, x, y)
        settle()
    }

    private val pinch = ScaleGestureDetector(ctx, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScaleBegin(d: ScaleGestureDetector): Boolean {
            onZoom()
            return true
        }

        override fun onScale(d: ScaleGestureDetector): Boolean {
            zoomBy(d.scaleFactor, d.focusX, d.focusY)
            return true
        }
    })

    private val gestures = GestureDetector(ctx, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDown(e: MotionEvent) = true

        override fun onSingleTapConfirmed(e: MotionEvent): Boolean {
            performClick()
            return true
        }

        override fun onDoubleTap(e: MotionEvent): Boolean {
            if (!zoomable) return true
            if (zoomed) return true.also { fit() }
            onZoom()
            zoomBy(DOUBLE_TAP_ZOOM, e.x, e.y)
            return true
        }

        override fun onScroll(e1: MotionEvent?, e2: MotionEvent, dx: Float, dy: Float): Boolean {
            if (!zoomed || closing) return false
            // At the photo's edge, still pulling: on to the next one.
            val b = bounds() ?: return false
            val atEdge = (dx < 0 && b.left >= -1f) || (dx > 0 && b.right <= width + 1f)
            if (atEdge && !pinched && abs(dx) > abs(dy)) parent?.requestDisallowInterceptTouchEvent(false)
            view.postTranslate(-dx, -dy)
            settle()
            return true
        }
    })

    override fun performClick(): Boolean {
        super.performClick()
        onTap()
        return true
    }

    @SuppressLint("ClickableViewAccessibility") // Taps reach performClick through the detector.
    override fun onTouchEvent(ev: MotionEvent): Boolean {
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = ev.rawX
                downY = ev.rawY
                closing = false
                pinched = false
                if (zoomed) parent?.requestDisallowInterceptTouchEvent(true)
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                pinched = true
                parent?.requestDisallowInterceptTouchEvent(true)
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = ev.rawX - downX
                val dy = ev.rawY - downY
                if (!closing && !pinched && !zoomed && abs(dy) > slop && abs(dy) > abs(dx) * 1.5f) {
                    closing = true
                    parent?.requestDisallowInterceptTouchEvent(true)
                }
                if (closing) {
                    translationY = dy
                    onDrag((abs(dy) / height.coerceAtLeast(1)).coerceAtMost(1f))
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> if (closing) {
                if (ev.actionMasked == MotionEvent.ACTION_UP && abs(translationY) > height * DISMISS_AT) {
                    onDismiss()
                } else {
                    animate().translationY(0f).setDuration(150).start()
                    onDrag(0f)
                }
            }
        }
        if (!closing) {
            if (zoomable) pinch.onTouchEvent(ev)
            gestures.onTouchEvent(ev)
        }
        return true
    }

    private companion object {
        const val MAX_ZOOM = 8f
        const val DOUBLE_TAP_ZOOM = 2.5f
        /** How much of the height a drag must cover to close the viewer. */
        const val DISMISS_AT = 0.15f
    }
}
