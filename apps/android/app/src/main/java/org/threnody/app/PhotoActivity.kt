package org.threnody.app

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.ImageFormat
import android.graphics.Rect
import android.graphics.SurfaceTexture
import android.graphics.drawable.GradientDrawable
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.CaptureResult
import android.hardware.camera2.TotalCaptureResult
import android.hardware.camera2.params.MeteringRectangle
import android.media.ImageReader
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Size
import android.view.GestureDetector
import android.view.Gravity
import android.view.MotionEvent
import android.view.OrientationEventListener
import android.view.ScaleGestureDetector
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import kotlin.math.abs

/** Flash for the next photo. */
enum class Flash(val label: String) { OFF("Flash off"), AUTO("Flash auto"), ON("Flash on") }

/**
 * How far to turn a photo so it is upright. `sensor` is how the camera is
 * mounted and `device` how far the phone is turned from upright, both
 * clockwise in degrees (`device` rounded to a quarter turn here).
 */
fun photoRotation(sensor: Int, device: Int, front: Boolean): Int {
    val turned = (device + 45) / 90 * 90 % 360
    return (sensor + (if (front) 360 - turned else turned)) % 360
}

/**
 * Which of a camera's picture sizes (width to height) to use: the largest
 * 4:3 one of at most `maxPixels`, else the largest of any shape within it,
 * else the smallest there is.
 */
fun photoSize(sizes: List<Pair<Int, Int>>, maxPixels: Long): Pair<Int, Int>? {
    fun area(s: Pair<Int, Int>) = s.first.toLong() * s.second
    val fits = sizes.filter { area(it) <= maxPixels }
    return fits.filter { abs(it.first * 3 - it.second * 4) <= it.first / 50 }.maxByOrNull(::area)
        ?: fits.maxByOrNull(::area)
        ?: sizes.minByOrNull(::area)
}

/**
 * Where in the camera's own picture a tap on the preview falls, both from
 * 0 to 1 from the top left. The preview is the sensor's picture turned
 * upright by `sensor` degrees clockwise, and Android mirrors the front
 * camera's too, as people expect to see themselves.
 */
fun sensorPoint(x: Float, y: Float, sensor: Int, front: Boolean): Pair<Float, Float> {
    val u = if (front) 1 - x else x
    return when (sensor) {
        90 -> y to 1 - u
        180 -> 1 - u to 1 - y
        270 -> 1 - y to u
        else -> u to y
    }
}

/** The start and length of the middle part of `length` that a zoom of `zoom` shows. */
fun zoomCrop(length: Int, zoom: Float): Pair<Int, Int> {
    val shown = (length / zoom.coerceAtLeast(1f)).toInt().coerceIn(1, length)
    return (length - shown) / 2 to shown
}

/**
 * Takes a photo: our camera's picture and a shutter button, then the
 * photo to use or take again. It stays in memory until the chat sends it
 * (then sealed with the chat's photos): never in the gallery, another
 * app, or a plain file. It is encoded afresh from its pixels, so it
 * carries no camera or location details. The camera is on only while
 * this screen's preview is. Pinch to zoom, tap to focus.
 */
class PhotoActivity : Activity() {
    private lateinit var preview: TextureView
    private lateinit var shutter: ImageButton
    private lateinit var flip: ImageButton
    private lateinit var flashChip: TextView
    private lateinit var shooting: View
    private lateinit var review: View
    private lateinit var result: ImageView
    private val ui = Handler(Looper.getMainLooper())
    private val thread = HandlerThread("photo-camera").apply { start() }
    private val handler = Handler(thread.looper)
    private lateinit var turned: OrientationEventListener
    /** How far the phone is turned from upright, clockwise. */
    @Volatile private var orientation = 0

    private var front = false
    private var flash = Flash.OFF
    private var hasFlash = false
    private var sensor = 0
    private var focuses = false
    /** Whether focus, and light, can be measured at a place tapped. */
    private var focusesAt = false
    private var measuresAt = false
    /** The camera's own pixels, which places are given in. */
    private var area = Rect()
    private var zoom = 1f
    private var zooms = 1f..1f
    /** Whether the camera zooms by a ratio (Android 11 on), rather than by cropping. */
    private var byRatio = false
    /** The place tapped, focused on for [FOCUS_MS]. */
    private var place: MeteringRectangle? = null
    private lateinit var zoomChip: TextView
    private lateinit var ring: View
    private val unfocus = Runnable {
        place = null
        ring.visibility = View.GONE
        if (!taking) watch()
    }
    /** Bumped as the camera opens or closes: a callback of an older one does nothing. */
    @Volatile private var opening = 0
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var surface: Surface? = null
    private var taking = false
    private var photo: ByteArray? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)
        front = CallCamera.idFor(this, false) == null
        val dim = Color.argb(140, 0, 0, 0)
        fun round(res: Int, label: String, size: Int, fill: Int, tint: Int, onClick: () -> Unit) = ImageButton(this).apply {
            setImageResource(res)
            imageTintList = ColorStateList.valueOf(tint)
            contentDescription = label
            tooltipText = label
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(fill)
            }
            layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)).apply {
                marginStart = dp(20)
                marginEnd = dp(20)
            }
            setOnClickListener { v -> Design.mediumHaptic(v); onClick() }
        }
        preview = TextureView(this).apply {
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) { if (photo == null) open() }
                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                    close()
                    return true
                }
                override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
            }
            val pinch = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
                override fun onScale(d: ScaleGestureDetector): Boolean {
                    zoomTo(zoom * d.scaleFactor)
                    return true
                }
            })
            val tap = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
                override fun onDown(e: MotionEvent) = true
                override fun onSingleTapUp(e: MotionEvent): Boolean {
                    focusOn(e.x, e.y)
                    return true
                }
            })
            @SuppressLint("ClickableViewAccessibility") // The camera focuses by itself without a tap.
            setOnTouchListener { _, e ->
                pinch.onTouchEvent(e)
                if (!pinch.isInProgress) tap.onTouchEvent(e)
                true
            }
        }
        shutter = round(R.drawable.ic_camera, "Take photo", 76, Color.WHITE, Color.BLACK) { shoot() }
        flip = round(R.drawable.ic_cameraswitch, "Switch camera", 52, dim, Color.WHITE) {
            if (taking) return@round
            front = !front
            close()
            open()
        }
        flip.visibility = if (CallCamera.canSwitch(this)) View.VISIBLE else View.INVISIBLE
        fun chip() = TextView(this).apply {
            textSize = 15f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            minHeight = dp(Design.touchTargetMin)
            setPadding(dp(16), 0, dp(16), 0)
            background = GradientDrawable().apply {
                cornerRadius = dp(24).toFloat()
                setColor(dim)
            }
            visibility = View.GONE
        }
        zoomChip = chip().apply {
            tooltipText = "Zoom back out"
            setOnClickListener { zoomTo(1f) }
        }
        ring = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setStroke(dp(2), Color.WHITE)
            }
            visibility = View.GONE
        }
        flashChip = chip().apply {
            text = flash.label
            setOnClickListener {
                flash = Flash.entries[(flash.ordinal + 1) % Flash.entries.size]
                text = flash.label
                watch()
            }
        }
        shooting = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            addView(round(R.drawable.ic_back, "Cancel", 52, dim, Color.WHITE) { finish() })
            addView(shutter)
            addView(flip)
        }
        review = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            addView(round(R.drawable.ic_undo, "Take it again", 64, dim, Color.WHITE) { again() })
            addView(round(R.drawable.ic_done, "Use photo", 64, color(R.color.accent), color(R.color.on_accent)) { use() })
        }
        result = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setBackgroundColor(Color.BLACK)
            contentDescription = "The photo"
            visibility = View.GONE
        }
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            addView(preview, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.CENTER))
            addView(ring, FrameLayout.LayoutParams(dp(RING), dp(RING)))
            addView(result, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(flashChip, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.TOP or Gravity.CENTER_HORIZONTAL).apply {
                topMargin = dp(48)
            })
            addView(zoomChip, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = dp(140)
            })
            for (controls in listOf(shooting, review)) {
                addView(controls, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM).apply { bottomMargin = dp(48) })
            }
        }
        // The preview is 3:4, as the photo is.
        root.addOnLayoutChangeListener { _, l, _, r, _, _, _, _, _ ->
            val h = (r - l) * 4 / 3
            if (preview.layoutParams.height != h) root.post {
                preview.layoutParams = preview.layoutParams.apply { height = h }
            }
        }
        setContentView(root)
        turned = object : OrientationEventListener(this) {
            override fun onOrientationChanged(degrees: Int) {
                if (degrees != ORIENTATION_UNKNOWN) orientation = degrees
            }
        }
    }

    @SuppressLint("MissingPermission") // The chat asks for the camera first.
    private fun open() {
        val st = preview.surfaceTexture ?: return
        val run = ++opening
        try {
            val cm = getSystemService(CameraManager::class.java) ?: return fail("no camera")
            val id = CallCamera.idFor(this, front) ?: cm.cameraIdList.firstOrNull() ?: return fail("no camera")
            val chars = cm.getCameraCharacteristics(id)
            val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return fail("no camera")
            fun List<Size>.pairs() = map { it.width to it.height }
            val still = photoSize(map.getOutputSizes(ImageFormat.JPEG).orEmpty().toList().pairs(), MAX_PIXELS) ?: return fail("no photo size")
            val live = photoSize(map.getOutputSizes(SurfaceTexture::class.java).orEmpty().toList().pairs(), PREVIEW_PIXELS)
                ?: return fail("no preview size")
            sensor = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0
            hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            focuses = chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)
                ?.contains(CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) == true
            focusesAt = (chars.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AF) ?: 0) > 0 &&
                chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)?.contains(CaptureRequest.CONTROL_AF_MODE_AUTO) == true
            measuresAt = (chars.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AE) ?: 0) > 0
            area = chars.get(CameraCharacteristics.SENSOR_INFO_ACTIVE_ARRAY_SIZE) ?: Rect()
            val ratios = if (Build.VERSION.SDK_INT >= 30) chars.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE) else null
            byRatio = ratios != null
            val most = ratios?.upper ?: chars.get(CameraCharacteristics.SCALER_AVAILABLE_MAX_DIGITAL_ZOOM) ?: 1f
            zooms = (ratios?.lower ?: 1f)..most.coerceIn(1f, MAX_ZOOM)
            zoom = 1f
            showZoom()
            flashChip.visibility = if (hasFlash) View.VISIBLE else View.GONE
            st.setDefaultBufferSize(live.first, live.second)
            val shown = Surface(st).also { surface = it }
            val r = ImageReader.newInstance(still.first, still.second, ImageFormat.JPEG, 2).also { reader = it }
            r.setOnImageAvailableListener({ ir ->
                val jpeg = ir.acquireLatestImage()?.use { img ->
                    img.planes[0].buffer.let { b -> ByteArray(b.remaining()).also(b::get) }
                } ?: return@setOnImageAvailableListener
                taken(run, jpeg)
            }, handler)
            cm.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(d: CameraDevice) = ui.post {
                    if (run != opening) return@post d.close()
                    device = d
                    configure(run, d, listOf(shown, r.surface))
                }.let {}

                override fun onDisconnected(d: CameraDevice) {
                    d.close()
                    ui.post { if (run == opening) fail("another app took the camera") }
                }

                override fun onError(d: CameraDevice, error: Int) {
                    d.close()
                    ui.post { if (run == opening) fail("camera error $error") }
                }
            }, handler)
        } catch (e: Exception) {
            fail(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun configure(run: Int, d: CameraDevice, targets: List<Surface>) = try {
        @Suppress("DEPRECATION") // The list form works back to API 29.
        d.createCaptureSession(targets, object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(s: CameraCaptureSession) {
                ui.post {
                    if (run != opening) return@post
                    session = s
                    watch()
                }
            }

            override fun onConfigureFailed(s: CameraCaptureSession) {
                ui.post { if (run == opening) fail("couldn't configure the camera") }
            }
        }, handler)
    } catch (e: Exception) {
        fail(e.javaClass.simpleName)
    }

    private fun zoomTo(to: Float) {
        if (taking || session == null) return
        val next = to.coerceIn(zooms.start, zooms.endInclusive)
        if (next == zoom) return
        zoom = next
        showZoom()
        watch()
    }

    private fun showZoom() {
        val shown = "%.1f×".format(zoom)
        zoomChip.text = shown
        zoomChip.contentDescription = "Zoomed to $shown, tap to zoom back out"
        zoomChip.visibility = if (shown == "%.1f×".format(1f)) View.GONE else View.VISIBLE
    }

    /** Focuses on, and measures the light at, the place tapped in the preview. */
    private fun focusOn(x: Float, y: Float) {
        val s = session ?: return
        val shown = surface ?: return
        if (taking || !(focusesAt || measuresAt) || area.isEmpty || preview.width == 0 || preview.height == 0) return
        val (px, py) = sensorPoint(x / preview.width, y / preview.height, sensor, front)
        // With a zoom ratio, places are in the picture as zoomed; else in the whole sensor's.
        val from = if (byRatio) Rect(0, 0, area.width(), area.height()) else cropped()
        val side = minOf(from.width(), from.height()) / 8
        place = MeteringRectangle(
            (from.left + (px * from.width()).toInt() - side / 2).coerceIn(0, area.width() - side),
            (from.top + (py * from.height()).toInt() - side / 2).coerceIn(0, area.height() - side),
            side, side, MeteringRectangle.METERING_WEIGHT_MAX,
        )
        ring.x = preview.x + x - dp(RING) / 2f
        ring.y = preview.y + y - dp(RING) / 2f
        ring.visibility = View.VISIBLE
        ui.removeCallbacks(unfocus)
        ui.postDelayed(unfocus, FOCUS_MS)
        watch()
        if (focusesAt) try {
            val req = s.device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).settings().apply {
                addTarget(shown)
                set(CaptureRequest.CONTROL_AF_TRIGGER, CaptureRequest.CONTROL_AF_TRIGGER_START)
            }
            s.capture(req.build(), null, handler)
        } catch (e: Exception) {
            fail(e.javaClass.simpleName)
        }
    }

    /** The part of the sensor shown when zooming by cropping. */
    private fun cropped(): Rect {
        val (left, width) = zoomCrop(area.width(), zoom)
        val (top, height) = zoomCrop(area.height(), zoom)
        return Rect(left, top, left + width, top + height)
    }

    /** What every request asks for: the zoom, focus that follows or on the place tapped, and the flash as chosen. */
    private fun CaptureRequest.Builder.settings() = apply {
        set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
        if (byRatio) {
            if (Build.VERSION.SDK_INT >= 30) set(CaptureRequest.CONTROL_ZOOM_RATIO, zoom)
        } else if (zoom > 1f && !area.isEmpty) {
            set(CaptureRequest.SCALER_CROP_REGION, cropped())
        }
        val at = place?.let { arrayOf(it) }
        if (at != null && focusesAt) {
            set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_AUTO)
            set(CaptureRequest.CONTROL_AF_REGIONS, at)
        } else if (focuses) {
            set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
        }
        if (at != null && measuresAt) set(CaptureRequest.CONTROL_AE_REGIONS, at)
        set(CaptureRequest.CONTROL_AE_MODE, when {
            !hasFlash || flash == Flash.OFF -> CaptureRequest.CONTROL_AE_MODE_ON
            flash == Flash.AUTO -> CaptureRequest.CONTROL_AE_MODE_ON_AUTO_FLASH
            else -> CaptureRequest.CONTROL_AE_MODE_ON_ALWAYS_FLASH
        })
    }

    /** Shows the camera's picture; `seen` gets each frame's result, on the camera's thread. */
    private fun watch(seen: CameraCaptureSession.CaptureCallback? = null) {
        val s = session ?: return
        val shown = surface ?: return
        try {
            val req = s.device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).settings().apply { addTarget(shown) }
            s.setRepeatingRequest(req.build(), seen, handler)
        } catch (e: Exception) {
            fail(e.javaClass.simpleName)
        }
    }

    /**
     * Focuses and measures the light (with the flash's test burst, if it
     * will fire), then takes the photo; after [SETTLE_MS] it is taken as
     * things are.
     */
    private fun shoot() {
        val s = session ?: return
        val shown = surface ?: return
        if (taking) return
        taking = true
        shutter.alpha = 0.5f
        val run = opening
        // The place tapped stays until the photo is taken.
        ui.removeCallbacks(unfocus)
        val focusing = focuses || (place != null && focusesAt)
        val once = java.util.concurrent.atomic.AtomicBoolean()
        val go = { if (once.compareAndSet(false, true)) ui.post { if (run == opening) still() } }
        try {
            val started = java.util.concurrent.atomic.AtomicBoolean()
            watch(object : CameraCaptureSession.CaptureCallback() {
                private var frames = 0
                override fun onCaptureCompleted(cs: CameraCaptureSession, r: CaptureRequest, result: TotalCaptureResult) {
                    // The first frames after the triggers may still say how things were.
                    if (!started.get() || ++frames < 3) return
                    val af = result.get(CaptureResult.CONTROL_AF_STATE)
                    val ae = result.get(CaptureResult.CONTROL_AE_STATE)
                    val focused = !focusing || af == null || af == CaptureResult.CONTROL_AF_STATE_FOCUSED_LOCKED ||
                        af == CaptureResult.CONTROL_AF_STATE_NOT_FOCUSED_LOCKED
                    val measured = ae == null || ae == CaptureResult.CONTROL_AE_STATE_CONVERGED ||
                        ae == CaptureResult.CONTROL_AE_STATE_FLASH_REQUIRED || ae == CaptureResult.CONTROL_AE_STATE_LOCKED
                    if (focused && measured) go()
                }
            })
            val trigger = s.device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).settings().apply {
                addTarget(shown)
                if (focusing) set(CaptureRequest.CONTROL_AF_TRIGGER, CaptureRequest.CONTROL_AF_TRIGGER_START)
                set(CaptureRequest.CONTROL_AE_PRECAPTURE_TRIGGER, CaptureRequest.CONTROL_AE_PRECAPTURE_TRIGGER_START)
            }
            s.capture(trigger.build(), object : CameraCaptureSession.CaptureCallback() {
                override fun onCaptureCompleted(cs: CameraCaptureSession, r: CaptureRequest, result: TotalCaptureResult) = started.set(true)
            }, handler)
            ui.postDelayed({ go() }, SETTLE_MS)
        } catch (e: Exception) {
            fail(e.javaClass.simpleName)
        }
    }

    private fun still() {
        val s = session ?: return
        val into = reader?.surface ?: return
        val run = opening
        try {
            val req = s.device.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE).settings().apply {
                addTarget(into)
                set(CaptureRequest.JPEG_QUALITY, 95.toByte())
                set(CaptureRequest.JPEG_ORIENTATION, photoRotation(sensor, orientation, front))
            }
            s.capture(req.build(), object : CameraCaptureSession.CaptureCallback() {
                override fun onCaptureFailed(cs: CameraCaptureSession, r: CaptureRequest, f: android.hardware.camera2.CaptureFailure) {
                    ui.post { if (run == opening) fail("the camera gave no photo") }
                }
            }, handler)
        } catch (e: Exception) {
            fail(e.javaClass.simpleName)
        }
    }

    /** The camera's JPEG arrived (on its thread): upright, without its details, and small enough to send. */
    private fun taken(run: Int, jpeg: ByteArray) {
        val max = intent.getLongExtra(MAX_BYTES, 8L * 1024 * 1024)
        val bitmap = Media.decode(ImageDecoder.createSource(ByteBuffer.wrap(jpeg)), MAX_SIDE)
        jpeg.fill(0)
        val bytes = bitmap?.let { b ->
            listOf(92, 80, 60).firstNotNullOfOrNull { q ->
                val out = ByteArrayOutputStream()
                b.compress(Bitmap.CompressFormat.JPEG, q, out)
                out.toByteArray().takeIf { it.size <= max }
            }
        }
        ui.post {
            if (run != opening) return@post
            if (bytes == null) return@post fail("couldn't read the photo")
            photo = bytes
            close()
            result.setImageBitmap(bitmap)
            reviewing(true)
        }
    }

    private fun reviewing(on: Boolean) {
        result.visibility = if (on) View.VISIBLE else View.GONE
        review.visibility = if (on) View.VISIBLE else View.GONE
        shooting.visibility = if (on) View.GONE else View.VISIBLE
        flashChip.visibility = if (!on && hasFlash) View.VISIBLE else View.GONE
        if (on) zoomChip.visibility = View.GONE else showZoom()
    }

    private fun again() {
        photo = null
        result.setImageDrawable(null)
        reviewing(false)
        open()
    }

    private fun use() {
        handed = photo ?: return
        setResult(RESULT_OK, Intent())
        finish()
    }

    private fun fail(why: String) {
        Toast.makeText(this, "Couldn't take a photo: $why", Toast.LENGTH_LONG).show()
        close()
        finish()
    }

    private fun close() {
        opening++
        taking = false
        ui.removeCallbacks(unfocus)
        place = null
        ring.visibility = View.GONE
        shutter.alpha = 1f
        try { session?.close() } catch (_: Exception) {}
        try { device?.close() } catch (_: Exception) {}
        session = null
        device = null
        reader?.close()
        reader = null
        surface?.release()
        surface = null
    }

    override fun onResume() {
        super.onResume()
        turned.enable()
        // Back from elsewhere, the preview still there: on again.
        if (photo == null && device == null && preview.isAvailable) open()
    }

    override fun onPause() {
        super.onPause()
        turned.disable()
        close()
    }

    override fun onDestroy() {
        super.onDestroy()
        ui.removeCallbacksAndMessages(null)
        thread.quitSafely()
    }

    companion object {
        const val MAX_BYTES = "max_bytes"
        /** The most pixels taken (12 MP and a little), and shown in the preview. */
        private const val MAX_PIXELS = 13_000_000L
        private const val PREVIEW_PIXELS = 1440L * 1080
        /** The longest side sent, as for converted photos. */
        private const val MAX_SIDE = 4096
        /** The longest to wait for focus and light. */
        private const val SETTLE_MS = 1_500L
        /** How long the place tapped is focused on, before focus follows again. */
        private const val FOCUS_MS = 5_000L
        /** Closer than this is only blur. */
        private const val MAX_ZOOM = 10f
        /** The focus ring's size. */
        private const val RING = 72

        /** The photo on its way to the chat: handed over in memory, never in a file. */
        private var handed: ByteArray? = null

        /** Takes the photo handed over, if there is one. */
        fun take(): ByteArray? = handed.also { handed = null }
    }
}
