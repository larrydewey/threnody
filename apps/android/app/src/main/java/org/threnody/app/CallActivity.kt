package org.threnody.app

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Gravity
import android.view.TextureView
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import java.nio.ByteBuffer

/**
 * The call screen: who, how the call is going, the video (theirs filling
 * the screen, ours in the corner), and the controls: answer (voice or
 * video) or decline while it rings here; mute, camera, speaker and hang up
 * after. Shown over the lock screen for an incoming call. The camera runs
 * only while this screen is open. A group call shows a tile for each other
 * participant (their video, or their name) instead of one full picture.
 */
class CallActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var who: TextView
    private lateinit var ringingRow: LinearLayout
    private lateinit var activeRow: LinearLayout
    private lateinit var answer: ImageButton
    private lateinit var answerVideo: ImageButton
    private lateinit var mute: ImageButton
    private lateinit var camera: ImageButton
    private lateinit var speaker: ImageButton
    private lateinit var flip: ImageButton
    private lateinit var remote: ImageView
    /** A group call's participants, a tile each. */
    private lateinit var tiles: android.widget.GridLayout
    private val tileViews = mutableMapOf<String, ImageView>()
    /** Whether each tile's participant sent video at the last refresh. */
    private val tileVideo = mutableMapOf<String, Boolean>()
    /** Whether the tiles were built without names (app lock was closed). */
    private var tilesHidden = false
    private lateinit var local: TextureView
    private var unlisten: (() -> Unit)? = null
    private var unlistenReactions: (() -> Unit)? = null
    /** Emoji floating up over the video, ours and the peer's (draws only, takes no touches). */
    private lateinit var floats: FrameLayout
    /** The emoji button, and the row of emoji it opens. */
    private lateinit var reactions: LinearLayout
    private lateinit var picks: android.widget.HorizontalScrollView
    private val ticker = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            show()
            ticker.postDelayed(this, 1000)
        }
    }
    /** The call's text and buttons, which step aside during video. */
    private lateinit var chrome: LinearLayout
    /** When the screen was last touched ([SystemClock.elapsedRealtime]). */
    private var touchedAt = 0L
    private var inPip = false
    private var feed: CallCamera? = null
    /** Which camera `feed` is. */
    private var feedFront = true
    private lateinit var face: Avatar

    /** Which drawing thread is current: each start makes a new one, and older ones stop. */
    private val watching = java.util.concurrent.atomic.AtomicInteger(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)
        // An incoming call shows over the lock screen and wakes it.
        setShowWhenLocked(true)
        setTurnScreenOn(true)

        face = Avatar(this, 112)
        who = label("", Design.typeTitle * 1.4f, R.color.text, Design.weightBold).apply {
            gravity = Gravity.CENTER
            setShadowLayer(4f, 0f, 1f, Color.BLACK)
        }
        status = label("", Design.typeSubtitle, R.color.muted, maxLines = 0).apply {
            gravity = Gravity.CENTER
            setShadowLayer(4f, 0f, 1f, Color.BLACK)
        }

        fun round(res: Int, label: String, bg: Int, fg: Int, onClick: () -> Unit) = ImageButton(this).apply {
            setImageResource(res)
            imageTintList = android.content.res.ColorStateList.valueOf(fg)
            contentDescription = label
            tooltipText = label
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(bg)
            }
            setOnClickListener { v ->
                Design.mediumHaptic(v)
                onClick()
            }
        }
        val red = 0xFFE5484D.toInt()
        val green = 0xFF22A559.toInt()
        val white = getColor(android.R.color.white)
        val big = dp(72)
        fun row(vararg views: View) = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            for (v in views) addView(v, LinearLayout.LayoutParams(big, big).apply {
                marginStart = dp(Design.sm)
                marginEnd = dp(Design.sm)
            })
        }
        answerVideo = round(R.drawable.ic_videocam, "Answer with video", green, white) { Calls.answer(this, video = true) }
        answer = round(R.drawable.ic_call, "Answer", green, white) { Calls.answer(this) }
        ringingRow = row(
            round(R.drawable.ic_call_end, "Decline", red, white) { Calls.hangUp(this) },
            answer,
            answerVideo,
        )
        val idle = getColor(R.color.surface_container)
        val text = getColor(R.color.text)
        mute = round(R.drawable.ic_mic_off, "Mute", idle, text) {
            Calls.current?.let { Calls.setMuted(!it.muted) }
        }
        camera = round(R.drawable.ic_videocam, "Camera", idle, text) {
            Calls.current?.let { Calls.setVideo(this, !it.video) }
        }
        speaker = round(R.drawable.ic_speaker, "Sound", idle, text) { pickOutput() }
        // Over our own picture: front or back camera, when there are both.
        flip = ImageButton(this).apply {
            setImageResource(R.drawable.ic_cameraswitch)
            imageTintList = android.content.res.ColorStateList.valueOf(white)
            contentDescription = "Switch camera"
            tooltipText = "Switch camera"
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.argb(140, 0, 0, 0))
            }
            visibility = View.GONE
            setOnClickListener { v ->
                Design.mediumHaptic(v)
                Calls.switchCamera()
            }
        }
        activeRow = row(
            mute,
            camera,
            round(R.drawable.ic_call_end, "Hang up", red, white) { Calls.hangUp(this) },
            speaker,
        )

        remote = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setBackgroundColor(Color.BLACK)
            visibility = View.GONE
        }
        // The camera's frames are landscape, turned upright: a 3:4 window.
        local = TextureView(this).apply {
            visibility = View.GONE
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = cameraIfWanted()
                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                    stopCamera()
                    return true
                }
                override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
            }
        }

        tiles = android.widget.GridLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            visibility = View.GONE
        }

        floats = FrameLayout(this)
        val strip = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        picks = android.widget.HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            background = rounded(Color.argb(140, 0, 0, 0), dp(26).toFloat())
            setPadding(dp(6), dp(2), dp(6), dp(2))
            visibility = View.GONE
            addView(strip)
        }
        val emojiButton = ImageButton(this).apply {
            setImageResource(R.drawable.ic_emoji)
            imageTintList = android.content.res.ColorStateList.valueOf(white)
            contentDescription = "Send a reaction"
            tooltipText = "Send a reaction"
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.argb(140, 0, 0, 0))
            }
            setOnClickListener { v ->
                Design.lightHaptic(v)
                if (picks.visibility == View.VISIBLE) {
                    picks.visibility = View.GONE
                } else {
                    fillPicks(strip)
                    picks.visibility = View.VISIBLE
                }
            }
        }
        reactions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL or Gravity.END
            visibility = View.GONE
            addView(picks, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginEnd = dp(Design.sm) })
            addView(emojiButton, LinearLayout.LayoutParams(dp(52), dp(52)))
        }

        val content = LinearLayout(this).also { chrome = it }.apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(Design.xl), dp(Design.xxl * 2), dp(Design.xl), dp(Design.xxl * 2))
            addView(face, LinearLayout.LayoutParams(dp(112), dp(112)).apply { bottomMargin = dp(Design.xl) })
            addView(who, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
            addView(status, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(Design.sm) })
            addView(View(this@CallActivity), LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
            addView(reactions, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { bottomMargin = dp(Design.lg) })
            addView(ringingRow, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
            addView(activeRow, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        }
        val frame = FrameLayout(this).apply {
            setBackgroundColor(color(R.color.background))
            addView(remote, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(tiles, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(floats, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(content, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(local, FrameLayout.LayoutParams(dp(108), dp(144), Gravity.TOP or Gravity.END).apply {
                topMargin = dp(Design.xxl * 3)
                marginEnd = dp(Design.lg)
            })
            addView(flip, FrameLayout.LayoutParams(dp(40), dp(40), Gravity.TOP or Gravity.END).apply {
                topMargin = dp(Design.xxl * 3) + dp(144) - dp(48)
                marginEnd = dp(Design.lg) + dp(8)
            })
        }
        setContentView(frame)
        fitSystemBars(frame, content, content)
        touchedAt = SystemClock.elapsedRealtime()
        // Answer, from the ringing notification (with video, from its video button).
        if (intent.action == ANSWER) Calls.answer(this, intent.getBooleanExtra(VIDEO, false))
    }

    /**
     * During video the buttons fade after a few seconds, so they don't
     * cover the picture; a tap brings them back (and does only that).
     */
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        if (ev.actionMasked == android.view.MotionEvent.ACTION_DOWN) {
            touchedAt = SystemClock.elapsedRealtime()
            if (::chrome.isInitialized && chrome.visibility != View.VISIBLE && !inPip) {
                showChrome(true)
                return true
            }
        }
        return super.dispatchTouchEvent(ev)
    }

    private fun showChrome(on: Boolean) {
        if (on) {
            chrome.visibility = View.VISIBLE
            chrome.animate().alpha(1f).setDuration(Design.durationFast.toLong()).start()
        } else if (chrome.visibility == View.VISIBLE) {
            chrome.animate().alpha(0f).setDuration(Design.durationFast.toLong() * 2)
                .withEndAction { if (chrome.alpha == 0f) chrome.visibility = View.INVISIBLE }
                .start()
        }
        flip.alpha = if (on) 1f else 0f
    }

    /** Whether there's video on screen worth leaving the buttons off. */
    private fun watching(c: Calls.Call?): Boolean =
        c != null && (c.state == "connected" || c.state == "interrupted") &&
            (c.peerVideo || c.members.values.any { it })

    /** Fades the buttons out once video has run untouched for a while. */
    private fun autoHide(c: Calls.Call?) {
        if (!::chrome.isInitialized || inPip) return
        val screenReader = getSystemService(android.view.accessibility.AccessibilityManager::class.java)
            ?.isTouchExplorationEnabled == true
        if (!watching(c) || screenReader) {
            if (chrome.visibility != View.VISIBLE) showChrome(true)
            return
        }
        val idle = SystemClock.elapsedRealtime() - touchedAt > HIDE_AFTER_MS
        if (idle && picks.visibility != View.VISIBLE) showChrome(false)
    }

    /**
     * Leaving a video call (Home, or another app) keeps it in a small
     * window over everything, as a call should; an audio call goes on in
     * its notification as before.
     */
    override fun onUserLeaveHint() {
        super.onUserLeaveHint()
        val c = Calls.current
        if (watching(c) || c?.video == true) enterPip()
    }

    private fun pipParams(): android.app.PictureInPictureParams =
        android.app.PictureInPictureParams.Builder()
            .setAspectRatio(android.util.Rational(9, 16))
            .build()

    private fun enterPip() {
        if (!packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_PICTURE_IN_PICTURE)) return
        try {
            enterPictureInPictureMode(pipParams())
        } catch (e: Exception) {
            Threnody.say("! picture in picture: ${e.javaClass.simpleName}")
        }
    }

    /**
     * Rotation and the small window no longer start the screen over (that
     * restarted the camera mid-call): the group grid lays itself out again
     * for the new shape.
     */
    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        tileViews.clear()
        show()
    }

    override fun onPictureInPictureModeChanged(
        isInPictureInPictureMode: Boolean,
        newConfig: android.content.res.Configuration,
    ) {
        super.onPictureInPictureModeChanged(isInPictureInPictureMode, newConfig)
        inPip = isInPictureInPictureMode
        // The small window over other apps is the app left: the lock's
        // away time starts, unless one of its own screens is still open.
        AppLock.pip(this, isInPictureInPictureMode)
        // A small window shows their picture, nothing to press.
        chrome.visibility = if (inPip) View.GONE else View.VISIBLE
        chrome.alpha = 1f
        local.alpha = if (inPip) 0f else 1f
        flip.alpha = if (inPip) 0f else 1f
        floats.visibility = if (inPip) View.GONE else View.VISIBLE
        touchedAt = SystemClock.elapsedRealtime()
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.action == ANSWER) Calls.answer(this, intent.getBooleanExtra(VIDEO, false))
    }

    override fun onStart() {
        super.onStart()
        unlisten = Calls.listen { runOnUiThread { show() } }
        unlistenReactions = Calls.listenReactions { e -> runOnUiThread { float(e) } }
        ticker.post(tick)
        watchVideo()
        Calls.pauseVideo(false)
        show()
    }

    override fun onStop() {
        unlisten?.invoke()
        unlistenReactions?.invoke()
        floats.removeAllViews()
        ticker.removeCallbacks(tick)
        watching.incrementAndGet()
        stopCamera()
        Calls.pauseVideo(true)
        super.onStop()
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, perms, results)
        Calls.permissionResult(code, results)
    }

    /** Runs the camera while the call wants our video and the preview exists. */
    private fun cameraIfWanted() {
        val c = Calls.current
        if (c == null || !c.video || c.state == "incoming") return stopCamera()
        // Switched: close this camera and open the other.
        if (feed != null && feedFront != c.frontCamera) stopCamera()
        if (feed != null) return
        val st = local.surfaceTexture ?: return
        feedFront = c.frontCamera
        feed = CallCamera(applicationContext, c.node, c.frontCamera).also { it.start(st) }
    }

    private fun stopCamera() {
        feed?.stop()
        feed = null
    }

    /** Pulls the peer's newest frames while the screen shows. */
    private fun watchVideo() {
        val me = watching.incrementAndGet()
        Thread {
            var bitmap: Bitmap? = null
            // For the diagnostics log: how many frames, never what's in them.
            var (count, since) = 0 to SystemClock.elapsedRealtime()
            while (watching.get() == me) {
                if (SystemClock.elapsedRealtime() - since >= 5000) {
                    if (count > 0) Threnody.say("* video: $count frames in 5 s")
                    count = 0
                    since = SystemClock.elapsedRealtime()
                }
                val c = Calls.current ?: break
                // A group call's frames come from each participant in turn.
                val (f, from) = if (c.group != null) {
                    val g = try { c.node.nextGroupVideoFrame(250u) } catch (_: Exception) { null } ?: continue
                    Triple(g.width, g.height, g.rotation) to (g.rgba to g.device)
                } else {
                    val v = try { c.node.nextVideoFrame(250u) } catch (_: Exception) { null } ?: continue
                    Triple(v.width, v.height, v.rotation) to (v.rgba to null)
                }
                val (width, height, rotation) = f
                val (rgba, device) = from
                val (w, h) = width.toInt() to height.toInt()
                val b = bitmap?.takeIf { it.width == w && it.height == h }
                    ?: Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { bitmap = it }
                // ARGB_8888 is R, G, B, A in memory, as the frame is.
                b.copyPixelsFromBuffer(ByteBuffer.wrap(rgba))
                val shown = if (rotation == 0u) b.copy(Bitmap.Config.ARGB_8888, false)
                else Bitmap.createBitmap(b, 0, 0, w, h, Matrix().apply { postRotate(rotation.toFloat()) }, true)
                count++
                runOnUiThread {
                    if (device == null) remote.setImageBitmap(shown) else tileViews[device]?.setImageBitmap(shown)
                }
            }
        }.apply { name = "call-video"; isDaemon = true }.start()
    }

    private fun show() {
        val c = Calls.current
        keepAwake(c)
        autoHide(c)
        if (c == null) {
            // Over: say how, briefly, then go.
            status.text = Calls.ended ?: "Call ended"
            ringingRow.visibility = View.GONE
            activeRow.visibility = View.GONE
            remote.visibility = View.GONE
            local.visibility = View.GONE
            stopCamera()
            ticker.removeCallbacks(tick)
            ticker.postDelayed({ finish() }, 1200)
            return
        }
        // Ringing past app lock: say there's a call, not who (nor who's in
        // it), unless asked to name them while the phone is unlocked.
        val hide = AppLock.locked() && !CallerId.nameNow(this)
        who.text = when {
            !hide -> c.title
            c.group != null -> "Group call"
            else -> "Threnody call"
        }
        val group = c.group != null
        status.text = when (c.state) {
            "reaching" -> if (hide) "Reaching…" else "Reaching ${c.title}…"
            "waking" -> "Waking their phone…"
            "calling" -> if (group) "Waiting for others to join…" else if (c.video) "Video calling…" else "Calling…"
            "ringing" -> "Ringing…"
            "incoming" -> if (group && hide) {
                "Incoming group call"
            } else if (group) {
                "Group call from ${c.members.keys.firstOrNull()?.let { Threnody.nameOf(c.node, it) } ?: "a member"}"
            } else if (c.peerVideo) "Incoming video call" else "Incoming voice call"
            "connecting" -> "Connecting…"
            "interrupted" -> "Reconnecting…"
            else -> duration(SystemClock.elapsedRealtime() - c.since) +
                (if (group) " · ${c.members.size + 1} people" else "") +
                (c.quality?.let { " · $it" } ?: "")
        }
        // Trouble shows in warning colours, so it's seen at a glance.
        status.setTextColor(getColor(if (c.quality != null && c.state == "connected") R.color.warning else R.color.muted))
        val ringing = c.state == "incoming"
        ringingRow.visibility = if (ringing) View.VISIBLE else View.GONE
        // Joining a group call, either way is fine.
        answerVideo.visibility = if (c.peerVideo || group) View.VISIBLE else View.GONE
        answerVideo.contentDescription = if (group) "Join with video" else "Answer with video"
        answer.contentDescription = if (group) "Join" else "Answer"
        activeRow.visibility = if (ringing) View.GONE else View.VISIBLE
        val talking = c.state == "connected" || c.state == "interrupted"
        // Reactions are for calls with one contact.
        reactions.visibility = if (talking && !group) View.VISIBLE else View.GONE
        if (!talking || group) picks.visibility = View.GONE
        remote.visibility = if (c.peerVideo && !ringing && !group) View.VISIBLE else View.GONE
        showTiles(c, group && !ringing, hide)
        local.visibility = if (c.video && !ringing) View.VISIBLE else View.GONE
        flip.visibility = if (c.video && !ringing && CallCamera.canSwitch(this)) View.VISIBLE else View.GONE
        // The face, unless video or the group's tiles fill the screen.
        face.show(if (hide) "?" else c.title, c.group ?: c.peer)
        face.visibility = if ((c.peerVideo && !ringing && !group) || (group && !ringing)) View.GONE else View.VISIBLE
        // Text needs a shadow only over video, where the picture is behind it.
        val shade = if (face.visibility == View.VISIBLE) 0f else 4f
        who.setShadowLayer(shade, 0f, 1f, Color.BLACK)
        status.setShadowLayer(shade, 0f, 1f, Color.BLACK)
        // A toggle that's on is filled (light on dark, dark on light), as Material does.
        fun toggled(b: ImageButton, on: Boolean) {
            (b.background as? GradientDrawable)?.setColor(getColor(if (on) R.color.text else R.color.surface_container))
            b.imageTintList = android.content.res.ColorStateList.valueOf(getColor(if (on) R.color.background else R.color.text))
        }
        toggled(mute, c.muted)
        mute.alpha = 1f
        mute.contentDescription = if (c.muted) "Unmute" else "Mute"
        toggled(camera, c.video)
        camera.contentDescription = if (c.video) "Turn camera off" else "Turn camera on"
        val heard = Calls.outputNow(this)
        toggled(speaker, heard != null && heard != "earpiece")
        speaker.contentDescription = "Sound: " +
            (Calls.outputs(this).firstOrNull { it.key == heard }?.label ?: if (c.speaker) "Speaker" else "Phone")
        cameraIfWanted()
    }

    /**
     * Where to hear the call: with only the phone and its speaker, the
     * button switches between them, as before; with a headset or car too,
     * it lists them all, the current one ticked.
     */
    private fun pickOutput() {
        val c = Calls.current ?: return
        val outs = Calls.outputs(this)
        if (outs.size <= 2) {
            Calls.setSpeaker(this, !c.speaker)
            return
        }
        val now = Calls.outputNow(this)
        android.widget.PopupMenu(this, speaker).apply {
            outs.forEachIndexed { i, o ->
                menu.add(0, i, i, o.label).isChecked = o.key == now
            }
            menu.setGroupCheckable(0, true, true)
            setOnMenuItemClickListener { item ->
                outs.getOrNull(item.itemId)?.let { Calls.setOutput(this@CallActivity, it.key) }
                true
            }
            show()
        }
    }

    /**
     * Keeps the screen from timing out while there's video to watch (ours
     * or theirs, or a group member's): video doesn't count as using the
     * phone, so the screen dimmed and went off mid-call. An audio-only
     * call lets it time out as usual; at an ear, the proximity sensor
     * turns it off instead (see `Calls`).
     */
    private fun keepAwake(c: Calls.Call?) {
        val video = c != null && c.state != "incoming" &&
            (c.video || c.peerVideo || c.members.values.any { it })
        val flag = android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
        if (video) window.addFlags(flag) else window.clearFlags(flag)
    }

    /**
     * A group call's participants as a grid: their video when they send it,
     * else their name. Rebuilt only when who's there changes.
     */
    private fun showTiles(c: Calls.Call, visible: Boolean, hide: Boolean) {
        tiles.visibility = if (visible && c.members.isNotEmpty()) View.VISIBLE else View.GONE
        if (!visible) return
        val who = c.members.keys.sorted()
        if (who != tileViews.keys.sorted() || hide != tilesHidden) {
            tilesHidden = hide
            tiles.removeAllViews()
            tileViews.clear()
            tileVideo.clear()
            // Upright, two people stack (each tile keeps a camera's shape);
            // sideways, they sit side by side. More make a grid.
            val upright = resources.configuration.orientation ==
                android.content.res.Configuration.ORIENTATION_PORTRAIT
            tiles.columnCount = when {
                who.size <= 1 -> 1
                who.size == 2 -> if (upright) 1 else 2
                who.size <= 4 -> 2
                else -> if (upright) 2 else 3
            }
            for (d in who) {
                val picture = ImageView(this).apply { scaleType = ImageView.ScaleType.CENTER_CROP }
                val name = label(if (hide) "" else Threnody.nameOf(c.node, d), Design.typeSubtitle, R.color.text).apply {
                    setShadowLayer(4f, 0f, 1f, Color.BLACK)
                }
                val tile = FrameLayout(this).apply {
                    setBackgroundColor(Color.rgb(24, 24, 24))
                    addView(picture, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
                    addView(name, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.START).apply {
                        setMargins(dp(Design.sm), dp(Design.sm), dp(Design.sm), dp(Design.sm))
                    })
                }
                tiles.addView(tile, android.widget.GridLayout.LayoutParams(
                    android.widget.GridLayout.spec(android.widget.GridLayout.UNDEFINED, 1f),
                    android.widget.GridLayout.spec(android.widget.GridLayout.UNDEFINED, 1f),
                ).apply {
                    width = 0
                    height = 0
                    setMargins(1, 1, 1, 1)
                })
                tileViews[d] = picture
            }
        }
        // When someone turns their video off, their tile goes back to just
        // the name (only then: clearing on every refresh made pictures flicker).
        for ((d, picture) in tileViews) {
            val sends = c.members[d] == true
            if (tileVideo[d] == true && !sends) picture.setImageDrawable(null)
            tileVideo[d] = sends
        }
    }

    /** The row of emoji to send: recent ones first, then the usual; ＋ opens them all. */
    private fun fillPicks(strip: LinearLayout) {
        strip.removeAllViews()
        fun pick(text: String, desc: String, onClick: () -> Unit) = strip.addView(TextView(this).apply {
            this.text = text
            textSize = 28f
            gravity = Gravity.CENTER
            contentDescription = desc
            setTextColor(Color.WHITE)
            setOnClickListener { v ->
                Design.lightHaptic(v)
                onClick()
            }
        }, LinearLayout.LayoutParams(dp(48), dp(48)))
        for (e in (EmojiPicker.recent(this) + QUICK).distinct().take(QUICK.size)) {
            pick(e, "Send $e") { Calls.react(this, e) }
        }
        pick("＋", "All emoji") {
            EmojiPicker(this, "Reaction", stay = true) { e -> Calls.react(this, e) }.show()
        }
    }

    /**
     * Floats `emoji` up from the bottom of the screen, swaying a little,
     * and fades it out. A flood is capped: the oldest give way.
     */
    private fun float(emoji: String) {
        if (floats.width == 0) return
        while (floats.childCount >= MAX_FLOATING) floats.removeViewAt(0)
        val v = TextView(this).apply {
            text = emoji
            textSize = 40f
            gravity = Gravity.CENTER
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        val rnd = java.util.Random()
        val x = floats.width * (0.15f + 0.6f * rnd.nextFloat())
        floats.addView(v, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.TOP or Gravity.START))
        val (from, to) = floats.height * 0.8f to floats.height * 0.15f
        val sway = dp(16) * (if (rnd.nextBoolean()) 1f else -1f)
        android.animation.ValueAnimator.ofFloat(0f, 1f).apply {
            duration = FLOAT_MS
            interpolator = android.view.animation.DecelerateInterpolator()
            addUpdateListener {
                val t = it.animatedValue as Float
                v.translationX = x + sway * kotlin.math.sin(t * 3 * Math.PI).toFloat()
                v.translationY = from + (to - from) * t
                val grow = 0.6f + 0.6f * kotlin.math.min(1f, t * 4)
                v.scaleX = grow
                v.scaleY = grow
                // Fades over the last third of the way up.
                v.alpha = if (t < 2f / 3) 1f else (1 - t) * 3
            }
            addListener(object : android.animation.AnimatorListenerAdapter() {
                override fun onAnimationEnd(a: android.animation.Animator) {
                    floats.removeView(v)
                }
            })
            start()
        }
    }

    private fun duration(ms: Long): String {
        val s = ms / 1000
        return if (s >= 3600) "%d:%02d:%02d".format(s / 3600, s / 60 % 60, s % 60) else "%d:%02d".format(s / 60, s % 60)
    }

    companion object {
        const val ANSWER = "org.threnody.app.ANSWER"
        /** With [ANSWER]: answer with our camera on too. */
        const val VIDEO = "org.threnody.app.VIDEO"
        private const val FLOAT_MS = 2800L
        private const val MAX_FLOATING = 24
        /** Video untouched this long, and the buttons fade. */
        private const val HIDE_AFTER_MS = 5_000L
        private val QUICK = listOf("❤️", "😂", "👍", "😮", "😢", "🎉", "🔥", "😘")
    }

    // The call carries on without the screen; Back just leaves it.
    @Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
    override fun onBackPressed() {
        moveTaskToBack(false)
    }
}
