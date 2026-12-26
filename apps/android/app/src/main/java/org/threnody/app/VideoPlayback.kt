package org.threnody.app

import android.content.Context
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.MediaPlayer
import android.net.Uri
import android.view.Surface
import android.view.TextureView

/** How much of each side of a view a picture covers, shown whole in it (1 on at least one side). */
fun fitScale(width: Int, height: Int, viewWidth: Int, viewHeight: Int): Pair<Float, Float> {
    if (width <= 0 || height <= 0 || viewWidth <= 0 || viewHeight <= 0) return 1f to 1f
    val scale = minOf(viewWidth.toFloat() / width, viewHeight.toFloat() / height)
    return width * scale / viewWidth to height * scale / viewHeight
}

/**
 * One video playing in `texture`, from its start, until [release]. A
 * sealed one is decrypted in memory ([Media.dataSource]): no plain copy is
 * written. `changed` is called when it starts, pauses, ends or moves, and
 * `failed` once if it can't be played.
 */
class VideoPlayback(
    ctx: Context,
    private val location: String,
    private val texture: TextureView,
    private val changed: () -> Unit,
    private val failed: () -> Unit,
) {
    private val app = ctx.applicationContext
    private var player: MediaPlayer? = null
    private var surface: Surface? = null
    private var released = false
    private var size = 0 to 0

    private val audio = app.getSystemService(AudioManager::class.java)
    private val media = AudioAttributes.Builder()
        .setUsage(AudioAttributes.USAGE_MEDIA)
        .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
        .build()
    // Other apps' music stops while the video plays, and a call stops the video.
    private val focus = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
        .setAudioAttributes(media)
        .setOnAudioFocusChangeListener {
            if (it == AudioManager.AUDIOFOCUS_LOSS || it == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT) pause()
        }
        .build()

    val playing get() = player?.isPlaying == true
    val position get() = player?.currentPosition ?: 0
    val duration get() = player?.duration?.coerceAtLeast(0) ?: 0

    init {
        texture.isOpaque = false // The still shows until the first frame.
        texture.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = attach(st)
            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = fit()
            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                player?.setSurface(null)
                surface?.release()
                surface = null
                return true
            }
            override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
        }
        // Decrypting and preparing take a moment: not on the main thread.
        Threading.io {
            val p = MediaPlayer()
            val ready = try {
                p.setAudioAttributes(media)
                val sealed = Media.dataSource(location)
                if (sealed != null) p.setDataSource(sealed) else p.setDataSource(app, Uri.parse(location))
                p.prepare()
                true
            } catch (e: Exception) {
                Threnody.say("! playing a video: ${e.message}")
                false
            }
            texture.context.mainExecutor.execute {
                when {
                    released || !ready -> {
                        p.release()
                        if (!released) failed()
                    }
                    else -> begin(p)
                }
            }
        }
    }

    private fun begin(p: MediaPlayer) {
        player = p
        size = p.videoWidth to p.videoHeight
        p.setOnVideoSizeChangedListener { _, w, h ->
            size = w to h
            fit()
        }
        p.setOnCompletionListener {
            p.seekTo(0)
            quiet()
        }
        p.setOnErrorListener { _, _, _ ->
            if (!released) failed()
            true
        }
        texture.surfaceTexture?.let(::attach)
        play()
    }

    private fun attach(st: SurfaceTexture) {
        val p = player ?: return
        surface?.release()
        surface = Surface(st).also(p::setSurface)
        fit()
    }

    private fun fit() {
        val (x, y) = fitScale(size.first, size.second, texture.width, texture.height)
        texture.setTransform(Matrix().apply { setScale(x, y, texture.width / 2f, texture.height / 2f) })
    }

    private fun play() {
        val p = player ?: return
        if (audio?.requestAudioFocus(focus) == AudioManager.AUDIOFOCUS_REQUEST_FAILED) return changed()
        p.start()
        texture.keepScreenOn = true
        changed()
    }

    /** No longer playing: the screen may go off, and other apps' sound come back. */
    private fun quiet() {
        texture.keepScreenOn = false
        audio?.abandonAudioFocusRequest(focus)
        changed()
    }

    fun pause() {
        if (!playing) return
        player?.pause()
        quiet()
    }

    fun toggle() = if (playing) pause() else play()

    fun seek(ms: Int) {
        player?.seekTo(ms.toLong(), MediaPlayer.SEEK_CLOSEST)
    }

    fun release() {
        if (released) return
        released = true
        texture.surfaceTextureListener = null
        texture.keepScreenOn = false
        audio?.abandonAudioFocusRequest(focus)
        player?.release()
        player = null
        surface?.release()
        surface = null
    }
}
