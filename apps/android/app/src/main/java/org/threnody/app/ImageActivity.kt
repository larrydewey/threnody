package org.threnody.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.AnimatedImageDrawable
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.format.DateUtils
import android.view.Gravity
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsetsController
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.recyclerview.widget.RecyclerView
import androidx.viewpager2.widget.ViewPager2
import uniffi.threnody_ffi.HistoryEntry

/** A photo or video in a chat, as the viewer shows it. */
data class ViewerPhoto(
    val location: String,
    val name: String,
    val caption: String,
    val sensitive: Boolean,
    val atMs: Long,
    val device: String,
    val video: Boolean = false,
)

/**
 * The chat's photos and videos that are on this device, oldest first, as `history`
 * is, and where the opened one is among them; it alone if it isn't there
 * (it may have disappeared meanwhile).
 */
fun photosAround(photos: List<ViewerPhoto>, opened: ViewerPhoto): Pair<List<ViewerPhoto>, Int> {
    // A file sent twice is one location in two messages: the time tells.
    val at = photos.indexOfFirst { it.location == opened.location && it.atMs == opened.atMs }
    return if (at < 0) listOf(opened) to 0 else photos to at
}

/**
 * Shows a chat's photos and videos full screen, inside the app (so a
 * sensitive one isn't handed to another app): swipe sideways for the next
 * or previous one, pinch or double-tap to zoom a photo, drag up or down to
 * close, tap to hide the bars. A sensitive one swiped to stays covered
 * until tapped, and a video swiped to waits to be played. Saving a copy to
 * Downloads, or opening it in another app, is an explicit choice.
 */
class ImageActivity : Activity() {
    private lateinit var pager: ViewPager2
    private lateinit var bar: TopBar
    private lateinit var captionView: TextView
    private lateinit var editButton: View
    private lateinit var foot: LinearLayout
    private lateinit var controls: LinearLayout
    private lateinit var playButton: ImageButton
    private lateinit var seek: SeekBar
    private lateinit var time: TextView
    private val backdrop = ColorDrawable(Color.BLACK)
    private val adapter = Photos()

    private var photos: List<ViewerPhoto> = emptyList()
    /** The sensitive photo uncovered now, if any: covered again once swiped away. */
    private var uncovered: ViewerPhoto? = null
    /** Senders' names, by device. */
    private var names: Map<String, String> = emptyMap()
    private var chrome = true
    /** The messages the photos are in, once read: what is forwarded and deleted. */
    private var entries: Map<ViewerPhoto, HistoryEntry> = emptyMap()
    private var actions: MessageActions? = null

    /** The video playing or paused now, and the page it is on. */
    private var playback: VideoPlayback? = null
    private var playbackPage: Page? = null
    /** The video to play as soon as its page is there: it was tapped. */
    private var autoplay: ViewerPhoto? = null
    private val ui = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            progress()
            if (playback?.playing == true) ui.postDelayed(this, 200)
        }
    }

    private val editLauncher = ActivityResultRegistry.get(this)

    private val current: ViewerPhoto? get() = photos.getOrNull(pager.currentItem)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)
        val opened = ViewerPhoto(
            location = intent.getStringExtra(LOCATION) ?: return finish(),
            name = intent.getStringExtra(NAME) ?: "Photo",
            caption = intent.getStringExtra(CAPTION).orEmpty(),
            sensitive = intent.getBooleanExtra(SENSITIVE, false),
            atMs = intent.getLongExtra(AT_MS, 0),
            device = intent.getStringExtra(SENDER).orEmpty(),
            video = intent.getBooleanExtra(VIDEO, false),
        )
        photos = listOf(opened)
        // It was tapped to be seen.
        uncovered = opened
        if (savedInstanceState == null) autoplay = opened

        val root = FrameLayout(this).apply { background = backdrop }
        pager = ViewPager2(this).apply {
            adapter = this@ImageActivity.adapter
            // The neighbours are decoded before they are swiped to.
            offscreenPageLimit = 1
            (getChildAt(0) as? RecyclerView)?.setItemViewCacheSize(0)
            registerOnPageChangeCallback(object : ViewPager2.OnPageChangeCallback() {
                override fun onPageSelected(position: Int) = selected()

                override fun onPageScrollStateChanged(state: Int) {
                    if (state == ViewPager2.SCROLL_STATE_IDLE) unzoomOthers()
                }
            })
        }
        val dim = Color.argb(150, 0, 0, 0)
        bar = TopBar(this) { finish() }.apply {
            setBackgroundColor(dim)
            action(R.drawable.ic_edit, "Edit: draw or add text") { current?.let { edit(it) } }
            editButton = getChildAt(childCount - 1)
            action(R.drawable.ic_more, "More") { menu(it) }
            // White on the photo, whatever the theme.
            title.setTextColor(Color.WHITE)
            subtitle.setTextColor(Color.argb(200, 255, 255, 255))
            for (i in 0 until childCount) (getChildAt(i) as? ImageButton)?.imageTintList =
                android.content.res.ColorStateList.valueOf(Color.WHITE)
        }
        captionView = TextView(this).apply {
            textSize = 16f
            maxLines = 8
            movementMethod = android.text.method.ScrollingMovementMethod()
            setTextColor(Color.WHITE)
            setPadding(dp(16), dp(12), dp(16), dp(12))
        }
        val white = ColorStateList.valueOf(Color.WHITE)
        playButton = ImageButton(this).apply {
            imageTintList = white
            background = ripple(borderless = true)
            setOnClickListener { playback?.toggle() }
        }
        seek = SeekBar(this).apply {
            progressTintList = white
            thumbTintList = white
            progressBackgroundTintList = white
            contentDescription = "Video position"
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(s: SeekBar, at: Int, fromUser: Boolean) {
                    if (!fromUser) return
                    playback?.seek(at)
                    clock(at)
                }
                override fun onStartTrackingTouch(s: SeekBar) {}
                override fun onStopTrackingTouch(s: SeekBar) {}
            })
        }
        time = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.WHITE)
            setPadding(dp(4), 0, dp(12), 0)
        }
        controls = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(4), dp(4), 0)
            addView(playButton, LinearLayout.LayoutParams(dp(Design.touchTargetMin), dp(Design.touchTargetMin)))
            addView(seek, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            addView(time)
        }
        foot = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(dim)
            addView(controls, matchWrap)
            addView(captionView, matchWrap)
        }
        root.addView(pager, MATCH_PARENT, MATCH_PARENT)
        root.addView(bar, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP))
        root.addView(foot, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM))
        setContentView(root)
        fitSystemBars(root, bar, foot)
        if (Build.VERSION.SDK_INT >= 30) {
            val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            window.insetsController?.setSystemBarsAppearance(0, light)
        }
        selected()
        load(opened)
    }

    /** Finds the chat's other photos, to swipe to. The opened one shows meanwhile. */
    private fun load(opened: ViewerPhoto) {
        val group = intent.getStringExtra(ChatActivity.GROUP)
        val device = intent.getStringExtra(ChatActivity.DEVICE)
        val note = intent.getBooleanExtra(ChatActivity.NOTE, false)
        val persona = intent.getStringExtra(ChatActivity.PERSONA)
        Threading.background {
            try {
                val node = Threnody.node(this, persona)
                val history = when {
                    note -> node.noteHistory(HISTORY)
                    group != null -> node.groupHistory(group, HISTORY)
                    !device.isNullOrEmpty() -> node.history(device, HISTORY)
                    else -> return@background
                }
                val found = history.mapNotNull { e -> of(e)?.let { it to e } }
                val (all, at) = photosAround(found.map { it.first }, opened)
                val called = all.map { it.device }.distinct().associateWith {
                    if (it.isEmpty()) "" else Threnody.nameOf(node, it)
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    names = called
                    entries = found.toMap()
                    actions = MessageActions(this, node, persona, device.orEmpty(), group, note)
                    photos = all
                    // The opened photo's page stays as it is (perhaps
                    // being zoomed); the others come around it.
                    if (at > 0) adapter.notifyItemRangeInserted(0, at)
                    if (at < all.size - 1) adapter.notifyItemRangeInserted(at + 1, all.size - 1 - at)
                    // The pager would stay at the first photo now.
                    if (at > 0) pager.setCurrentItem(at, false) else selected()
                }
            } catch (e: Exception) {
                Threnody.say("! the chat's photos: ${e.message}")
            }
        }
    }

    /** Another photo is on screen: its details, and nothing sensitive left uncovered. */
    private fun selected() {
        val p = current ?: return
        if (playbackPage?.shown != p) stop()
        val covered = p.sensitive && p != uncovered
        uncovered?.takeIf { it != p }?.let { old ->
            uncovered = null
            val i = photos.indexOf(old)
            // After this scroll: the page isn't changed under the finger.
            if (old.sensitive && i >= 0) pager.post { adapter.notifyItemChanged(i) }
        }
        bar.title.text = names[p.device]?.ifEmpty { null } ?: if (p.video) "Video" else "Photo"
        val at = if (p.atMs > 0) DateUtils.formatDateTime(this, p.atMs,
            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH) else ""
        val place = if (photos.size > 1) "${pager.currentItem + 1} of ${photos.size}" else ""
        bar.subtitle.text = listOf(place, at).filter { it.isNotEmpty() }.joinToString(" · ")
        bar.subtitle.visibility = if (bar.subtitle.text.isEmpty()) View.GONE else View.VISIBLE
        // An edited GIF would be a still photo: GIFs aren't edited.
        editButton.visibility = if (covered || p.video || Media.isGif(p.name)) View.GONE else View.VISIBLE
        captionView.text = p.caption
        captionView.scrollTo(0, 0)
        showChrome()
    }

    /** A photo swiped away from is whole again when swiped back to. */
    private fun unzoomOthers() {
        val list = pager.getChildAt(0) as? RecyclerView ?: return
        for (i in 0 until list.childCount) {
            val page = list.getChildViewHolder(list.getChildAt(i)) as? Page ?: continue
            if (page.shown != current) page.image.fit()
        }
    }

    private fun showChrome() {
        bar.visibility = if (chrome) View.VISIBLE else View.GONE
        captionView.visibility = if (captionView.text.isNotBlank()) View.VISIBLE else View.GONE
        controls.visibility = if (playback != null) View.VISIBLE else View.GONE
        foot.visibility = if (chrome && (playback != null || captionView.text.isNotBlank())) View.VISIBLE else View.GONE
    }

    /** Plays `page`'s video from its start. */
    private fun play(page: Page) {
        val p = page.shown ?: return
        stop()
        page.play.visibility = View.GONE
        page.texture.visibility = View.VISIBLE
        playbackPage = page
        playback = VideoPlayback(this, p.location, page.texture, changed = {
            page.play.visibility = if (playback?.playing == true) View.GONE else View.VISIBLE
            ui.removeCallbacks(tick)
            tick.run()
        }, failed = {
            stop()
            Toast.makeText(this, "Couldn't play this video", Toast.LENGTH_LONG).show()
        })
        progress()
        showChrome()
    }

    private fun stop() {
        val page = playbackPage ?: return
        ui.removeCallbacks(tick)
        playback?.release()
        playback = null
        playbackPage = null
        page.texture.visibility = View.GONE
        page.play.visibility = if (page.shown?.video == true) View.VISIBLE else View.GONE
        showChrome()
    }

    private fun progress() {
        val v = playback ?: return
        playButton.setImageResource(if (v.playing) R.drawable.ic_pause else R.drawable.ic_play)
        playButton.contentDescription = if (v.playing) "Pause" else "Play"
        seek.max = v.duration
        if (!seek.isPressed) {
            seek.progress = v.position
            clock(v.position)
        }
    }

    private fun clock(at: Int) {
        time.text = "%s / %s".format(Clips.clock(at.toLong()), Clips.clock(seek.max.toLong()))
    }

    private fun menu(anchor: View) {
        val p = current ?: return
        val e = entries[p]
        val act = actions
        android.widget.PopupMenu(this, anchor).apply {
            fun item(name: String, run: () -> Unit) = menu.add(name).setOnMenuItemClickListener { run(); true }
            if (e != null && act != null) item("Forward") { act.forward(listOf(e)) }
            item("Save to Downloads") {
                MessageActions.confirmSave(this@ImageActivity, p.sensitive, e?.disappearing == true) { save(p.location, p.name) }
            }
            if (p.video) item("Open in another app") { openElsewhere(p) }
            if (e != null && act != null) item("Delete") { askDelete(p, e, act) }
        }.show()
    }

    private fun openElsewhere(p: ViewerPhoto) = try {
        startActivity(
            Intent(Intent.ACTION_VIEW, FilesProvider.shareable(this, Uri.parse(p.location)))
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        )
    } catch (_: Exception) {
        Toast.makeText(this, "No app can open this file", Toast.LENGTH_SHORT).show()
    }

    /** Deletes one message; of an album, only the photo shown. */
    private fun askDelete(p: ViewerPhoto, e: HistoryEntry, act: MessageActions) = Threading.background {
        val options = if (act.canDeleteForEveryone(listOf(e))) {
            listOf("Delete for me", "Delete for everyone", "Delete without a trace")
        } else listOf("Delete for me")
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            SecureBuilder(this)
                .setTitle(if (p.video) "Delete this video?" else "Delete this photo?")
                .setItems(options.toTypedArray()) { _, which ->
                    if (current == p) playback?.pause()
                    act.delete(listOf(e), everyone = which > 0, noTrace = which == 2) { ok ->
                        if (ok) runOnUiThread { remove(p) }
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }

    /** Takes a deleted photo out, going on to the next one; the last one closes the viewer. */
    private fun remove(p: ViewerPhoto) {
        val i = photos.indexOf(p)
        if (i < 0 || isFinishing || isDestroyed) return
        if (photos.size == 1) return finish()
        if (uncovered == p) uncovered = null
        photos = photos.filterIndexed { at, _ -> at != i }
        entries = entries - p
        adapter.notifyItemRemoved(i)
        // Once the pager has settled on what is there now.
        pager.post { selected() }
    }

    override fun onPause() {
        super.onPause()
        playback?.pause()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (::foot.isInitialized) stop()
    }

    /** One page: the photo, the video with its still behind it, or the cover of a sensitive one. */
    private inner class Page(
        val image: ZoomImageView, val texture: TextureView, val play: ImageView, val cover: TextView, root: View,
    ) : RecyclerView.ViewHolder(root) {
        var shown: ViewerPhoto? = null
        var sharp = false
    }

    private inner class Photos : RecyclerView.Adapter<Page>() {
        override fun getItemCount() = photos.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Page {
            val image = ZoomImageView(this@ImageActivity)
            // Takes no touches: they are the still's, behind it.
            val texture = TextureView(this@ImageActivity).apply { visibility = View.GONE }
            val play = ImageView(this@ImageActivity).apply {
                setImageResource(R.drawable.ic_play)
                imageTintList = ColorStateList.valueOf(Color.WHITE)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.argb(140, 0, 0, 0))
                }
                setPadding(dp(16), dp(16), dp(16), dp(16))
                contentDescription = "Play"
            }
            val cover = label("", 16f, R.color.on_cover, maxLines = 0).apply {
                icon(R.drawable.ic_lock, 32, top = true)
                gravity = Gravity.CENTER
                setTypeface(typeface, Typeface.BOLD)
                setPadding(dp(32), dp(32), dp(32), dp(32))
                background = rounded(color(R.color.cover), dp(16).toFloat()).apply { setStroke(dp(1), color(R.color.cover_edge)) }
            }
            val root = FrameLayout(this@ImageActivity).apply {
                layoutParams = ViewGroup.LayoutParams(MATCH_PARENT, MATCH_PARENT)
                addView(image, MATCH_PARENT, MATCH_PARENT)
                addView(texture, MATCH_PARENT, MATCH_PARENT)
                addView(play, FrameLayout.LayoutParams(dp(72), dp(72), Gravity.CENTER))
                addView(cover, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.CENTER))
            }
            return Page(image, texture, play, cover, root).also { page ->
                image.onTap = { chrome = !chrome; showChrome() }
                image.onZoom = { sharpen(page) }
                image.onDrag = {
                    backdrop.alpha = (255 * (1 - it)).toInt()
                    // Back in place, or along with the still.
                    for (v in listOf(texture, play)) {
                        if (it == 0f) v.animate().translationY(0f).setDuration(150).start()
                        else v.translationY = image.translationY
                    }
                }
                image.onDismiss = { finish() }
                play.setOnClickListener { if (playbackPage === page) playback?.toggle() else play(page) }
                cover.setOnClickListener {
                    val i = page.bindingAdapterPosition
                    uncovered = photos.getOrNull(i) ?: return@setOnClickListener
                    autoplay = uncovered
                    notifyItemChanged(i)
                    selected()
                }
            }
        }

        override fun onBindViewHolder(page: Page, position: Int) {
            val p = photos[position]
            clear(page)
            page.shown = p
            page.image.contentDescription = p.caption.ifBlank { if (p.video) "Video" else "Photo" }
            page.image.zoomable = !p.video
            page.cover.text = if (p.video) "Sensitive video\nTap to play" else "Sensitive photo\nTap to view"
            val covered = p.sensitive && p != uncovered
            page.cover.visibility = if (covered) View.VISIBLE else View.GONE
            page.image.visibility = if (covered) View.GONE else View.VISIBLE
            page.play.visibility = if (p.video && !covered) View.VISIBLE else View.GONE
            // A covered photo isn't even decoded.
            if (!covered) show(page, p)
            if (!covered && p == autoplay) {
                autoplay = null
                // After this layout: playing changes the bars.
                if (p.video) page.itemView.post { if (page.shown == p) play(page) }
            }
        }

        override fun onViewRecycled(page: Page) = clear(page)

        private fun clear(page: Page) {
            if (playbackPage === page) stop()
            page.shown = null
            page.sharp = false
            page.image.setImageDrawable(null)
            for (v in listOf(page.image, page.texture, page.play)) {
                v.animate().cancel()
                v.translationY = 0f
            }
        }
    }

    private val screenSide get() = maxOf(resources.displayMetrics.widthPixels, resources.displayMetrics.heightPixels)

    private fun show(page: Page, p: ViewerPhoto) {
        if (p.video) return Clips.still(this, p.location, screenSide) { b ->
            runOnUiThread {
                if (page.shown != p || b == null) return@runOnUiThread
                page.image.setImageBitmap(b)
                page.image.fit()
            }
        }
        if (!Media.isGif(p.name)) return still(page, p, screenSide)
        Media.animated(this, p.location, screenSide) { d ->
            runOnUiThread {
                if (page.shown != p) return@runOnUiThread
                if (d == null) return@runOnUiThread still(page, p, screenSide)
                page.image.setImageDrawable(d)
                page.image.fit()
                (d as AnimatedImageDrawable).start()
            }
        }
    }

    /**
     * Decodes at the screen's size, which is what a page needs until it is
     * zoomed. On the I/O threads (a large photo takes a while), not the
     * serial one node calls wait on.
     */
    private fun still(page: Page, p: ViewerPhoto, side: Int, sharper: Boolean = false) = Threading.io {
        val b = Media.decode(Media.source(this, p.location), side)
        runOnUiThread {
            if (page.shown != p) return@runOnUiThread
            when {
                b != null && sharper -> page.image.replace { page.image.setImageBitmap(b) }
                b != null -> { page.image.setImageBitmap(b); page.image.fit() }
                !sharper && p == current -> Toast.makeText(this, "Couldn't show this image", Toast.LENGTH_LONG).show()
            }
        }
    }

    /** Zoomed in: decodes the photo again at twice the screen's size, enough to look closer, small enough for memory. */
    private fun sharpen(page: Page) {
        val p = page.shown ?: return
        if (page.sharp || page.image.drawable == null || p.video || Media.isGif(p.name)) return
        page.sharp = true
        still(page, p, screenSide * 2, sharper = true)
    }

    private fun edit(p: ViewerPhoto) {
        editLauncher.launch(
            Intent(this, AnnotateActivity::class.java)
                .putExtra(AnnotateActivity.LOCATION, p.location)
                .putExtra(AnnotateActivity.NAME, p.name)
        ) { resultCode, data ->
            val path = data?.getStringExtra(AnnotateActivity.RESULT_PATH)
            if (resultCode != RESULT_OK || path == null) return@launch
            val edited = p.name.substringAfterLast('/').substringBeforeLast('.') + "-edited.jpg"
            val f = java.io.File(path)
            val saveIt = { save(android.net.Uri.fromFile(f).toString(), edited, f) }
            // Opened from a chat: the edited copy can go straight back there.
            if (callingActivity == null) return@launch saveIt()
            SecureBuilder(this)
                .setTitle("Edited photo")
                .setItems(arrayOf("Send in this chat", "Save to Downloads")) { _, which ->
                    if (which == 0) {
                        setResult(RESULT_OK, Intent().putExtra(AnnotateActivity.RESULT_PATH, path)
                            .putExtra(NAME, p.name).putExtra(SENSITIVE, p.sensitive))
                        finish()
                    } else {
                        saveIt()
                    }
                }
                .setNegativeButton("Discard") { _, _ -> f.delete() }
                .show()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (!ActivityResultRegistry.dispatch(this, requestCode, resultCode, data)) {
            super.onActivityResult(requestCode, resultCode, data)
        }
    }

    /** Copies the image at `location` to Downloads; deletes `then` afterwards. */
    private fun save(location: String, name: String, then: java.io.File? = null) {
        Threading.background {
            val ok = Media.saveToDownloads(this, location, name.substringAfterLast('/').ifBlank { "photo" })
            then?.delete()
            runOnUiThread {
                Toast.makeText(this, if (ok) "Saved to Downloads/Threnody" else "Couldn't save", Toast.LENGTH_SHORT).show()
            }
        }
    }

    companion object {
        private const val LOCATION = "location"
        const val NAME = "name"
        private const val CAPTION = "caption"
        const val SENSITIVE = "sensitive"
        private const val AT_MS = "at_ms"
        private const val SENDER = "sender"
        private const val VIDEO = "video"
        /** How far back photos are looked for, as in *Media, files and links*. */
        private const val HISTORY = 10_000u

        /** The photo or video in a message, if it has one that is on this device. */
        fun of(e: HistoryEntry): ViewerPhoto? {
            val f = e.file ?: return null
            val location = f.location ?: return null
            val video = f.clip?.video ?: Media.isVideo(f.name)
            if (!video && (f.clip != null || !Media.isImage(f.name))) return null
            return ViewerPhoto(location, f.name, e.text, f.sensitive, e.atMs.toLong(), e.device, video)
        }

        /** Opens `photo`; the caller adds which chat it is in ([ChatActivity.DEVICE] and so on). */
        fun intent(ctx: Context, photo: ViewerPhoto): Intent = Intent(ctx, ImageActivity::class.java)
            .putExtra(LOCATION, photo.location)
            .putExtra(NAME, photo.name)
            .putExtra(CAPTION, photo.caption)
            .putExtra(SENSITIVE, photo.sensitive)
            .putExtra(AT_MS, photo.atMs)
            .putExtra(SENDER, photo.device)
            .putExtra(VIDEO, photo.video)
    }
}
