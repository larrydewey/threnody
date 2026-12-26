package org.threnody.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.format.DateFormat
import android.text.format.Formatter
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.GridLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Toast
import java.util.Date
import uniffi.threnody_ffi.HistoryEntry
import uniffi.threnody_ffi.ThrenodyNode

/**
 * A conversation's photos, files and links at a glance, newest first, so
 * finding one doesn't mean scrolling the chat. It reads the stored
 * history, so it holds whatever hasn't disappeared.
 */
class MediaActivity : Activity() {
    private lateinit var node: ThrenodyNode
    private lateinit var content: LinearLayout
    private lateinit var tabs: LinearLayout
    private var entries: List<HistoryEntry> = emptyList()
    private var tab = 0
    /** The viewer was opened: something may have been deleted in it. */
    private var viewed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)
        val persona = intent.getStringExtra(ChatActivity.PERSONA)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val bar = TopBar(this) { finish() }.apply {
            title.text = "Media, files and links"
            subtitle.text = intent.getStringExtra(TITLE) ?: ""
            subtitle.visibility = View.VISIBLE
        }
        tabs = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(12), dp(4), dp(12), dp(8))
        }
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(4), dp(12), dp(12))
        }
        val scroll = ScrollView(this).apply { addView(content, MATCH_PARENT, WRAP_CONTENT) }
        root.addView(bar, matchWrap)
        root.addView(tabs, matchWrap)
        root.addView(scroll, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        setContentView(root)
        fitSystemBars(root, bar, scroll)
        tab = savedInstanceState?.getInt("tab") ?: 0

        Threading.background {
            node = try { Threnody.node(this, persona) } catch (e: Exception) {
                runOnUiThread { finish() }
                return@background
            }
            load()
        }
    }

    override fun onResume() {
        super.onResume()
        if (!viewed) return
        viewed = false
        Threading.background { load() }
    }

    /** Reads the messages and shows them. On the background thread. */
    private fun load() {
        val group = intent.getStringExtra(ChatActivity.GROUP)
        val device = intent.getStringExtra(ChatActivity.DEVICE)
        entries = try {
            when {
                group != null -> node.groupHistory(group, 10_000u)
                device != null -> node.history(device, 10_000u)
                else -> emptyList()
            }
        } catch (_: Exception) {
            emptyList()
        }.asReversed()
        runOnUiThread { show() }
    }

    override fun onSaveInstanceState(out: Bundle) {
        super.onSaveInstanceState(out)
        out.putInt("tab", tab)
    }

    private val photos get() = entries.filter { e -> e.file?.let { Media.isImage(it.name) } == true }
    private val files get() = entries.filter { e -> e.file?.let { !Media.isImage(it.name) } == true }

    /** Every link in the messages' text, with the message it came from. */
    private val links: List<Pair<uniffi.threnody_ffi.TextLink, HistoryEntry>>
        get() = entries.flatMap { e -> Links.of(e.text).map { it to e } }

    private fun show() {
        val counts = listOf(photos.size, files.size, links.size)
        tabs.removeAllViews()
        listOf("Photos", "Files", "Links").forEachIndexed { i, name ->
            tabs.addView(filterChip("$name  ${counts[i]}", i == tab) { tab = i; show() },
                LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginEnd = dp(Design.sm) })
        }
        content.removeAllViews()
        when (tab) {
            0 -> photoGrid()
            1 -> fileRows()
            else -> linkList()
        }
    }

    private fun empty(what: String) {
        content.addView(label("No $what in this conversation" +
            " (disappearing messages take theirs with them).", 14f, R.color.muted, maxLines = 0).apply {
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(48), dp(16), 0)
        }, matchWrap)
    }

    private fun photoGrid() {
        val list = photos
        if (list.isEmpty()) return empty("photos")
        val columns = 3
        val side = (resources.displayMetrics.widthPixels - dp(24) - dp(4) * (columns - 1)) / columns
        val grid = GridLayout(this).apply { columnCount = columns }
        for ((i, e) in list.withIndex()) {
            val f = e.file ?: continue
            val location = f.location
            val cell: View = if (f.sensitive || location == null) {
                // Covered here too, and never decoded until opened.
                ImageView(this).apply {
                    setImageResource(if (location == null) R.drawable.ic_image else R.drawable.ic_lock)
                    imageTintList = android.content.res.ColorStateList.valueOf(color(R.color.on_cover))
                    scaleType = ImageView.ScaleType.CENTER
                    background = rounded(color(R.color.cover), dp(6).toFloat()).apply { setStroke(dp(1), color(R.color.cover_edge)) }
                    contentDescription = if (location == null) "Photo not available" else "Sensitive photo"
                }
            } else {
                ImageView(this).apply {
                    scaleType = ImageView.ScaleType.CENTER_CROP
                    background = rounded(color(R.color.card), dp(8).toFloat())
                    clipToOutline = true
                    contentDescription = e.text.ifBlank { f.name }
                    Media.thumbnail(this@MediaActivity, location, side) { b -> runOnUiThread { setImageBitmap(b) } }
                }
            }
            if (location != null) {
                cell.setOnClickListener {
                    view(e)
                }
            }
            grid.addView(cell, GridLayout.LayoutParams().apply {
                width = side
                height = side
                setMargins(0, 0, if (i % columns < columns - 1) dp(4) else 0, dp(4))
            })
        }
        content.addView(grid, matchWrap)
    }

    /** Opens a message's photo or video in the viewer; false if it is something else. */
    private fun view(e: HistoryEntry): Boolean {
        val shown = ImageActivity.of(e) ?: return false
        viewed = true
        startActivity(ImageActivity.intent(this, shown)
            .putExtra(ChatActivity.DEVICE, intent.getStringExtra(ChatActivity.DEVICE))
            .putExtra(ChatActivity.GROUP, intent.getStringExtra(ChatActivity.GROUP))
            .putExtra(ChatActivity.PERSONA, intent.getStringExtra(ChatActivity.PERSONA)))
        return true
    }

    private fun fileRows() {
        val list = files
        if (list.isEmpty()) return empty("files")
        for (e in list) {
            val f = e.file ?: continue
            row(
                f.clip?.let { Threnody.fileLabel(f.name, f.sensitive, "", it) }
                    ?: ((if (f.sensitive) "Sensitive file: " else "") + f.name),
                Formatter.formatShortFileSize(this, f.size.toLong()) + " · " + date(e) +
                    (if (e.text.isNotBlank()) " · ${e.text}" else ""),
            ) {
                if (view(e)) return@row
                val uri = f.location?.let(Uri::parse) ?: return@row toast("This file isn't on this device")
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, FilesProvider.shareable(this, uri))
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
                } catch (_: Exception) {
                    toast("No app can open this file")
                }
            }
        }
    }

    private fun linkList() {
        val list = links
        if (list.isEmpty()) return empty("links")
        for ((l, e) in list) {
            row(l.url, date(e) + if (e.outgoing) " · you" else "", R.drawable.ic_link) { Links.confirm(this, l.url, l.host) }
        }
    }

    /** A file or link: a round tile, its name, and when (and how big) underneath. */
    private fun row(title: String, detail: String, icon: Int = R.drawable.ic_file, onClick: () -> Unit) {
        val texts = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(label(title, 15f).apply { maxLines = 2 })
            addView(label(detail, 13f, R.color.muted).apply { maxLines = 2 })
        }
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(10), dp(8), dp(10))
            background = ripple()
            addView(iconTile(icon, 40))
            addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dp(Design.lg) })
            setOnClickListener { onClick() }
        }, matchWrap)
    }

    private fun date(e: HistoryEntry): String {
        val d = Date(e.atMs.toLong())
        return DateFormat.getMediumDateFormat(this).format(d) + " " + DateFormat.getTimeFormat(this).format(d)
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    override fun onDestroy() {
        super.onDestroy()
    }

    companion object {
        const val TITLE = "title"
    }
}

