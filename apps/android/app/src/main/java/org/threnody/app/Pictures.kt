package org.threnody.app

import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import java.security.MessageDigest

/**
 * Pictures someone else chose: a chat's photo background and a group's
 * picture (a contact, or a group's owner or admin), a link card's picture
 * and an offered file's thumbnail (whoever sent the message).
 *
 * A few hundred bytes can declare a picture of 30,000 by 30,000 pixels,
 * gigabytes once decoded. The node drops pictures that declare more than
 * their kind allows; these are decoded as if it hadn't: the kind is read
 * from the first bytes and must be one the picture may be, the size from
 * the header and must be within [PictureLimit], and then the picture is
 * decoded no larger than it is shown, off the main thread. What was
 * decoded is kept in memory by a digest of its bytes, so redrawing a
 * chat, or rebuilding the chat list, never decodes it again.
 *
 * Photos received as messages go through [Media.decode] instead.
 */
object Pictures {
    /** Chat backgrounds: `threnody_core::theme::MAX_BACKGROUND_SIDE` and `_PIXELS`. */
    val BACKGROUND = PictureLimit(setOf(PictureKind.JPEG, PictureKind.PNG, PictureKind.WEBP), 8192, 25_000_000)

    /** A group's picture: `threnody_core::theme::MAX_PICTURE_SIDE`. */
    val GROUP = PictureLimit(setOf(PictureKind.JPEG, PictureKind.PNG, PictureKind.WEBP), 2048, 2048L * 2048)

    /**
     * A link card's picture or an offer's thumbnail, always JPEG:
     * `threnody_core::preview::MAX_PREVIEW_IMAGE_SIDE`,
     * `threnody_core::transfer::MAX_THUMBNAIL_SIDE`.
     */
    val PREVIEW = PictureLimit(setOf(PictureKind.JPEG), 2048, 2048L * 2048)

    /** A website's picture, shrunk into a link card's ([Links.shrink]). */
    val FETCHED = PictureLimit(PictureKind.entries.toSet(), 8192, 40_000_000)

    private val main = Handler(Looper.getMainLooper())

    /** Decoded pictures, by [key]. */
    private val decoded = object : LruCache<String, Bitmap>(
        minOf(32L * 1024 * 1024, Runtime.getRuntime().maxMemory() / 8).toInt(),
    ) {
        override fun sizeOf(key: String, value: Bitmap) = value.allocationByteCount
    }

    /** Keys of pictures that can't be shown, so they aren't tried again. */
    private val refused = LruCache<String, Unit>(256)

    /** Who waits for a picture being decoded, by [key]. Main thread only. */
    private val waiting = HashMap<String, MutableList<(Bitmap?) -> Unit>>()

    /** A picture's key: a SHA-256 of its bytes, and the size it is decoded at. */
    fun key(data: ByteArray, maxSide: Int): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("", postfix = "@$maxSide") { "%02x".format(it) }
    }

    /** The picture under [key], if it has been decoded. */
    fun cached(key: String): Bitmap? = decoded.get(key)

    /**
     * `data` at most `maxSide` pixels on its longer side, for `done` on the
     * main thread: at once if it was decoded before, else once it has been,
     * off the main thread (null if it can't be shown). Call it on the main
     * thread.
     */
    fun get(data: ByteArray, maxSide: Int, limit: PictureLimit, key: String = key(data, maxSide), done: (Bitmap?) -> Unit) {
        decoded.get(key)?.let { return done(it) }
        if (refused.get(key) != null) return done(null)
        waiting[key]?.let { it += done; return }
        waiting[key] = mutableListOf(done)
        Threading.io {
            val b = decode(data, maxSide, limit)
            if (b != null) decoded.put(key, b) else refused.put(key, Unit)
            main.post { waiting.remove(key)?.forEach { it(b) } }
        }
    }

    /**
     * `data` decoded at most `maxSide` pixels on its longer side, if it is
     * a picture `limit` allows; null otherwise. Blocks: call it off the main
     * thread. Never throws.
     */
    fun decode(data: ByteArray, maxSide: Int, limit: PictureLimit): Bitmap? {
        val kind = pictureKind(data) ?: return null
        if (kind !in limit.kinds) return null
        return try {
            ImageDecoder.decodeBitmap(ImageDecoder.createSource(java.nio.ByteBuffer.wrap(data))) { d, info, _ ->
                // The decoder's own reading of the header, before any pixels.
                if (info.mimeType != kind.mime) throw IllegalArgumentException("not a ${kind.mime}")
                val (w, h) = decodeSize(info.size.width, info.size.height, maxSide, limit)
                    ?: throw IllegalArgumentException("too large")
                d.setTargetSize(w, h)
                d.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            }
        } catch (_: Throwable) {
            null
        }
    }
}

/** The kinds of picture others may choose, by their first bytes. */
enum class PictureKind(val mime: String) {
    JPEG("image/jpeg"),
    PNG("image/png"),
    WEBP("image/webp"),
    GIF("image/gif"),
}

/** What a picture may be: its [kinds], and at most [side] pixels a side and [pixels] in all. */
data class PictureLimit(val kinds: Set<PictureKind>, val side: Int, val pixels: Long)

/** What `data`'s first bytes say it is, if one of [PictureKind]. */
fun pictureKind(data: ByteArray): PictureKind? {
    fun at(i: Int, vararg b: Int) = data.size >= i + b.size && b.indices.all { data[i + it] == b[it].toByte() }
    return when {
        at(0, 0xFF, 0xD8, 0xFF) -> PictureKind.JPEG
        at(0, 0x89, 'P'.code, 'N'.code, 'G'.code, 0x0D, 0x0A, 0x1A, 0x0A) -> PictureKind.PNG
        at(0, 'R'.code, 'I'.code, 'F'.code, 'F'.code) && at(8, 'W'.code, 'E'.code, 'B'.code, 'P'.code) -> PictureKind.WEBP
        at(0, 'G'.code, 'I'.code, 'F'.code, '8'.code) -> PictureKind.GIF
        else -> null
    }
}

/**
 * The size to decode a picture declaring `w`×`h` at: at most `maxSide` on
 * its longer side, never larger than it is, the shape kept. Null if it
 * declares no size, or more than `limit` allows.
 */
fun decodeSize(w: Int, h: Int, maxSide: Int, limit: PictureLimit): Pair<Int, Int>? {
    if (w <= 0 || h <= 0 || w > limit.side || h > limit.side || w.toLong() * h > limit.pixels) return null
    val scale = maxOf(1.0, maxOf(w, h).toDouble() / maxSide.coerceAtLeast(1))
    return (w / scale).toInt().coerceAtLeast(1) to (h / scale).toInt().coerceAtLeast(1)
}
