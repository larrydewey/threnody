package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PicturesTest {
    private val background = PictureLimit(setOf(PictureKind.JPEG, PictureKind.PNG, PictureKind.WEBP), 8192, 25_000_000)
    private val preview = PictureLimit(setOf(PictureKind.JPEG), 2048, 2048L * 2048)

    private fun bytes(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }

    @Test
    fun readsTheKindFromTheFirstBytesNotTheName() {
        assertEquals(PictureKind.JPEG, pictureKind(bytes(0xFF, 0xD8, 0xFF, 0xE0)))
        assertEquals(PictureKind.PNG, pictureKind(bytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0)))
        assertEquals(PictureKind.WEBP, pictureKind("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ".toByteArray()))
        assertEquals(PictureKind.GIF, pictureKind("GIF89a".toByteArray()))
        assertNull(pictureKind("RIFF\u0000\u0000\u0000\u0000WAVE".toByteArray()))
        assertNull(pictureKind(bytes(0xFF, 0xD8)))
        assertNull(pictureKind("II*\u0000".toByteArray()))
        assertNull(pictureKind(ByteArray(0)))
    }

    @Test
    fun refusesWhatDeclaresMoreThanItsKindAllows() {
        // A few hundred bytes can declare this: gigabytes decoded.
        assertNull(decodeSize(30000, 30000, 2560, background))
        assertNull(decodeSize(8193, 10, 2560, background))
        assertNull(decodeSize(6000, 5000, 2560, background))
        assertNull(decodeSize(2049, 100, 960, preview))
        assertNull(decodeSize(0, 100, 960, preview))
        assertNull(decodeSize(100, -1, 960, preview))
    }

    @Test
    fun decodesNoLargerThanShownKeepingTheShape() {
        assertEquals(2560 to 1440, decodeSize(3840, 2160, 2560, background))
        assertEquals(720 to 360, decodeSize(2048, 1024, 720, preview))
        // Small pictures aren't blown up.
        assertEquals(320 to 240, decodeSize(320, 240, 720, preview))
        assertEquals(1 to 720, decodeSize(1, 2048, 720, preview))
    }
}
