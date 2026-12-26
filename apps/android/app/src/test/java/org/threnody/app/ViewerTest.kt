package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ViewerTest {
    private fun photo(location: String, at: Long) = ViewerPhoto(location, "photo.jpg", "", false, at, "D")

    @Test
    fun opensAtThePhotoTapped() {
        val all = listOf(photo("a", 1), photo("b", 2), photo("c", 3))
        assertEquals(all to 1, photosAround(all, photo("b", 2)))
        // The same file sent twice: the message tapped, not the first.
        val twice = listOf(photo("a", 1), photo("b", 2), photo("a", 3))
        assertEquals(2, photosAround(twice, photo("a", 3)).second)
        // Gone from the chat meanwhile: it is still shown, alone.
        val gone = photo("x", 9)
        assertEquals(listOf(gone) to 0, photosAround(all, gone))
    }

    @Test
    fun aPhotoNeverLeavesTheView() {
        // Larger than the view: its edges come no further in than the view's.
        assertEquals(-20f, panCorrection(20f, 220f, 100f))
        assertEquals(30f, panCorrection(-130f, 70f, 100f))
        assertEquals(0f, panCorrection(-50f, 150f, 100f))
        // Smaller: centred.
        assertEquals(25f, panCorrection(0f, 50f, 100f))
        assertEquals(-10f, panCorrection(35f, 85f, 100f))
    }

    @Test
    fun photosComeOutUpright() {
        // Held upright: the sensor's own angle.
        assertEquals(90, photoRotation(90, 0, front = false))
        assertEquals(270, photoRotation(270, 350, front = true))
        // On its side, either camera.
        assertEquals(180, photoRotation(90, 92, front = false))
        assertEquals(180, photoRotation(270, 88, front = true))
        assertEquals(0, photoRotation(90, 270, front = false))
    }

    @Test
    fun takesTheLargestPhotoThatFits() {
        val sizes = listOf(8160 to 6144, 4080 to 3072, 4032 to 3024, 3840 to 2160, 640 to 480)
        assertEquals(4080 to 3072, photoSize(sizes, 13_000_000))
        assertEquals(1920 to 1080, photoSize(listOf(1920 to 1080, 1280 to 720), 13_000_000))
        assertEquals(8160 to 6144, photoSize(listOf(8160 to 6144), 13_000_000))
        assertNull(photoSize(emptyList(), 13_000_000))
    }

    @Test
    fun aTapFindsItsPlaceOnTheSensor() {
        // The preview's top left, for a sensor mounted a quarter turn round.
        assertEquals(0f to 1f, sensorPoint(0f, 0f, 90, front = false))
        assertEquals(1f to 0f, sensorPoint(0f, 0f, 270, front = false))
        // The front camera's preview is mirrored: that is its top right.
        assertEquals(1f to 1f, sensorPoint(0f, 0f, 270, front = true))
        assertEquals(0.25f to 0.5f, sensorPoint(0.25f, 0.5f, 0, front = false))
        assertEquals(0.75f to 0.5f, sensorPoint(0.25f, 0.5f, 180, front = false))
        for (sensor in listOf(0, 90, 180, 270)) {
            assertEquals(0.5f to 0.5f, sensorPoint(0.5f, 0.5f, sensor, front = true))
        }
    }

    @Test
    fun zoomKeepsTheMiddle() {
        assertEquals(0 to 4000, zoomCrop(4000, 1f))
        assertEquals(1000 to 2000, zoomCrop(4000, 2f))
        assertEquals(0 to 4000, zoomCrop(4000, 0.5f))
    }

    @Test
    fun videosKeepTheirShape() {
        // Upright video in an upright view twice as wide as it needs.
        assertEquals(0.5f to 1f, fitScale(100, 200, 200, 200))
        assertEquals(1f to 0.25f, fitScale(400, 100, 100, 100))
        assertEquals(1f to 1f, fitScale(0, 0, 100, 100))
    }

    @Test
    fun savingWarnsOnlyWhenTheCopyOutlivesSomething() {
        assertNull(MessageActions.saveWarning(sensitive = false, disappearing = false))
        assertEquals(true, MessageActions.saveWarning(sensitive = true, disappearing = true)?.startsWith("This was sent as sensitive."))
        assertEquals(true, MessageActions.saveWarning(sensitive = false, disappearing = true)?.startsWith("This message disappears."))
    }
}
