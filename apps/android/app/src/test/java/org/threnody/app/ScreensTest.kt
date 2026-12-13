package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreensTest {
    /** Every foreground change the main identity would be told of. */
    private fun told(steps: Screens.() -> List<Screens.Change>) =
        Screens().steps().mapNotNull { it.foreground }

    @Test
    fun theChatListBringsTheMainIdentityToTheForeground() {
        assertEquals(listOf(true, false), told { listOf(started(false), stopped(false)) })
    }

    @Test
    fun openingAndClosingAnAnonymousChatFromTheListChangesNothing() {
        // The next activity starts before the last one stops.
        val changes = told {
            listOf(
                started(false),
                started(true), stopped(false), // into the anonymous chat
                started(false), stopped(true), // back to the list
            )
        }
        assertEquals(listOf(true), changes)
    }

    @Test
    fun anAnonymousChatAloneNeverDoes() {
        assertEquals(emptyList<Boolean>(), told { listOf(started(true), stopped(true)) })
    }

    @Test
    fun leavingTheAppFromAnAnonymousChatEndsIt() {
        val s = Screens()
        s.started(false)
        s.started(true)
        s.stopped(false)
        val last = s.stopped(true)
        assertEquals(false, last.foreground)
        assertTrue(last.background)
        assertEquals(0, s.visible)
    }

    @Test
    fun onlyTheLastScreenGoingIsTheBackground() {
        val s = Screens()
        s.started(false)
        assertFalse(s.started(false).background)
        assertFalse(s.stopped(false).background)
        assertTrue(s.stopped(false).background)
    }
}
