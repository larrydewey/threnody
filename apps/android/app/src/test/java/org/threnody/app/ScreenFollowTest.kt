package org.threnody.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenFollowTest {
    @Test
    fun followsWithoutAnonymousIdentities() {
        val f = ScreenFollow()
        assertTrue(f.follows)
        f.personas(exist = false, screenOff = true)
        assertTrue(f.follows)
    }

    @Test
    fun anAnonymousIdentityStopsIt() {
        val f = ScreenFollow()
        f.personas(exist = true, screenOff = false)
        assertFalse(f.follows)
        f.screen(off = true)
        f.screen(off = false)
        assertFalse(f.follows)
    }

    @Test
    fun theLastOneGoingWithTheScreenOnLetsItAtOnce() {
        val f = ScreenFollow()
        f.personas(exist = true, screenOff = false)
        f.personas(exist = false, screenOff = false)
        assertTrue(f.follows)
    }

    @Test
    fun theLastOneGoingWithTheScreenOffWaitsForTheScreen() {
        val f = ScreenFollow()
        f.personas(exist = true, screenOff = true)
        // Expired (or burned) overnight: nothing changes yet.
        f.personas(exist = false, screenOff = true)
        assertFalse(f.follows)
        // Turning off again, or another refresh, changes nothing.
        f.screen(off = true)
        f.personas(exist = false, screenOff = true)
        assertFalse(f.follows)
        // The next screen-on lets it follow again.
        f.screen(off = false)
        assertTrue(f.follows)
    }

    @Test
    fun aNewOneWhileWaitingStopsItAgain() {
        val f = ScreenFollow()
        f.personas(exist = true, screenOff = true)
        f.personas(exist = false, screenOff = true)
        f.personas(exist = true, screenOff = true)
        f.screen(off = false)
        assertFalse(f.follows)
        f.personas(exist = false, screenOff = false)
        assertTrue(f.follows)
    }
}
