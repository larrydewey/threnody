package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WakeSetupTest {
    private fun steps(
        calls: Boolean = true,
        ringAsked: Boolean = false,
        household: Boolean = false,
        hintsAsked: Boolean = false,
        persona: Boolean = false,
    ) = WakeSetup.steps(calls, ringAsked, household, hintsAsked, persona)

    @Test
    fun onboardingAsksAboutRingsOnceAndNotAboutHints() {
        assertEquals(listOf(WakeSetup.Step.RING), steps())
        assertEquals(emptyList<WakeSetup.Step>(), steps(ringAsked = true))
        // No silent default, but nothing to ask in a build without calls.
        assertEquals(emptyList<WakeSetup.Step>(), steps(calls = false))
    }

    @Test
    fun theHouseholdSetupAsksAboutRingsThenHints() {
        assertEquals(listOf(WakeSetup.Step.RING, WakeSetup.Step.HINTS), steps(household = true))
        assertEquals(listOf(WakeSetup.Step.HINTS), steps(household = true, ringAsked = true))
        assertEquals(listOf(WakeSetup.Step.HINTS), steps(household = true, calls = false))
        assertEquals(emptyList<WakeSetup.Step>(), steps(household = true, ringAsked = true, hintsAsked = true))
    }

    @Test
    fun anonymousIdentitiesAreNeverAsked() {
        assertEquals(emptyList<WakeSetup.Step>(), steps(persona = true, household = true))
    }

    @Test
    fun theRingQuestionSaysWhatWhyAndWhatItReveals() {
        val text = WakeSetup.ringText(household = false)
        // What a ring is, and why it exists.
        assertTrue(text.contains("wakes this phone at once when someone calls"))
        assertTrue(text.contains("a call to this phone would fail"))
        // What it reveals, in full, and where to change it.
        assertTrue(text.contains(Push.RING_TRADE))
        assertTrue(text.contains("Settings"))
        assertFalse(text.contains(WakeSetup.RING_HOUSEHOLD))
        // In the household setup, what the household's mailbox sees.
        val home = WakeSetup.ringText(household = true)
        assertTrue(home.contains(Push.RING_TRADE))
        assertTrue(home.contains("sees who is calling whom"))
    }

    @Test
    fun theHintQuestionNamesTheMailboxAndWhatItReveals() {
        val text = WakeSetup.hintText("Home box")
        assertTrue(text.contains("at Home box"))
        assertTrue(text.contains(Push.HINT_TRADE))
        assertTrue(text.contains("Settings"))
    }

    @Test
    fun hintChoicesMapToAudiences() {
        assertEquals("nobody", WakeSetup.hintAudience(0))
        assertEquals("everyone", WakeSetup.hintAudience(1))
        assertEquals("chosen", WakeSetup.hintAudience(2))
        assertEquals("nobody", WakeSetup.hintAudience(7))
    }
}
