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

    /** M-4: the cap is kept by each holder of the wake-up address, not once for the phone. */
    @Test
    fun theRingTextSaysWhoKeepsTheCap() {
        val t = Push.RING_TRADE
        assertTrue(t.contains("Each contact that holds this phone's wake-up address"))
        assertTrue(t.contains("only your mailbox, if you chose one"))
        assertTrue(t.contains("at most 12 times an hour"))
        assertTrue(t.contains("at most 20 times an hour for everything together"))
        assertFalse(t.contains("Calls can still wake this phone at most 20 times an hour"))
        // M-1: any contact of the mailbox may ask it to ring.
        assertTrue(t.contains("Any contact of that mailbox can ask it to wake this phone"))
        // L-1: turning it off reaches holders as they next connect.
        assertTrue(t.contains("Turning this off reaches each of them when it next connects"))
        assertTrue(WakeSetup.RING_OFF.contains("connected again"))
    }

    /** M-7, M-6, H-1: what the hint key can do, how long, and what ends it. */
    @Test
    fun theHintTextSaysTheKeyAlsoRingsAndRunsOut() {
        val t = Push.HINT_TRADE
        assertTrue(t.contains("if calls may wake this phone, to wake it for a call"))
        assertFalse(t.contains("works only for messages to you,"))
        assertTrue(t.contains("stops taking it after 14 days at most"))
        assertTrue(t.contains("blocking them or removing them ends every hint"))
        assertTrue(t.contains("as soon as this phone next reaches the mailbox"))
    }

    /** M-3: a narrower choice gets a new wake-up address. */
    @Test
    fun aNarrowerChoiceRenewsTheAddress() {
        assertTrue(WakeSetup.narrows(null, listOf("m")))
        assertTrue(WakeSetup.narrows(listOf("m", "n"), listOf("m")))
        assertTrue(WakeSetup.narrows(listOf("m"), listOf("n")))
        assertFalse(WakeSetup.narrows(listOf("m"), listOf("m", "n")))
        assertFalse(WakeSetup.narrows(listOf("m"), listOf("m")))
        assertFalse(WakeSetup.narrows(listOf("m"), null))
        assertFalse(WakeSetup.narrows(null, null))
    }

    /** M-3 and a nit: the toast tells the truth, push on or off. */
    @Test
    fun theWakeChoiceToastTellsTheTruth() {
        val off = WakeSetup.mailboxesSaved(null, chosen = true, pushOn = false, renewed = false)
        assertTrue(off.startsWith("Saved. Once push is on"))
        val renewed = WakeSetup.mailboxesSaved(null, chosen = true, pushOn = true, renewed = true)
        assertTrue(renewed.contains("new wake-up address"))
        assertTrue(renewed.contains("old one stops working"))
        assertTrue(WakeSetup.mailboxesSaved(null, chosen = false, pushOn = false, renewed = false).startsWith("Saved."))
        assertEquals("Not changed: no", WakeSetup.mailboxesSaved("no", chosen = true, pushOn = true, renewed = true))
    }

    /** L-10: the hint question comes again for another mailbox. */
    @Test
    fun hintsAreAskedAgainForAnotherMailbox() {
        assertTrue(WakeSetup.hintsAskedFor("m", "m"))
        assertFalse(WakeSetup.hintsAskedFor("m", "n"))
        assertFalse(WakeSetup.hintsAskedFor(null, "m"))
    }

    @Test
    fun hintChoicesMapToAudiences() {
        assertEquals("nobody", WakeSetup.hintAudience(0))
        assertEquals("everyone", WakeSetup.hintAudience(1))
        assertEquals("chosen", WakeSetup.hintAudience(2))
        assertEquals("nobody", WakeSetup.hintAudience(7))
    }
}
