package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
        // N3-4: several mailboxes can be chosen.
        assertTrue(t.contains("only the mailboxes you chose, if you chose any"))
        assertFalse(t.contains("only your mailbox, if you chose one"))
        assertTrue(t.contains("at most 12 times an hour"))
        assertTrue(t.contains("at most 20 times an hour for everything together"))
        assertFalse(t.contains("Calls can still wake this phone at most 20 times an hour"))
        // M-1: any contact of the mailbox may ask it to ring.
        assertTrue(t.contains("Any contact of a chosen mailbox can ask it to wake this phone"))
        assertFalse(t.contains("Any contact of that mailbox"))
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

    /** N-4: who can ask for a ring, in both modes, and how the caps are kept. */
    @Test
    fun theRingTextSaysWhoCanAskInBothModes() {
        val t = Push.RING_TRADE
        assertTrue(t.contains("wakes it for a call when any of its own contacts asks"))
        // N3-4: "the mailboxes you chose", since several can be chosen.
        assertTrue(t.contains("If you chose mailboxes under \u201cWho can wake this phone\u201d, only the mailboxes you chose hold the address"))
        assertFalse(t.contains("only that mailbox"))
        assertTrue(t.contains("If you didn't choose one, every approved contact of yours holds the address, so any contact of any of them can ask"))
        assertTrue(t.contains("Contacts you gave a mailbox hint can ask that mailbox too"))
        assertTrue(t.contains("if it keeps the rules"))
        assertTrue(t.contains("counted over any hour"))
    }

    /** N-6: a hint is used when no shared mailbox can be reached, not only when none is shared. */
    @Test
    fun theHintTextSaysWhenTheHintIsUsed() {
        val t = Push.HINT_TRADE
        assertTrue(t.contains("when they can't reach you or any mailbox they share with you"))
        assertFalse(t.contains("share no mailbox"))
    }

    /** N-5: a new address only when one is in use, and the toast says only what happened. */
    @Test
    fun aNewAddressOnlyWhenOneIsInUse() {
        assertTrue(WakeSetup.renews(null, listOf("m"), pushOn = true, hasAddress = true))
        assertFalse(WakeSetup.renews(null, listOf("m"), pushOn = true, hasAddress = false))
        assertFalse(WakeSetup.renews(null, listOf("m"), pushOn = false, hasAddress = true))
        assertFalse(WakeSetup.renews(listOf("m"), listOf("m", "n"), pushOn = true, hasAddress = true))
        val none = WakeSetup.mailboxesSaved(null, chosen = true, pushOn = true, renewed = false)
        assertFalse(none.contains("new wake-up address"))
        assertTrue(none.startsWith("Only the chosen mailboxes can wake this phone"))
    }

    /** N3-4: the holder's count starts again when it restarts, and the text says so. */
    @Test
    fun theRingTextSaysTheCountStartsAgainOnRestart() {
        val t = Push.RING_TRADE
        assertTrue(t.contains("counted over any hour while it keeps running (a restart starts its count again)"))
    }

    /** N3-5: when the old address couldn't be dropped, the toast doesn't say it stops working. */
    @Test
    fun theToastSaysWhenTheOldAddressMayStillWork() {
        val failed = WakeSetup.mailboxesSaved(null, chosen = true, pushOn = true, renewed = false, renewFailed = true)
        assertFalse(failed.contains("stops working"))
        assertFalse(failed.contains("can wake this phone"))
        assertTrue(failed.contains("A new address couldn't be made, so the old one may still work"))
        assertTrue(failed.contains("within 30 days at most"))
        // A refusal still comes first.
        assertEquals("Not changed: no", WakeSetup.mailboxesSaved("no", chosen = true, pushOn = true, renewed = false, renewFailed = true))
    }

    /** L-10: the hint question comes again for another mailbox. */
    @Test
    fun hintsAreAskedAgainForAnotherMailbox() {
        assertTrue(WakeSetup.hintsAskedFor("m", "m"))
        assertFalse(WakeSetup.hintsAskedFor("m", "n"))
        assertFalse(WakeSetup.hintsAskedFor(null, "m"))
    }

    /** The mailbox's answer: not confirmed until it comes, then whether wake-ups will work. */
    @Test
    fun wakeUpsAreConfirmedByTheMailboxAnswer() {
        val m = listOf("m")
        assertEquals(WakeSetup.Confirm.NONE, WakeSetup.confirmation(false, m, mapOf("m" to true)))
        assertEquals(WakeSetup.Confirm.WAITING, WakeSetup.confirmation(true, m, emptyMap()))
        assertEquals(WakeSetup.Confirm.WORKS, WakeSetup.confirmation(true, m, mapOf("m" to true)))
        assertEquals(WakeSetup.Confirm.FAILS, WakeSetup.confirmation(true, m, mapOf("m" to false)))
        // A contact not chosen doesn't count, either way.
        assertEquals(WakeSetup.Confirm.WAITING, WakeSetup.confirmation(true, m, mapOf("x" to true)))
        // Of two mailboxes, one refusing and one silent: not yet known.
        val two = listOf("m", "n")
        assertEquals(WakeSetup.Confirm.WAITING, WakeSetup.confirmation(true, two, mapOf("m" to false)))
        assertEquals(WakeSetup.Confirm.WORKS, WakeSetup.confirmation(true, two, mapOf("m" to false, "n" to true)))
        assertEquals(WakeSetup.Confirm.FAILS, WakeSetup.confirmation(true, two, mapOf("m" to false, "n" to false)))
        // Every contact: an older one may take it silently, so never FAILS.
        assertEquals(WakeSetup.Confirm.WAITING, WakeSetup.confirmation(true, null, mapOf("x" to false)))
        assertEquals(WakeSetup.Confirm.WORKS, WakeSetup.confirmation(true, null, mapOf("x" to true)))
    }

    /** Only when every chosen mailbox refused does the phone stay connected. */
    @Test
    fun thePhoneStaysConnectedOnlyWhenNothingCanWakeIt() {
        assertFalse(WakeSetup.nothingCanWake(null, mapOf("x" to false)))
        assertFalse(WakeSetup.nothingCanWake(emptyList(), emptyMap()))
        assertFalse(WakeSetup.nothingCanWake(listOf("m"), emptyMap()))
        assertTrue(WakeSetup.nothingCanWake(listOf("m"), mapOf("m" to false)))
        assertFalse(WakeSetup.nothingCanWake(listOf("m", "n"), mapOf("m" to false)))
    }

    /** What the person reads under "Who can wake this phone". */
    @Test
    fun theConfirmationTextTellsTheTruth() {
        val m = listOf("m")
        assertNull(WakeSetup.confirmationText(WakeSetup.Confirm.NONE, m, emptyMap()))
        val waiting = WakeSetup.confirmationText(WakeSetup.Confirm.WAITING, m, emptyMap())!!
        assertTrue(waiting.startsWith("Not confirmed yet"))
        assertTrue(WakeSetup.confirmationText(WakeSetup.Confirm.WAITING, null, emptyMap())!!
            .startsWith("Not confirmed yet"))
        val partly = WakeSetup.confirmationText(WakeSetup.Confirm.WAITING, listOf("m", "n"), mapOf("m" to false))!!
        assertTrue(partly.contains("1 of the 2 mailboxes refused"))
        val works = WakeSetup.confirmationText(WakeSetup.Confirm.WORKS, m, mapOf("m" to true))!!
        assertTrue(works.contains("took") && works.contains("wake-ups will work"))
        val fails = WakeSetup.confirmationText(WakeSetup.Confirm.FAILS, m, mapOf("m" to false))!!
        assertTrue(fails.startsWith("Wake-ups won't work"))
        assertTrue(fails.contains("--push-allow"))
        assertTrue(fails.contains("stays connected"))
        val some = WakeSetup.confirmationText(WakeSetup.Confirm.WORKS, null, mapOf("a" to true, "b" to true))!!
        assertTrue(some.contains("2 contacts took"))
    }

    @Test
    fun hintChoicesMapToAudiences() {
        assertEquals("nobody", WakeSetup.hintAudience(0))
        assertEquals("everyone", WakeSetup.hintAudience(1))
        assertEquals("chosen", WakeSetup.hintAudience(2))
        assertEquals("nobody", WakeSetup.hintAudience(7))
    }
}
