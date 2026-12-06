package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcTest {
    @Test
    fun saysToTapOnlyWhenTheInviteIsServed() {
        assertEquals(
            "Or let them tap: they choose Scan and hold their phone to the back of yours.",
            nfcTapHint(hce = true, armed = true, nfcOn = true, linkBytes = 200),
        )
        assertEquals(
            "Turn on NFC to let them add you by tapping.",
            nfcTapHint(hce = true, armed = true, nfcOn = false, linkBytes = 200),
        )
    }

    @Test
    fun saysWhyWhenItIsNot() {
        val long = nfcTapHint(hce = true, armed = false, nfcOn = true, linkBytes = MAX_TAP_LINK + 1)!!
        assertTrue(long, long.startsWith("This invite lists too many addresses"))
        // Not served, whether NFC is on or not: never "let them tap".
        for (on in listOf(true, false)) {
            val other = nfcTapHint(hce = true, armed = false, nfcOn = on, linkBytes = 200)!!
            assertTrue(other, other.startsWith("Tapping isn't working"))
        }
    }

    @Test
    fun saysNothingWithoutCardEmulation() {
        assertNull(nfcTapHint(hce = false, armed = false, nfcOn = true, linkBytes = 200))
    }
}
