package org.threnody.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiDirectTest {
    private fun problem(ssid: String = "DIRECT-th-abcd", pass: String = "abcdefgh2345", addr: String = "192.168.49.1:7450") =
        wifiDirectOfferProblem(ssid, pass, addr)

    @Test
    fun takesWhatAndroidOffers() {
        assertNull(problem())
        assertNull(problem(ssid = "DIRECT-xy"))
        assertNull(problem(addr = "[fe80::1]:7450"))
        assertNull(problem(pass = "x".repeat(63)))
    }

    @Test
    fun refusesNamesTheFrameworkWouldThrowOn() {
        assertEquals("the network name doesn't start with DIRECT-", problem(ssid = "HomeWifi"))
        assertEquals("the network name doesn't start with DIRECT-", problem(ssid = "direct-th-abcd"))
        // "DIRECT-" must be followed by two letters or digits.
        assertEquals("the network name doesn't start with DIRECT-", problem(ssid = "DIRECT-"))
        assertEquals("the network name doesn't start with DIRECT-", problem(ssid = "DIRECT--x"))
        assertEquals("bad network name", problem(ssid = "DIRECT-th-" + "a".repeat(23)))
        assertEquals("bad network name", problem(ssid = "DIRECT-th-éééééééééééé"))
        assertEquals("bad network name", problem(ssid = "DIRECT-th\n"))
        assertNull(problem(ssid = "DIRECT-th-" + "a".repeat(22)))
    }

    @Test
    fun refusesPassphrasesWpa2Refuses() {
        assertEquals("bad passphrase", problem(pass = "short12"))
        assertEquals("bad passphrase", problem(pass = "x".repeat(64)))
        assertEquals("bad passphrase", problem(pass = "abcdefgh\n"))
        assertEquals("bad passphrase", problem(pass = "abcdefghé"))
    }

    @Test
    fun refusesAddressesThatArentIpAndPort() {
        for (a in listOf("192.168.49.1", "evil.example:7450", "192.168.49.1:0", "192.168.49.1:70000",
            "192.168.49.256:7450", "1.2.3:7450", "[zz::1]:7450", "@192.168.49.1:7450", "")) {
            assertEquals(a, "bad group address", problem(addr = a))
        }
    }

    @Test
    fun groupNamesLookLikeAndroidsOwn() {
        val rng = java.util.Random(7)
        repeat(50) {
            val name = groupName("Pixel 8a", rng)
            assertTrue(name, Regex("DIRECT-[A-Za-z0-9]{2}-Pixel 8a").matches(name))
            assertNull(problem(ssid = name))
        }
        assertTrue(groupName("A very long model name for a phone", rng).length <= 32)
        assertTrue(Regex("DIRECT-[A-Za-z0-9]{2}").matches(groupName("\u0000", rng)))
        assertNull(problem(ssid = groupName("Ünïcode Phone", rng)))
    }
}
