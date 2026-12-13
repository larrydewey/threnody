package org.threnody.app

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.security.SecureRandom
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Wi-Fi Direct link upgrades (Appendix L). A session already exists
 * (usually over Bluetooth); one side creates a group with an explicit name
 * and passphrase and sends them over that session, the other joins with
 * the same credentials and dials. No Wi-Fi Protected Setup prompt is
 * involved, and the dial pins the peer's fingerprint.
 */
@Suppress("MissingPermission")
object WifiDirect {
    private var manager: WifiP2pManager? = null
    private var channel: WifiP2pManager.Channel? = null
    private val rng = SecureRandom()
    private val main = Handler(Looper.getMainLooper())

    /**
     * The group we host or joined, while we have one: the peer it was for,
     * whether we host it, whether a session to that peer started after it
     * (the one over the group), whether that peer is connected, and since
     * when the group has carried nothing. Only touched on the main thread.
     */
    private class Group(val peer: String, val hosting: Boolean) {
        var used = false
        var connected = true
        var idleSince: Long? = null
    }
    private var group: Group? = null

    /** A group that carries no session for this long is removed. */
    private const val IDLE_MS = 10 * 60_000L
    private const val CHECK_MS = 60_000L

    private val check = object : Runnable {
        override fun run() {
            val g = group ?: return
            val (m, c) = manager to channel
            if (m == null || c == null) return
            fun idle(now: Boolean) {
                if (group !== g) return
                if (!now) g.idleSince = null
                else if (g.idleSince == null) g.idleSince = System.currentTimeMillis()
                val since = g.idleSince
                if (since != null && System.currentTimeMillis() - since >= IDLE_MS) {
                    remove("idle")
                    return
                }
                main.postDelayed(this, CHECK_MS)
            }
            if (!g.hosting) return idle(!g.connected)
            // A group we host with nobody in it carries nothing either.
            m.requestGroupInfo(c) { info -> idle(!g.connected || info == null || info.clientList.isEmpty()) }
        }
    }

    /** Starts watching a group made or joined for `peer`. */
    private fun track(peer: String, hosting: Boolean) {
        group = Group(peer, hosting)
        main.removeCallbacks(check)
        main.postDelayed(check, CHECK_MS)
    }

    /** Removes our group, if we have one, and stops watching it. */
    private fun remove(why: String) {
        group = null
        main.removeCallbacks(check)
        val (m, c) = manager to channel
        if (m == null || c == null) return
        m.removeGroup(c, listener("leave") { Threnody.say("* Wi-Fi Direct group closed ($why)") })
    }

    /** A session with `peer` started (the main identity's). */
    fun connected(peer: String) = main.post {
        val g = group ?: return@post
        if (g.peer != peer) return@post
        g.used = true
        g.connected = true
    }

    /**
     * `peer` disconnected (the main identity's): once a session ran over
     * the group, it has ended, and the group goes with it.
     */
    fun disconnected(peer: String) = main.post {
        val g = group ?: return@post
        if (g.peer != peer) return@post
        g.connected = false
        if (g.used) remove("session ended")
    }

    val permission: String =
        if (Build.VERSION.SDK_INT >= 33) Manifest.permission.NEARBY_WIFI_DEVICES
        else Manifest.permission.ACCESS_FINE_LOCATION

    fun permitted(ctx: Context) = ctx.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    @Synchronized
    private fun init(ctx: Context): Pair<WifiP2pManager, WifiP2pManager.Channel>? {
        val m = manager ?: ctx.getSystemService(WifiP2pManager::class.java) ?: return null
        val c = channel ?: m.initialize(ctx.applicationContext, Looper.getMainLooper(), null) ?: return null
        manager = m
        channel = c
        return m to c
    }

    private fun listener(what: String, ok: () -> Unit) = object : WifiP2pManager.ActionListener {
        override fun onSuccess() = ok()
        override fun onFailure(reason: Int) = Threnody.say("! Wi-Fi Direct $what failed (${reason(reason)})")
    }

    private fun reason(r: Int) = when (r) {
        WifiP2pManager.P2P_UNSUPPORTED -> "unsupported"
        WifiP2pManager.BUSY -> "busy"
        WifiP2pManager.ERROR -> "error"
        else -> "code $r"
    }

    /** Calls `done` with the group's connection info once it has formed (up to ~15 s). */
    private fun whenFormed(m: WifiP2pManager, c: WifiP2pManager.Channel, tries: Int = 30, done: (WifiP2pInfo) -> Unit) {
        m.requestConnectionInfo(c) { info ->
            when {
                info != null && info.groupFormed && info.groupOwnerAddress != null -> done(info)
                tries > 0 -> android.os.Handler(Looper.getMainLooper())
                    .postDelayed({ whenFormed(m, c, tries - 1, done) }, 500)
                else -> Threnody.say("! Wi-Fi Direct group never formed")
            }
        }
    }

    /** Creates a group and offers it to `peer`. */
    fun host(ctx: Context, node: ThrenodyNode, peer: String) {
        if (!permitted(ctx)) return Threnody.say("! Wi-Fi Direct needs the nearby-devices permission")
        val (m, c) = init(ctx) ?: return Threnody.say("! no Wi-Fi Direct on this device")
        // Made up as Android makes up its own groups' names, so the
        // network doesn't say it is Threnody's.
        val ssid = groupName(android.os.Build.MODEL, rng)
        val passphrase = token(20)
        val config = WifiP2pConfig.Builder()
            .setNetworkName(ssid)
            .setPassphrase(passphrase)
            .build()
        val port = Threnody.listenAddr.substringAfterLast(':')
        // A leftover group would make createGroup fail as busy.
        m.removeGroup(c, null)
        main.post { group = null }
        m.createGroup(c, config, listener("create group") {
            track(peer, hosting = true)
            whenFormed(m, c) { info ->
                val addr = "${info.groupOwnerAddress.hostAddress}:$port"
                Threnody.say("* Wi-Fi Direct group $ssid up at $addr; offering it to ${Threnody.short(peer)}")
                Thread {
                    try { node.offerWifiDirect(peer, ssid, passphrase, addr) }
                    catch (e: Exception) { Threnody.say("! Wi-Fi Direct offer: ${e.message}") }
                }.start()
            }
        })
    }

    /**
     * Joins a group `peer` offered and opens a session over it. An offer
     * that isn't a Wi-Fi Direct group's (see [wifiDirectOfferProblem]) is
     * ignored and logged: the peer chose these strings, and
     * WifiP2pConfig.Builder throws on ones it won't take.
     */
    fun join(ctx: Context, node: ThrenodyNode, peer: String, ssid: String, passphrase: String, addr: String) {
        wifiDirectOfferProblem(ssid, passphrase, addr)?.let {
            return Threnody.say("! ignored ${Threnody.short(peer)}'s Wi-Fi Direct offer: $it")
        }
        if (!permitted(ctx)) return Threnody.say("! Wi-Fi Direct needs the nearby-devices permission")
        val (m, c) = init(ctx) ?: return Threnody.say("! no Wi-Fi Direct on this device")
        val config = try {
            WifiP2pConfig.Builder()
                .setNetworkName(ssid)
                .setPassphrase(passphrase)
                .build()
        } catch (e: IllegalArgumentException) {
            return Threnody.say("! ignored ${Threnody.short(peer)}'s Wi-Fi Direct offer: ${e.message}")
        }
        Threnody.say("* joining ${Threnody.short(peer)}'s Wi-Fi Direct group $ssid…")
        m.connect(c, config, listener("join") {
            track(peer, hosting = false)
            whenFormed(m, c) {
                Thread {
                    try {
                        val compact = peer.replace("-", "")
                        node.connect("threnody://$compact@$addr")
                    } catch (e: Exception) {
                        Threnody.say("! Wi-Fi Direct connect: ${e.message}")
                    }
                }.start()
            }
        })
    }

    /** Leaves (or dissolves) our Wi-Fi Direct group. */
    fun leave(ctx: Context) {
        val (m, c) = init(ctx) ?: return
        main.post {
            group = null
            main.removeCallbacks(check)
        }
        m.removeGroup(c, listener("leave") { Threnody.say("* Wi-Fi Direct group closed") })
    }

    private fun token(n: Int): String {
        val alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
        return (1..n).map { alphabet[rng.nextInt(alphabet.length)] }.joinToString("")
    }
}

/** Android's alphabet for the two random characters of a group's name. */
private const val GROUP_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

/**
 * A Wi-Fi Direct group name as Android makes one up for its own groups:
 * "DIRECT-", two random letters or digits, then "-" and the device's name
 * (here its model), cut to the 32 bytes a network name holds.
 */
internal fun groupName(device: String, rng: java.util.Random): String {
    val prefix = "DIRECT-" + (1..2).map { GROUP_ALPHABET[rng.nextInt(GROUP_ALPHABET.length)] }.joinToString("")
    // Printable ASCII only, as a network name shows plainly everywhere.
    val name = device.filter { it in ' '..'~' }.trim()
    if (name.isEmpty()) return prefix
    return (prefix + "-" + name).take(32)
}

/**
 * Why a Wi-Fi Direct offer can't be joined, or null if it can: the
 * network name must be a Wi-Fi Direct group's ("DIRECT-" and two letters
 * or digits, at most 32 bytes, no control characters, as
 * WifiP2pConfig.Builder.setNetworkName and threnody_radio's check_offer
 * require), the passphrase 8 to 63 printable ASCII characters (WPA2), and
 * the address an IP literal and port. The node refuses other offers
 * before they get here; this keeps a bad one from reaching the framework,
 * which throws, whatever passes it on.
 */
fun wifiDirectOfferProblem(ssid: String, passphrase: String, addr: String): String? = when {
    ssid.toByteArray(Charsets.UTF_8).size > 32 || ssid.any { it.isISOControl() } -> "bad network name"
    !Regex("DIRECT-[A-Za-z0-9]{2}.*").matches(ssid) -> "the network name doesn't start with DIRECT-"
    passphrase.length !in 8..63 || passphrase.any { it !in ' '..'~' } -> "bad passphrase"
    !isIpAndPort(addr) -> "bad group address"
    else -> null
}

/** `1.2.3.4:5` or `[v6]:5`, with a port from 1 to 65535; never a host name. */
private fun isIpAndPort(addr: String): Boolean {
    val port = addr.substringAfterLast(':', "").toIntOrNull() ?: return false
    if (port !in 1..65535) return false
    val host = addr.substringBeforeLast(':')
    if (host.startsWith('[') && host.endsWith(']')) {
        val v6 = host.substring(1, host.length - 1)
        return v6.contains(':') && v6.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }
    val parts = host.split('.')
    return parts.size == 4 && parts.all { p -> p.length in 1..3 && p.all(Char::isDigit) && p.toInt() <= 255 }
}
