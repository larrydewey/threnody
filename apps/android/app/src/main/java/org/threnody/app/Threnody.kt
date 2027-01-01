package org.threnody.app

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import uniffi.threnody_ffi.Clip
import uniffi.threnody_ffi.ContactInfo
import uniffi.threnody_ffi.FileOptions
import uniffi.threnody_ffi.HistoryEntry
import uniffi.threnody_ffi.NodeEvent
import uniffi.threnody_ffi.PersonaRecord
import uniffi.threnody_ffi.ThrenodyNode
import uniffi.threnody_ffi.TransferState

/**
 * The app's started screens, and whether the main identity counts as in
 * the foreground (its contacts are then looked for more often). Only the
 * main identity's screens bring it to the foreground, so an anonymous
 * identity's chat opened from a notification doesn't; and it leaves the
 * foreground only when the whole app does, so moving between the chat
 * list and an anonymous identity's chat changes nothing it shows.
 * Activities overlap (the next starts before the last stops), hence one
 * count of all and one of the main identity's, changed together.
 */
internal class Screens {
    /** What a change means: the main identity's new foreground, if it changed, and whether the app just went to the background. */
    data class Change(val foreground: Boolean?, val background: Boolean)

    /** Read from any thread (the service, pushes); written under the lock. */
    @Volatile var visible = 0
        private set
    private var main = 0
    private var foreground = false

    @Synchronized
    fun started(persona: Boolean): Change {
        visible++
        if (!persona) main++
        return settle(wasVisible = visible > 1)
    }

    @Synchronized
    fun stopped(persona: Boolean): Change {
        visible = maxOf(0, visible - 1)
        if (!persona) main = maxOf(0, main - 1)
        return settle(wasVisible = true)
    }

    private fun settle(wasVisible: Boolean): Change {
        val fg = main > 0 || (foreground && visible > 0)
        val changed = if (fg != foreground) fg else null
        foreground = fg
        return Change(changed, wasVisible && visible == 0)
    }
}

/**
 * Whether the main identity's cover rate follows the screen (Appendix M):
 * not while an anonymous identity exists, and when the last one goes with
 * the screen off (burned, or expired overnight), not until the screen next
 * comes on. Otherwise the main identity's rate would drop at the very
 * moment a persona's traffic stops, tying the two together.
 */
internal class ScreenFollow {
    private var any = false
    private var held = false

    /** Anonymous identities exist now (or not), with the screen off (or not). */
    @Synchronized
    fun personas(exist: Boolean, screenOff: Boolean) {
        if (any && !exist && screenOff) held = true
        if (exist) held = false
        any = exist
    }

    /** The screen went off or on. */
    @Synchronized
    fun screen(off: Boolean) {
        if (!off) held = false
    }

    /** Whether the main identity's rate follows the screen now. */
    @get:Synchronized
    val follows: Boolean get() = !any && !held
}

/**
 * The node lives for the whole process, not an Activity: rotating the
 * screen or backgrounding the app must not drop sessions. [ThrenodyService]
 * keeps the process alive; this object owns the node, the event pump, the
 * diagnostic log and the Bluetooth listener, and fans events out to
 * whichever screens are open.
 */
object Threnody {
    @Volatile private var instance: ThrenodyNode? = null

    /** The main node, if it has started. */
    fun running(): ThrenodyNode? = instance
    var listenAddr: String = ""
        private set
    /**
     * The diagnostic log's lines, oldest first, at most [MAX_LOG_CHARS]
     * characters in all: the oldest lines go once it is over.
     */
    private val log = ArrayDeque<String>()
    /** Characters in [log], one newline per line included. */
    private var logChars = 0
    private const val MAX_LOG_CHARS = 256 * 1024
    /** The diagnostics screen's log view, or null while it isn't open. */
    @Volatile private var logListener: ((String) -> Unit)? = null
    private val listeners = CopyOnWriteArrayList<(NodeEvent) -> Unit>()
    /**
     * The conversation on screen, if any: the devices of a contact, or a
     * group id. Its messages don't notify.
     */
    @Volatile var visibleChat: Set<String> = emptySet()

    /**
     * Whether the chat with `id` (a device, account or group) is on screen
     * and can be seen: its notification would say nothing new. Not behind
     * the app lock's screen, where a chat can stay started (an activity
     * opened while locked, or beside the lock in split screen) though
     * nobody sees it.
     */
    private fun onScreen(ctx: Context, id: String) = visible > 0 && id in visibleChat && !AppLock.covered(ctx)
    /** Started screens, and what the main identity is told of them (see [Screens]). */
    private val screens = Screens()
    /** Number of started Activities; zero means the app is in the background. */
    val visible: Int get() = screens.visible

    /** A screen started: an anonymous identity's chat ([persona]) or any other. */
    fun started(persona: Boolean) = screensChanged(screens.started(persona))

    /** A screen stopped (as it was started). */
    fun stopped(persona: Boolean) = screensChanged(screens.stopped(persona))

    private fun screensChanged(c: Screens.Change) {
        // Contacts are looked for more often while the main identity's screens are open.
        c.foreground?.let { instance?.setForeground(it) }
        // Woken by pushes: sleep once the app has been gone a while.
        if (c.background) app?.let(Push::backgrounded)
    }

    /** The application context, once the node has started. */
    @Volatile private var app: Context? = null

    @Synchronized
    fun start(ctx: Context): ThrenodyNode = instance ?: open(ctx).also {
        app = ctx.applicationContext
        debuggable = ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
        if (debuggable) debugHooks(ctx.applicationContext, it)
        // Settings before listening: listening starts internet
        // reachability, which mustn't join the DHT, even briefly, when off.
        applyPrivacyTo(ctx, it, null)
        // Files too large for one message, sent and downloaded in pieces;
        // before listening, so every session says this device takes them.
        // Only the main identity: it seals what it downloads.
        it.setLargeFileStore(AndroidLargeFiles(ctx.applicationContext))
        listenAddr = it.listen("0.0.0.0:7450")
        instance = it
        // Only the main identity: personas are never linked to other devices.
        it.setFileStore(AndroidFiles(ctx.applicationContext))
        say("listening on $listenAddr")
        pump(ctx.applicationContext, it, null)
        if (Bluetooth.canListen(ctx) && Bluetooth.wanted(ctx)) Bluetooth.start(ctx.applicationContext, it)
        openPersonas(ctx.applicationContext, it)
        applyPrivacy(ctx)
        // Settings applied: scheduled messages may go out now.
        it.startScheduledSending()
        for (n in personaNodes.values) n.startScheduledSending()
        Push.apply(ctx.applicationContext, it)
        Threading.background { Scheduled.arm(ctx.applicationContext) }
        Tunnels.resume(ctx.applicationContext, it)
        Handles.resume(ctx.applicationContext, it)
        redialOnNetwork(ctx.applicationContext, it)
        keepStandby(ctx.applicationContext, it)
        watchScreen(ctx.applicationContext)
        nameThisDevice(it)
        sweepMedia(ctx.applicationContext, it)
    }

    /** Anonymous identities' nodes, by persona id; each runs alongside the main one. */
    private val personaNodes = java.util.concurrent.ConcurrentHashMap<String, ThrenodyNode>()
    /** Their labels (the user's own, never sent), by persona id. */
    @Volatile var personaLabels: Map<String, String> = emptyMap()
        private set

    /** The node for a conversation: the main identity's, or a persona's. */
    fun node(ctx: Context, persona: String?): ThrenodyNode {
        val main = start(ctx)
        return if (persona == null) main else personaNodes[persona]
            ?: throw IllegalStateException("that anonymous identity no longer exists")
    }

    fun personaNode(id: String): ThrenodyNode? = personaNodes[id]
    fun personaIds(): List<String> = personaNodes.keys().toList()

    /** Burns expired personas, then starts the rest. */
    private fun openPersonas(ctx: Context, main: ThrenodyNode) {
        try {
            for (id in main.burnExpiredPersonas()) forgetPersona(ctx, id)
            for (rec in main.personas()) openPersona(ctx, rec)
        } catch (e: Exception) {
            say("! anonymous identities: ${e.message}")
        }
        refreshLabels(main)
    }

    /** See [ScreenFollow]. */
    private val screenFollow = ScreenFollow()

    private fun refreshLabels(main: ThrenodyNode) {
        val following = screenFollow.follows
        personaLabels = try { main.personas().associate { it.id to it.label } } catch (_: Exception) { emptyMap() }
        // The first anonymous identity stops the main identity following
        // the screen; the last one gone lets it again, at once with the
        // screen on, else from the next time it comes on (watchScreen).
        screenFollow.personas(hasPersonas(), Privacy.screenOff)
        if (following != screenFollow.follows) app?.let { ctx ->
            try {
                main.setCoverTraffic(coverMs(ctx, null))
            } catch (e: Exception) {
                say("! cover traffic: ${e.message}")
            }
        }
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("personas", Context.MODE_PRIVATE)

    /**
     * Opens a persona's node: sealed with the same Keystore key. It doesn't
     * listen: on this phone's addresses anyone who reached them could learn
     * its fingerprint and tie it to the main identity (Appendix M), so it
     * is met at its meeting point, over a link it opens itself. No
     * Bluetooth or discovery either: those would show nearby devices who
     * it is.
     */
    @Synchronized
    private fun openPersona(ctx: Context, rec: PersonaRecord): ThrenodyNode {
        personaNodes[rec.id]?.let { return it }
        val n = ThrenodyNode.open(rec.home, KeyVault.passphrase(ctx, rec.home), null)
        applyPrivacyTo(ctx, n, rec.id)
        // Settings applied: its scheduled messages may go out now.
        n.startScheduledSending()
        // The port older versions listened on.
        prefs(ctx).edit().remove("port_${rec.id}").apply()
        personaNodes[rec.id] = n
        pump(ctx, n, rec.id)
        say("anonymous identity ${rec.id.take(6)} started")
        // The same directories as the main identity, through links of its own.
        Thread {
            try { DirectoryUi.followMain(ctx, n) } catch (e: Exception) { say("! followMain: ${e.message}") }
        }.apply { isDaemon = true }.start()
        return n
    }

    /** Makes and starts a new anonymous identity. */
    fun createPersona(ctx: Context, label: String, expiresMs: Long?): PersonaRecord {
        val main = start(ctx)
        val rec = main.createPersona(label, expiresMs?.toULong(), KeyVault.secret(ctx))
        say("* new anonymous identity ${rec.id.take(6)}" + (rec.expiresMs?.let { ", burns at $it" } ?: ", kept until burned"))
        openPersona(ctx.applicationContext, rec)
        refreshLabels(main)
        return rec
    }

    /** Burns an anonymous identity: its node, keys, history and files. */
    fun burnPersona(ctx: Context, id: String) {
        val main = start(ctx)
        personaNodes.remove(id)?.shutdown()
        coverSwitch.remove(id)?.cancel(false)
        coverMetered.remove(id)
        coverOnSwitch.remove(id)?.cancel(false)
        coverOn.remove(id)
        main.burnPersona(id)
        forgetPersona(ctx, id)
        refreshLabels(main)
        // Its scheduled messages went with it.
        Threading.background { Scheduled.arm(ctx.applicationContext) }
    }

    fun renamePersona(ctx: Context, id: String, label: String) {
        val main = start(ctx)
        main.renamePersona(id, label)
        refreshLabels(main)
    }

    private fun forgetPersona(ctx: Context, id: String) {
        Media.dir(ctx, id).deleteRecursively()
        prefs(ctx).edit().remove("port_$id").apply()
        say("* burned anonymous identity ${id.take(6)}")
    }

    /**
     * Deletes decrypted copies a previous run left and seals files kept
     * before media was sealed; then removes kept photos whose messages
     * were deleted or disappeared: at start, then every five minutes.
     */
    private fun sweepMedia(ctx: Context, node: ThrenodyNode) = Threading.background {
        Media.wipePlain(ctx)
        Media.sealAll(ctx)
        sweepPeriodically(ctx, node)
    }

    private fun sweepPeriodically(ctx: Context, node: ThrenodyNode) {
        Threading.schedulePeriodic(0, 5, TimeUnit.MINUTES) {
            Media.sweep(ctx, node)
            for ((id, n) in personaNodes) Media.sweep(ctx, n, id)
            // Expired personas burn while the app runs, too.
            try {
                val due = node.personas().filter { p -> p.expiresMs?.let { it.toLong() <= System.currentTimeMillis() } == true }
                for (p in due) burnPersona(ctx, p.id)
            } catch (e: Exception) {
                say("! persona expiry check: ${e.message}")
            }
        }
    }

    /** Applies the privacy settings (all on unless turned off) to the node. */
    fun applyPrivacy(ctx: Context) {
        instance?.let {
            applyPrivacyTo(ctx, it, null)
            applyAnchor(ctx, it)
        }
        for ((id, n) in personaNodes) applyPrivacyTo(ctx, n, id)
    }

    /** The main identity's key in [coverMetered] and [coverSwitch]. */
    private const val MAIN_ID = ""

    /**
     * Each identity's network meteredness, as its cover rate follows it
     * (by persona id, [MAIN_ID] for the main identity); absent, it follows
     * [Privacy.metered]. A change reaches each identity after a delay of
     * its own ([checkMetered]).
     */
    private val coverMetered = java.util.concurrent.ConcurrentHashMap<String, Boolean>()
    /** Each identity's pending cover-rate switch after a metered change. */
    private val coverSwitch = java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.ScheduledFuture<*>>()
    private val coverRng = java.security.SecureRandom()
    /**
     * Each anonymous identity's cover traffic on or off, while a change of
     * the setting hasn't reached it yet (absent: [Privacy.coverTraffic]).
     * The main identity follows the setting at once; each anonymous one a
     * random 1 to 10 minutes later, so their traffic doesn't change at the
     * same moment ([coverToggled]).
     */
    private val coverOn = java.util.concurrent.ConcurrentHashMap<String, Boolean>()
    /** Each anonymous identity's pending switch after the setting changed. */
    private val coverOnSwitch = java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.ScheduledFuture<*>>()

    /** The user turned cover traffic on or off (see [coverOn]). */
    fun coverToggled(ctx: Context, on: Boolean) {
        for (id in personaNodes.keys) {
            coverOn.putIfAbsent(id, !on)
            val delayS = 60L + coverRng.nextInt(9 * 60 + 1)
            coverOnSwitch.remove(id)?.cancel(false)
            coverOnSwitch[id] = Threading.scheduleOnce(delayS, TimeUnit.SECONDS) {
                // Turned back meanwhile: that change has its own switch.
                if (Privacy.coverTraffic(ctx) != on) return@scheduleOnce
                coverOn.remove(id)
                try {
                    personaNodes[id]?.setCoverTraffic(coverMs(ctx, id))
                } catch (e: Exception) {
                    say("! cover traffic: ${e.message}")
                }
            }
        }
        applyPrivacy(ctx)
    }

    /**
     * The cover interval for the main identity (`persona` null) or an
     * anonymous one. Only the main identity's follows the screen and calls,
     * and only while no anonymous identity exists: their rates would change
     * together when the screen goes off and on, and an observer of both
     * could tie them to one phone. So with one, the main identity keeps the
     * screen-on rate, at some cost in battery.
     */
    private fun coverMs(ctx: Context, persona: String?): UInt? =
        Privacy.coverMs(ctx, coverMetered[persona ?: MAIN_ID] ?: Privacy.metered,
            followScreen = persona == null && !hasPersonas() && screenFollow.follows,
            on = persona?.let { coverOn[it] } ?: Privacy.coverTraffic(ctx))

    /** Whether any anonymous identity exists (running or not). */
    fun hasPersonas(): Boolean = personaLabels.isNotEmpty() || personaNodes.isNotEmpty()

    /**
     * Moves one identity (by persona id, or [MAIN_ID]) to the cover rate
     * for [metered] after a random 1 to 10 minutes, replacing any switch
     * still pending for it.
     */
    private fun switchCoverLater(ctx: Context, id: String, metered: Boolean) {
        val delayS = 60L + coverRng.nextInt(9 * 60 + 1)
        coverSwitch.remove(id)?.cancel(false)
        coverSwitch[id] = Threading.scheduleOnce(delayS, TimeUnit.SECONDS) {
            // A later change has its own switch.
            if (Privacy.metered != metered) return@scheduleOnce
            coverMetered[id] = metered
            val persona = id.takeIf { it != MAIN_ID }
            val node = if (persona == null) instance else personaNodes[persona]
            try {
                node?.setCoverTraffic(coverMs(ctx, persona))
            } catch (e: Exception) {
                say("! cover traffic: ${e.message}")
            }
        }
    }

    /** The always-on relay, on the main identity only: a persona's address stays its own. */
    private fun applyAnchor(ctx: Context, node: ThrenodyNode) {
        val fp = Privacy.alwaysOnRelay(ctx)
        try {
            node.setAnchor(fp)
        } catch (e: Exception) {
            // No longer a mutually approved contact: nothing to keep a session with.
            say("! always-on relay: ${e.message}")
            node.setAnchor(null)
        }
    }

    private fun applyPrivacyTo(ctx: Context, node: ThrenodyNode, persona: String?) {
        node.setCoverTraffic(coverMs(ctx, persona))
        node.setPaceMessages(Privacy.paceMessages(ctx))
        node.setOnionFirst(Privacy.onionFirst(ctx))
        node.setDefaultDisappearing(Privacy.defaultTimer(ctx))
        node.setStripMetadata(Privacy.stripMetadata(ctx))
        node.setKeepSentSecrets(Privacy.keepSentSecrets(ctx))
        // Never on metered networks; re-applied when that changes.
        node.setAutoFetchFiles(Privacy.autoFetchFiles(ctx) && !Privacy.metered)
        // Kept by the node too, so it holds before this runs after a
        // restart; off drops reads still waiting for their sender.
        node.setSendReadReceipts(Privacy.sendReadReceipts(ctx))
        node.setReachInternet(Privacy.reachInternet(ctx))
        node.setUseVolunteers(Privacy.useVolunteers(ctx))
        node.setMeetingPoint(Privacy.meetingPoint(ctx))
    }

    /** What a notification or the chat list says for a file. */
    fun fileLabel(name: String, sensitive: Boolean, caption: String, clip: Clip? = null): String = when {
        clip != null -> {
            val (icon, what) = if (clip.video) "🎥" to "Video message" else "🎤" to "Voice message"
            when {
                sensitive -> "$icon Sensitive ${what.lowercase()}"
                clip.durationMs == 0u -> "$icon $what"
                else -> "$icon $what (${Clips.clock(clip.durationMs.toLong())})"
            }
        }
        sensitive && Media.isImage(name) -> "📷 Sensitive photo"
        sensitive -> "📎 Sensitive file"
        Media.isImage(name) -> "📷 " + caption.ifBlank { "Photo" }
        else -> "📎 " + caption.ifBlank { name }
    }

    /**
     * Keeps a received file: images, voice or video messages, and files
     * that are sensitive or disappear ([privately]) privately, where the
     * sweep removes them with their message; others in Downloads, where any
     * app can read them and they outlive the message. A persona keeps
     * everything privately, so burning it leaves nothing.
     */
    private fun keep(ctx: Context, name: String, data: ByteArray, persona: String?, privately: Boolean): String? =
        if (persona != null || privately || Media.isImage(name)) Media.savePrivate(ctx, name, data, persona)
        else saveDownload(ctx, name, data)?.toString()

    /** Whether a chat's messages disappear; if it can't be told, they are taken to. */
    private fun disappears(timer: () -> UInt?): Boolean = try {
        timer() != null
    } catch (_: Exception) {
        true
    }

    /**
     * New identities are called "device"; give this one the phone's model
     * name (its siblings and contacts see it). A name the user chose stays.
     */
    private fun nameThisDevice(node: ThrenodyNode) {
        val me = node.devices().firstOrNull { it.thisDevice } ?: return
        if (me.name != "device") return
        val model = listOf(android.os.Build.MANUFACTURER, android.os.Build.MODEL)
            .let { (maker, model) -> if (model.startsWith(maker, ignoreCase = true)) model else "$maker $model" }
            .replaceFirstChar { it.uppercase() }
        try {
            node.renameDevice(me.fingerprint, model)
            say("* named this device \"$model\"")
        } catch (e: Exception) {
            say("! naming this device: ${e.message}")
        }
    }

    private val redialer: java.util.concurrent.ScheduledExecutorService = Threading.scheduled
    /** Seconds between redial attempts; the last repeats. */
    private val redialDelays = longArrayOf(3, 10, 30, 60, 120, 300)
    /**
     * After those, with the screen off: a contact that is away for long
     * must not cost a round of dialing every 5 minutes all night (it dials
     * us when it is back, and its address record is still polled).
     */
    private val redialDelaysDark = longArrayOf(900, 1800)
    @Volatile private var redialing = false
    /** The number of the next attempt, while [redialing]. */
    private var redialAttempt = 0
    /** Counts the attempts scheduled: only the latest one runs and goes on. */
    private var redialRun = 0

    private fun redialDelay(n: Int): Long = when {
        n < redialDelays.size -> redialDelays[n]
        !Privacy.screenOff -> redialDelays.last()
        else -> redialDelaysDark[minOf(n - redialDelays.size, redialDelaysDark.size - 1)]
    }

    /**
     * After an approved contact's session ends, redials with backoff until
     * every approved contact is connected again. A session can end without
     * any network change (a Wi-Fi Direct group closing, a peer restarting),
     * so the network callback alone isn't enough.
     */
    @Synchronized
    private fun redialSoon(node: ThrenodyNode) {
        if (redialing) return
        redialing = true
        redialAfter(node, 0)
    }

    @Synchronized
    private fun redialAfter(node: ThrenodyNode, n: Int) {
        redialAttempt = n
        val run = ++redialRun
        redialer.schedule({
            if (!isLatestRedial(run)) return@schedule
            val missing = node.contacts().any { it.mutuallyApproved && !it.connected }
            if (missing) {
                say("* redialing approved contacts")
                node.reconnect()
            }
            redialed(node, n, run, missing)
        }, redialDelay(n), TimeUnit.SECONDS)
    }

    @Synchronized
    private fun isLatestRedial(run: Int) = run == redialRun

    /** Attempt [n] is done: the next one, or the end if nobody was [missing]. */
    @Synchronized
    private fun redialed(node: ThrenodyNode, n: Int, run: Int, missing: Boolean) {
        if (run != redialRun) return
        if (missing) redialAfter(node, n + 1) else redialing = false
    }

    /** The screen came on: an attempt put off for longer ([redialDelaysDark]) goes soon. */
    @Synchronized
    private fun redialScreenOn() {
        val node = instance ?: return
        if (!redialing || redialAttempt < redialDelays.size) return
        redialAfter(node, 0)
    }

    /** The default network is Wi-Fi (else mobile data, or none). */
    @Volatile private var onWifi = false
    /** The Wi-Fi signal is weak enough that losing it soon is likely. */
    @Volatile private var wifiWeak = false
    /** After a network change, anonymous identities reconnect this long after the main one, plus up to the spread. */
    private const val PERSONA_REDIAL_MIN_MS = 3_000
    private const val PERSONA_REDIAL_SPREAD_MS = 27_000
    /** Below this Wi-Fi signal (dBm), the standby path is kept warm. */
    private const val WEAK_WIFI_DBM = -72

    /**
     * Keeps holes open through mobile data while on Wi-Fi, so losing Wi-Fi
     * costs a fraction of a second, but only while it matters (the radio
     * time costs battery), and only on signals that don't depend on what
     * the user does: the Wi-Fi signal is weakening, a call runs on the main
     * identity, or the standby is on Wi-Fi itself. Opening the app or
     * writing to someone changes nothing here, so nothing a contact sees
     * follows them. Without a warm hole, a quiet Wi-Fi drop takes about
     * 8–9 s to repair (Appendix N).
     */
    fun updateStandby() {
        val n = instance ?: return
        // A standby on Wi-Fi (just joined, not default yet) costs nothing
        // to keep warm; one on mobile data costs radio time.
        val standbyWifi = standbyNet?.let { nets[it] } == true
        // Only the main identity's calls count: a persona's must not
        // change what the main identity does.
        val mainCall = Calls.current.let { it != null && it.persona == null }
        val warm = forceWarm ?: (standbyWifi || (onWifi && (wifiWeak || mainCall)))
        n.setStandbyWarm(warm)
    }

    /**
     * The physical network our traffic leaves on, as last acted on. Under a
     * VPN (ours, for tunnels, or another app's) this isn't the default
     * network Android reports, which stays the VPN while Wi-Fi and mobile
     * data come and go beneath it.
     */
    @Volatile private var defaultNet: Network? = null
    /** The default network as Android reports it (a VPN, possibly). */
    @Volatile private var systemDefault: Network? = null
    /** The network the standby socket is bound to, if any. */
    @Volatile private var standbyNet: Network? = null
    /** Wi-Fi and mobile networks that are up: true for Wi-Fi. */
    private val nets = java.util.concurrent.ConcurrentHashMap<Network, Boolean>()

    /**
     * Keeps a socket bound to whichever network is up but isn't the
     * default: mobile data while on Wi-Fi (for when Wi-Fi goes), or a Wi-Fi
     * that just connected while on mobile data (Android switches to it a
     * moment later; the path is ready by then). `network_changed` dials
     * through it the moment it becomes the default.
     */
    private fun keepStandby(ctx: Context, node: ThrenodyNode) {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return
        for ((transport, wifi) in listOf(
            NetworkCapabilities.TRANSPORT_CELLULAR to false,
            NetworkCapabilities.TRANSPORT_WIFI to true,
        )) {
            val req = android.net.NetworkRequest.Builder()
                .addTransportType(transport)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.requestNetwork(req, object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    nets[network] = wifi
                    onNetwork(ctx, cm, node)
                }

                override fun onLost(network: Network) {
                    nets.remove(network)
                    onNetwork(ctx, cm, node)
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (wifi) {
                        // Read here, not from the default network: under a
                        // VPN that reports no signal.
                        val weak = caps.signalStrength != NetworkCapabilities.SIGNAL_STRENGTH_UNSPECIFIED &&
                            caps.signalStrength < WEAK_WIFI_DBM
                        if (weak != wifiWeak) {
                            wifiWeak = weak
                            updateStandby()
                        }
                    }
                    // Validation decides which one a VPN runs over.
                    onNetwork(ctx, cm, node)
                }
            })
        }
        Threading.schedulePeriodic(1, 1, TimeUnit.MINUTES) { updateStandby() }
    }

    /**
     * The address to put in an invite (`host:port`, IPv6 in brackets): this
     * phone's IPv4 address on the physical network, else its global IPv6
     * one (IPv6-only mobile networks), else "". The node adds the rest of
     * its addresses and the key that finds it on mobile data.
     */
    fun inviteAddr(ctx: Context, port: String): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return ""
        val net = defaultNet ?: cm.activeNetwork ?: return ""
        val addrs = cm.getLinkProperties(net)?.linkAddresses.orEmpty().map { it.address }
        // 192.0.0.0/29 is 464XLAT's own address: nobody else can reach it.
        val v4 = addrs.filterIsInstance<java.net.Inet4Address>()
            .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress && !it.hostAddress.orEmpty().startsWith("192.0.0.") }
        if (v4 != null) return "${v4.hostAddress}:$port"
        val v6 = addrs.filterIsInstance<java.net.Inet6Address>()
            .firstOrNull { !it.isLinkLocalAddress && !it.isSiteLocalAddress && !it.isLoopbackAddress && !it.isAnyLocalAddress }
            ?.hostAddress?.substringBefore('%')
        return v6?.let { "[$it]:$port" } ?: ""
    }

    /**
     * The physical network traffic leaves on: the default network, or under
     * a VPN the one Android would pick, a validated Wi-Fi before mobile data.
     */
    private fun physicalDefault(cm: ConnectivityManager): Network? {
        val d = systemDefault ?: return null
        val caps = cm.getNetworkCapabilities(d)
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) return d
        fun validated(n: Network) =
            cm.getNetworkCapabilities(n)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val up = nets.entries.sortedByDescending { it.value }.map { it.key }
        return up.firstOrNull(::validated) ?: up.firstOrNull()
    }

    /**
     * Acts on a change of physical network: tells the node first (it dials
     * through the standby path if that is where we are now), moves the
     * standby to the other network, and redials.
     */
    @Synchronized
    private fun onNetwork(ctx: Context, cm: ConnectivityManager, node: ThrenodyNode) {
        val network = physicalDefault(cm)
        network?.let { cm.getNetworkCapabilities(it) }?.let { checkMetered(ctx, it) }
        if (network == defaultNet) {
            // The standby may have a network to go to now.
            chooseStandby(cm, node)
            return
        }
        defaultNet = network
        if (network == null) {
            chooseStandby(cm, node)
            say("* no network")
            return
        }
        val caps = cm.getNetworkCapabilities(network)
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        onWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        // First, before anything else: this side knows it moved, and may
        // already have a path open on the new network.
        node.networkChanged(network == standbyNet, cellular)
        // The standby moves to the other network, if one is up.
        chooseStandby(cm, node)
        say("* network available (${if (cellular) "mobile data" else if (onWifi) "Wi-Fi" else "other"}); reconnecting")
        node.reconnect()
        // Anonymous identities each a random few seconds later, apart:
        // all reconnecting the moment the phone changes network would tie
        // them to it, and to each other.
        for (n in personaNodes.values) {
            val delayMs = PERSONA_REDIAL_MIN_MS + coverRng.nextInt(PERSONA_REDIAL_SPREAD_MS + 1)
            Threading.scheduleOnce(delayMs.toLong(), TimeUnit.MILLISECONDS) {
                try { n.reconnect() } catch (e: Exception) { say("! reconnect: ${e.message}") }
            }
        }
        updateStandby()
    }

    /** Binds the standby socket to a network that is up and not the default. */
    @Synchronized
    private fun chooseStandby(cm: ConnectivityManager, node: ThrenodyNode) {
        // Until the default is known, any network may turn out to be it.
        val want = defaultNet?.let { d -> nets.keys.firstOrNull { it != d } }
        if (want == standbyNet) return
        standbyNet = want
        if (want == null) {
            node.standbyLost()
            say("* no standby path")
            updateStandby()
            return
        }
        try {
            val fd = node.standbySocket()
            android.os.ParcelFileDescriptor.fromFd(fd).use { want.bindSocket(it.fileDescriptor) }
            val v6 = cm.getLinkProperties(want)?.linkAddresses.orEmpty()
                .map { it.address }
                .filterIsInstance<java.net.Inet6Address>()
                .filter { !it.isLinkLocalAddress && !it.isSiteLocalAddress && !it.isLoopbackAddress }
                .mapNotNull { it.hostAddress?.substringBefore('%') }
            node.standbyBound(v6)
            say("* standby path on ${if (nets[want] == true) "Wi-Fi" else "mobile data"} ready")
        } catch (e: Exception) {
            standbyNet = null
            say("! standby path: ${e.message}")
        }
        updateStandby()
    }

    /**
     * Redials approved contacts whenever the network changes, including
     * right away if one is up.
     */
    private fun redialOnNetwork(ctx: Context, node: ThrenodyNode) {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return
        cm.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                systemDefault = network
                onNetwork(ctx, cm, node)
            }

            override fun onLost(network: Network) {
                if (systemDefault == network) systemDefault = null
                onNetwork(ctx, cm, node)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                onNetwork(ctx, cm, node)
            }
        })
    }

    /** Whether the network's meteredness has been read since the start. */
    @Volatile private var meteredKnown = false

    /**
     * Cover traffic stays on; on metered data it runs slower. Read from the
     * physical network: a VPN never says it is unmetered.
     */
    private fun checkMetered(ctx: Context, caps: NetworkCapabilities) {
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        // The first reading applies at once, to every identity.
        val first = !meteredKnown
        meteredKnown = true
        if (metered == Privacy.metered) return
        // Later ones reach each identity's cover rate after a delay of its
        // own, so identities don't change rate together; until
        // then each keeps the rate it has.
        val ids = listOf(MAIN_ID) + personaNodes.keys
        if (!first) for (id in ids) coverMetered.putIfAbsent(id, Privacy.metered)
        Privacy.metered = metered
        applyPrivacy(ctx)
        if (!first) for (id in ids) switchCoverLater(ctx, id, metered)
        say("* ${if (metered) "metered" else "unmetered"} network: cover traffic every " +
            "${Privacy.coverMs(ctx) ?: "—"} ms" + if (first) "" else " within 10 minutes")
    }

    /**
     * Follows the screen: with it off, cover traffic slows (if allowed,
     * see [Privacy.slowCoverScreenOff]) and Bluetooth scans in low power,
     * so the phone can sleep between beats.
     */
    private fun watchScreen(ctx: Context) {
        val pm = ctx.getSystemService(android.os.PowerManager::class.java)
        fun apply(off: Boolean) {
            if (off == Privacy.screenOff) return
            Privacy.screenOff = off
            // The last anonymous identity gone while the screen was off:
            // the main identity follows the screen again from now.
            screenFollow.screen(off)
            applyPrivacy(ctx)
            Bluetooth.screen(off)
            if (!off) redialScreenOn()
            say("* screen ${if (off) "off" else "on"}: cover traffic every ${coverMs(ctx, null) ?: "—"} ms")
        }
        apply(pm?.isInteractive == false)
        val filter = android.content.IntentFilter().apply {
            addAction(android.content.Intent.ACTION_SCREEN_ON)
            addAction(android.content.Intent.ACTION_SCREEN_OFF)
        }
        ctx.registerReceiver(object : android.content.BroadcastReceiver() {
            override fun onReceive(c: Context, i: android.content.Intent) {
                apply(i.action == android.content.Intent.ACTION_SCREEN_OFF)
            }
        }, filter)
    }

    /** Where the main identity's node keeps its files. */
    fun home(ctx: Context): String = ctx.filesDir.resolve("threnody").path

    /** Opens the node, its identity sealed under the Android Keystore. */
    private fun open(ctx: Context): ThrenodyNode {
        Calls.prepare(ctx)
        val home = home(ctx)
        // A restore staged from a backup (BackupUi) finishes before the node opens.
        if (uniffi.threnody_ffi.applyStagedRestore(home)) {
            // Its anonymous identities are gone, and their photos with them.
            prefs(ctx).edit().clear().apply()
            ctx.filesDir.listFiles { f -> f.name.startsWith("media-p-") }?.forEach { it.deleteRecursively() }
            say("* restored from a backup")
        }
        // A new identity gets a new Keystore secret, so nothing sealed under
        // an earlier one (an erase that died part way) can be opened. After
        // the staged restore: that identity is sealed under the current one.
        if (!java.io.File(home, "identity.cbor").exists()) KeyVault.forget(ctx)
        return ThrenodyNode.open(home, KeyVault.passphrase(ctx, home), null)
    }

    /** Set while erasing: nothing may write files any more. */
    @Volatile var wiping = false
        private set

    /**
     * Erases everything ("Erase all Threnody data", the duress PIN): the
     * node's data directory (unless [alreadyErased]), the Keystore secret,
     * the app's files, caches and preferences, its own files in
     * Downloads/Threnody, its notifications and the push registration.
     * Blocks; call it off the main thread, then [restartApp]. Nothing is
     * sent: contacts and other devices aren't told.
     */
    fun wipe(ctx: Context, alreadyErased: Boolean = false) {
        val app = ctx.applicationContext
        wiping = true
        Push.forget(app)
        runCatching { Scheduled.cancel(app) }
        runCatching { Calls.forget(app) }
        try {
            app.stopService(android.content.Intent(app, ThrenodyVpn::class.java))
        } catch (_: Exception) {
        }
        for (n in personaNodes.values) runCatching { n.shutdown() }
        instance?.let { runCatching { it.shutdown() } }
        if (!alreadyErased) {
            try {
                uniffi.threnody_ffi.wipeHome(home(app))
            } catch (e: Exception) {
                say("! erasing: ${e.message}")
            }
        }
        KeyVault.forget(app)
        BiometricKey.forget(app)
        for (dir in listOfNotNull(app.filesDir, app.cacheDir, app.noBackupFilesDir, app.codeCacheDir)) {
            dir.listFiles()?.forEach { runCatching { it.deleteRecursively() } }
        }
        java.io.File(app.dataDir, "shared_prefs").listFiles()?.forEach {
            runCatching { app.deleteSharedPreferences(it.name.removeSuffix(".xml")) }
        }
        try {
            // Scoped storage: only rows this app made.
            app.contentResolver.delete(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                "${MediaStore.MediaColumns.RELATIVE_PATH} LIKE ?",
                arrayOf(Environment.DIRECTORY_DOWNLOADS + "/Threnody/%"),
            )
        } catch (e: Exception) {
            say("! erasing downloads: ${e.message}")
        }
        app.getSystemService(android.app.NotificationManager::class.java)?.let { nm ->
            nm.cancelAll()
            for (c in nm.notificationChannels) runCatching { nm.deleteNotificationChannel(c.id) }
        }
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            val asked = listOf(
                android.Manifest.permission.POST_NOTIFICATIONS, android.Manifest.permission.CAMERA,
                android.Manifest.permission.RECORD_AUDIO, android.Manifest.permission.BLUETOOTH_CONNECT,
                android.Manifest.permission.BLUETOOTH_SCAN, android.Manifest.permission.BLUETOOTH_ADVERTISE,
                android.Manifest.permission.NEARBY_WIFI_DEVICES, android.Manifest.permission.ACCESS_FINE_LOCATION,
            ).filter { app.checkSelfPermission(it) == android.content.pm.PackageManager.PERMISSION_GRANTED }
            if (asked.isNotEmpty()) runCatching { app.revokeSelfPermissionsOnKill(asked) }
        }
        AppLock.reset()
    }

    /** Starts the app afresh in a new process (after staging a restore). */
    fun restartApp(a: android.app.Activity) {
        a.stopService(android.content.Intent(a, ThrenodyService::class.java))
        val launch = a.packageManager.getLaunchIntentForPackage(a.packageName)
            ?: return
        launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_CLEAR_TASK)
        a.startActivity(launch)
        Runtime.getRuntime().exit(0)
    }

    /**
     * Quiet notices for chats, by the identity that heard them (null: the
     * main one, else a persona) and the device: onion routing couldn't
     * hide a session with it or a message left for it (`NodeEvent.Fallback`).
     * Shown in that identity's chat until dismissed there.
     */
    val notices = java.util.concurrent.ConcurrentHashMap<Pair<String?, String>, String>()

    /** Subscribes to node events (called on the event thread); returns an unsubscriber. */
    fun subscribe(l: (NodeEvent) -> Unit): () -> Unit {
        listeners.add(l)
        return { listeners.remove(l) }
    }

    /** Attaches a log view; returns everything logged so far. */
    fun watchLog(l: ((String) -> Unit)?): String = synchronized(log) {
        logListener = l
        log.joinToString("") { it + "\n" }
    }

    /** Debug builds also copy the log to logcat, for testing over adb. */
    @Volatile private var debuggable = false

    /** Forced standby warmth, for testing (null: the normal policy). */
    @Volatile private var forceWarm: Boolean? = null

    /**
     * Debug builds only: test commands over adb, so tests don't need the
     * screen. With adb as root (`adb root`, on an emulator or a userdebug
     * build): `adb shell am broadcast -p org.threnody.app -a
     * org.threnody.app.DEBUG --es cmd "keepalive 60"` (or "warm on",
     * "warm off", "warm auto").
     */
    private fun debugHooks(ctx: Context, node: ThrenodyNode) {
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(c: Context, i: android.content.Intent) {
                val cmd = i.getStringExtra("cmd")?.trim() ?: return
                val arg = cmd.substringAfter(' ', "")
                when (cmd.substringBefore(' ')) {
                    "keepalive" -> arg.toUIntOrNull()?.let { node.setStandbyKeepalive(it) }
                    "warm" -> forceWarm = when (arg) { "on" -> true; "off" -> false; else -> null }
                    "contacts" -> for (c in node.contacts()) say("* contact ${c.fingerprint} ${c.name ?: "-"}")
                    "forget" -> try { node.deleteConversation(arg) } catch (e: Exception) { say("! forget: ${e.message}") }
                }
                updateStandby()
                say("* debug: $cmd")
            }
        }
        val filter = android.content.IntentFilter("org.threnody.app.DEBUG")
        // Not exported: only this app's own UID (and the system or root)
        // can send these; on Android before 13 ContextCompat guards it with
        // a signature permission of the app's own.
        androidx.core.content.ContextCompat.registerReceiver(
            ctx, receiver, filter, androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    /**
     * Whether the newest message in a history disappears, so its text stays
     * out of notifications. If it can't be told, it is taken to.
     */
    private fun disappearing(history: () -> List<HistoryEntry>): Boolean = try {
        history().lastOrNull()?.disappearing != false
    } catch (_: Exception) {
        true
    }

    fun say(line: String) {
        if (debuggable) android.util.Log.d("Threnody", line)
        val l = synchronized(log) {
            log.addLast(line)
            logChars += line.length + 1
            while (logChars > MAX_LOG_CHARS && log.isNotEmpty()) logChars -= log.removeFirst().length + 1
            logListener
        }
        l?.invoke(line)
    }

    /**
     * The conversation a device belongs to: its account when known, so all
     * of a contact's devices share one chat, else the device itself.
     */
    fun key(contacts: List<ContactInfo>, device: String): String =
        contacts.firstOrNull { it.fingerprint == device }?.account ?: device

    /** One entry per conversation, preferring a connected device. */
    fun conversations(node: ThrenodyNode, persona: String? = null): List<Conversation> =
        node.contacts().groupBy { it.account ?: it.fingerprint }.map { (k, devices) ->
            val best = devices.firstOrNull { it.connected } ?: devices.first()
            Conversation(
                key = k,
                device = best.fingerprint,
                name = devices.firstNotNullOfOrNull { it.name },
                connected = devices.any { it.connected },
                approved = devices.any { it.localApproved },
                verified = devices.all { it.verified },
                unverified = devices.filter { !it.verified }.map { it.fingerprint },
                accepted = devices.any { it.accepted },
                blocked = devices.any { it.blocked },
                anyVerified = devices.any { it.verified },
                devices = devices.map { it.fingerprint },
                persona = persona,
                revealed = devices.firstNotNullOfOrNull { it.revealed },
                revealedInvite = devices.firstNotNullOfOrNull { it.revealedInvite },
            )
        }

    private fun pump(ctx: Context, node: ThrenodyNode, persona: String?) = Thread {
        // The main node and the anonymous identities share one log: each
        // line says which kind of node it came from, never which identity.
        val tag = if (persona == null) "[main] " else "[anon] "
        fun say(line: String) = Threnody.say(tag + line)
        while (true) {
            val e = node.nextEvent(1000u) ?: continue
            // One event that fails to be handled (a node call that throws, a
            // framework that refuses what a peer sent) is logged and skipped:
            // an exception here would end the thread, and every later event
            // with it.
            try {
                when (e) {
                    is NodeEvent.Connected -> {
                        say("* connected ${short(e.peer)}" + (e.via?.let { " via ${short(it)}" } ?: ""))
                        if (persona == null && e.via == null) WifiDirect.connected(e.peer)
                    }
                    is NodeEvent.Disconnected -> {
                        say("* ${short(e.peer)} disconnected (${e.reason})")
                        // A Wi-Fi Direct group goes when its session ends.
                        if (persona == null) WifiDirect.disconnected(e.peer)
                        if (node.contacts().any { it.fingerprint == e.peer && it.mutuallyApproved }) redialSoon(node)
                    }
                    is NodeEvent.Message -> {
                        // The log is for transports, not content.
                        say("* message from ${short(e.peer)} (${e.text.length} chars)")
                        val contacts = node.contacts()
                        val k = key(contacts, e.peer)
                        if (!e.quiet && !onScreen(ctx, e.peer)) {
                            val name = contacts.firstOrNull { it.fingerprint == e.peer }?.name ?: short(e.peer)
                            ThrenodyService.notifyMessage(ctx, k, e.peer, name, e.text, persona,
                                disappearing { node.history(e.peer, 1u) })
                        }
                    }
                    is NodeEvent.ApprovalChanged -> say("* ${short(e.peer)} approval: mutual=${e.mutual}")
                    is NodeEvent.File -> {
                        say("* ${short(e.peer)} sent a file (${e.data.size} bytes)")
                        val privately = e.clip != null || e.sensitive || disappears { node.disappearing(e.peer) }
                        val location = keep(ctx, e.name, e.data, persona, privately)
                        try {
                            node.recordReceivedFile(e.peer, e.name, e.data.size.toULong(), location, e.id,
                                FileOptions(e.sensitive, e.caption, e.album, e.clip, e.forwarded))
                        } catch (x: Exception) {
                            say("! recording a file: ${x.message}")
                        }
                        if (!e.quiet && !onScreen(ctx, e.peer)) {
                            val contacts = node.contacts()
                            ThrenodyService.notifyMessage(ctx, key(contacts, e.peer), e.peer, nameOf(node, e.peer),
                                fileLabel(e.name, e.sensitive, e.caption, e.clip), persona,
                                disappearing { node.history(e.peer, 1u) })
                        }
                    }
                    is NodeEvent.FileOffered -> {
                        // Recorded by the node; it may be downloading already.
                        say("* ${short(e.peer)} offered a file (${e.size} bytes)")
                        if (!e.quiet && !onScreen(ctx, e.peer)) {
                            val contacts = node.contacts()
                            ThrenodyService.notifyMessage(ctx, key(contacts, e.peer), e.peer, nameOf(node, e.peer),
                                fileLabel(e.name, e.sensitive, e.caption, e.clip), persona,
                                disappearing { node.history(e.peer, 1u) })
                        }
                    }
                    is NodeEvent.TransferChanged -> {
                        if (e.state is TransferState.Failed || e.state is TransferState.NoSpace) {
                            say("* download from ${short(e.peer)}: ${e.state}")
                        }
                        if (persona == null && e.state is TransferState.Done) {
                            // Chats hear it is done once it is where it belongs.
                            Threading.io {
                                toDownloads(ctx, node, e.peer, e.id)
                                for (l in listeners) l(e)
                            }
                            continue
                        }
                    }
                    is NodeEvent.GroupMessage -> {
                        say("* group ${e.group.take(6)}: message from ${short(e.from)} (${e.text.length} chars)")
                        // Our own other device's messages aren't news.
                        if (!e.ours && !e.quiet && !onScreen(ctx, e.group)) {
                            val group = node.groups().firstOrNull { it.id == e.group }
                            ThrenodyService.notifyGroup(ctx, e.group, group?.name ?: "Group", "${nameOf(node, e.from)}: ${e.text}", persona,
                                disappearing { node.groupHistory(e.group, 1u) })
                        }
                    }
                    is NodeEvent.GroupFile -> {
                        say("* group ${e.group.take(6)}: ${short(e.from)} sent a file (${e.data.size} bytes)")
                        val privately = e.clip != null || e.sensitive || disappears { node.groupDisappearing(e.group) }
                        val location = keep(ctx, e.name, e.data, persona, privately)
                        try {
                            node.recordReceivedGroupFile(e.group, e.from, e.name, e.data.size.toULong(), location, e.id,
                                FileOptions(e.sensitive, e.caption, e.album, e.clip, e.forwarded))
                        } catch (x: Exception) {
                            say("! recording a file: ${x.message}")
                        }
                        if (!e.ours && !e.quiet && !onScreen(ctx, e.group)) {
                            val group = node.groups().firstOrNull { it.id == e.group }
                            ThrenodyService.notifyGroup(ctx, e.group, group?.name ?: "Group",
                                "${nameOf(node, e.from)}: ${fileLabel(e.name, e.sensitive, e.caption, e.clip)}", persona,
                                disappearing { node.groupHistory(e.group, 1u) })
                        }
                    }
                    is NodeEvent.GroupChangeFailed -> {
                        // Whatever is on screen, as on Linux: an admin change given
                        // up on is easily missed otherwise.
                        say("* group ${e.group.take(6)}: a change of ours failed")
                        val name = node.groups().firstOrNull { it.id == e.group }?.name ?: "the group"
                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                            android.widget.Toast.makeText(ctx, "Couldn't apply your change to $name: ${e.reason}",
                                android.widget.Toast.LENGTH_LONG).show()
                        }
                    }
                    is NodeEvent.GroupInvited -> {
                        say("* ${short(e.from)} invites us to a group")
                        if (e.quiet) {
                            // One of many from strangers: it waits in the list.
                        } else if (node.contacts().any { it.fingerprint == e.from && it.accepted }) {
                            ThrenodyService.notifyGroup(ctx, e.group, e.name, "${nameOf(node, e.from)} invites you to join", persona)
                        } else {
                            // Not even the group's name: a stranger's can be a message in itself.
                            ThrenodyService.notifyGroup(ctx, e.group, "Threnody", "New group invitation", persona)
                        }
                    }
                    is NodeEvent.CredentialOffered -> {
                        say("* ${short(e.offer.peer)} offers a credential (${e.offer.schema})")
                        if (!onScreen(ctx, e.offer.peer)) {
                            val contacts = node.contacts()
                            ThrenodyService.notifyMessage(ctx, key(contacts, e.offer.peer), e.offer.peer,
                                nameOf(node, e.offer.peer), "Offers you a credential", persona)
                        }
                    }
                    is NodeEvent.CredentialAsked -> {
                        say("* ${short(e.ask.peer)} asks for a proof (${e.ask.schema})")
                        if (!onScreen(ctx, e.ask.peer)) {
                            val contacts = node.contacts()
                            ThrenodyService.notifyMessage(ctx, key(contacts, e.ask.peer), e.ask.peer,
                                nameOf(node, e.ask.peer), "Asks you to prove something", persona)
                        }
                    }
                    is NodeEvent.VolunteerNote -> say("* ${e.note}")
                    // An anonymous identity's node never passes these on; were
                    // one to, it still mustn't host or join (Appendix M).
                    // WifiDirect.join checks the offer; anything that still
                    // throws is caught below, so one bad offer is only logged.
                    is NodeEvent.WifiDirectOffer ->
                        if (persona == null) WifiDirect.join(ctx, node, e.peer, e.ssid, e.passphrase, e.addr)
                    is NodeEvent.WifiDirectRequested -> if (persona == null) {
                        say("* ${short(e.peer)} asks for a Wi-Fi Direct link")
                        WifiDirect.host(ctx, node, e.peer)
                    }
                    is NodeEvent.MessageRequest -> {
                        say("* message request from ${short(e.peer)}")
                        val k = key(node.contacts(), e.peer)
                        if (!onScreen(ctx, e.peer)) {
                            // Not even who: a stranger's name can be a message in itself.
                            ThrenodyService.notifyMessage(ctx, k, e.peer, "Threnody", "New message request", persona)
                        }
                    }
                    is NodeEvent.IdentityRevealed -> {
                        say("* ${short(e.peer)} revealed their identity")
                        val c = conversations(node, persona).firstOrNull { e.peer in it.devices }
                        if (c != null) {
                            ThrenodyService.notifyMessage(ctx, c.key, c.device, c.title,
                                "Proved who they are. Open the chat to add them.", persona)
                        }
                    }
                    is NodeEvent.AccountFork -> {
                        // Appendix J: only someone holding one of that account's
                        // device keys can fork its history. The node refused it.
                        say("! WARNING: ${short(e.device)} presented a conflicting history of account " +
                            "${short(e.account)}: possible compromise; refused")
                        ThrenodyService.notifyAccount(ctx, if (e.own) {
                            "Safety alert: a device presented a history of your account that conflicts " +
                                "with this phone's, so one of your devices' keys may be in someone else's " +
                                "hands. It was refused. Check Devices and remove any device you don't recognise."
                        } else {
                            "Safety alert: a contact's device presented a conflicting history of their " +
                                "account, so one of their devices may be compromised. It was refused. " +
                                "Compare safety numbers before trusting their new devices."
                        })
                    }
                    is NodeEvent.ThisDeviceRemoved -> {
                        say("! this device was removed from its account")
                        ThrenodyService.notifyAccount(ctx, "This device was removed from your account. " +
                            "Your contacts no longer accept it as you.")
                    }
                    is NodeEvent.DeviceLinked -> {
                        say("* a new device joined your account")
                        // A leaked link code adds a device without asking: say so.
                        ThrenodyService.notifyAccount(ctx, "A new device joined your account. " +
                            "If you didn't link it, remove it in Devices.")
                    }
                    is NodeEvent.AccountChanged -> {
                        say("· ${e::class.simpleName}")
                        if (e.added.isNotEmpty() && e.account == node.accountFingerprint()) {
                            // Another of our devices linked one: say so here too.
                            ThrenodyService.notifyAccount(ctx, "A new device joined your account. " +
                                "If you didn't link it, remove it in Devices.")
                        }
                        // A verified contact gained a device we haven't verified.
                        if (e.added.isNotEmpty() && e.account != node.accountFingerprint()) {
                            val c = conversations(node).firstOrNull { c -> e.added.any { it in c.devices } }
                            if (c != null && c.anyVerified) {
                                ThrenodyService.notifyMessage(ctx, c.key, c.device, "Safety alert: ${c.title}",
                                    "${c.title} added a device you haven't verified. Compare safety numbers.")
                            }
                        }
                    }
                    is NodeEvent.CallIncoming, is NodeEvent.CallRinging, is NodeEvent.CallStarted,
                    is NodeEvent.CallMedia, is NodeEvent.CallVideo, is NodeEvent.CallReaction, is NodeEvent.CallEnded,
                    is NodeEvent.GroupCallRinging, is NodeEvent.GroupCallMember, is NodeEvent.GroupCallVideo,
                    is NodeEvent.GroupCallEnded, is NodeEvent.CallWaking -> {
                        // The log is for transports: that a call happened, not with whom.
                        if (e is NodeEvent.CallIncoming || e is NodeEvent.CallEnded || e is NodeEvent.GroupCallRinging ||
                            e is NodeEvent.GroupCallEnded) say("* call: ${e::class.simpleName}")
                        Calls.onEvent(ctx, node, persona, e)
                        if ((e is NodeEvent.CallIncoming || e is NodeEvent.GroupCallRinging) && visible > 0) {
                            ctx.startActivity(Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }
                    }
                    // The tunnel's preshared key stays out of the log.
                    is NodeEvent.TunnelUp -> say("* tunnel up with ${short(e.peer)} at ${e.endpoint}")
                    is NodeEvent.ScheduledChanged -> {
                        say("* scheduled messages changed")
                        Threading.background { Scheduled.arm(ctx) }
                    }
                    is NodeEvent.ScheduledFailed -> {
                        // The reason only, never the text.
                        say("! a scheduled message wasn't sent (${e.reason})")
                        val g = e.group
                        val title: String
                        val k: String
                        if (g != null) {
                            k = g
                            title = node.groups().firstOrNull { it.id == g }?.name ?: "Group"
                        } else {
                            val d = e.peer ?: ""
                            k = key(node.contacts(), d)
                            title = nameOf(node, d)
                        }
                        ThrenodyService.notifyScheduledFailed(ctx, k, e.peer, g, title,
                            Scheduled.reasonText(e.reason), persona)
                    }
                    is NodeEvent.Fallback -> {
                        notices[persona to e.peer] = e.notice
                        say("* ${short(e.peer)}: ${e.notice}")
                    }
                    // A holder of our wake-up address said whether it took it.
                    is NodeEvent.PushAnswered -> if (persona == null) {
                        say("* push: ${short(e.peer)} ${if (e.taken) "took" else "refused"} the endpoint")
                        Push.noteAnswers(ctx, node)
                    }
                    // The event's kind only: its fields can hold group names and the like.
                    else -> say("· ${e::class.simpleName}")
                }
            } catch (x: Exception) {
                say("! handling ${e::class.simpleName}: ${x.message}")
            }
            for (l in listeners) l(e)
        }
    }.apply { isDaemon = true; name = "threnody-events" }.start()

    /** A contact's name, "You" for this device, else a short fingerprint. */
    fun nameOf(node: ThrenodyNode, fp: String): String = when (fp) {
        node.deviceFingerprint() -> "You"
        else -> node.contacts().firstOrNull { it.fingerprint == fp }?.name ?: short(fp)
    }

    /**
     * Moves a finished download (a file too large for one message) to
     * Downloads/Threnody, where [keep] puts smaller ones. The node sealed it
     * into the private folder; photos, clips and files that are sensitive or
     * disappear stay there. If it can't be copied it stays there too, and
     * says so.
     */
    private fun toDownloads(ctx: Context, node: ThrenodyNode, peer: String, id: ULong) {
        try {
            val f = node.finishedDownload(peer, id) ?: return
            val to = Media.copyToDownloads(ctx, f.location, f.name)
            if (to == null) {
                if (!wiping) android.os.Handler(android.os.Looper.getMainLooper()).post {
                    android.widget.Toast.makeText(ctx, "Couldn't save ${f.name} to Downloads. It's still in the chat.",
                        android.widget.Toast.LENGTH_LONG).show()
                }
                return
            }
            if (node.moveFile(peer, f.location, to.toString())) Media.forget(ctx, f.location)
            // Its message was deleted meanwhile: the copy goes too.
            else ctx.contentResolver.delete(to, null, null)
        } catch (e: Exception) {
            say("! moving a download to Downloads: ${e.message}")
        }
    }

    /** Saves a received file to Downloads/Threnody; null if that fails. */
    private fun saveDownload(ctx: Context, name: String, data: ByteArray): Uri? = if (wiping) null else try {
        val values = ContentValues().apply {
            // Strip any path the sender put in the name.
            put(MediaStore.Downloads.DISPLAY_NAME, name.substringAfterLast('/').ifBlank { "file" })
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Threnody")
        }
        val r = ctx.contentResolver
        r.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)?.also { uri ->
            r.openOutputStream(uri)?.use { it.write(data) }
        }
    } catch (e: Exception) {
        say("! saving $name: ${e.message}")
        null
    }

    fun short(fp: String) = fp.take(9)
}

/** A chat partner: one account (or lone device) and how to reach it. */
data class Conversation(
    val key: String,
    /** The device to address; sends reach every device of the account. */
    val device: String,
    val name: String?,
    val connected: Boolean,
    val approved: Boolean,
    val verified: Boolean,
    /** Devices whose safety number hasn't been compared. */
    val unverified: List<String>,
    /** Some device was verified: an unverified one is new (a safety alert). */
    val anyVerified: Boolean,
    /** We want their messages; otherwise this is a message request. */
    val accepted: Boolean,
    val blocked: Boolean,
    /** Every device of the account that we know. */
    val devices: List<String>,
    /** The anonymous identity this conversation belongs to; null for the main one. */
    val persona: String? = null,
    /** The identity they proved they are (they reached us anonymously), and how to reach it. */
    val revealed: String? = null,
    val revealedInvite: String? = null,
) {
    val title get() = name ?: Threnody.short(device)
}
