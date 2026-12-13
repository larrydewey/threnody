package org.threnody.app

import android.app.Activity
import android.content.Context
import android.view.WindowManager

/**
 * Privacy settings. Every one is on unless the user turns it off:
 *
 * - screen security: no screenshots or screen recording of the app, and a
 *   blank thumbnail in recent apps;
 * - cover traffic: each session sends a padded frame at a constant rate,
 *   so an observer can't tell a busy session from an idle one and every
 *   message is the same size (spec §9 layer 1). What is sent still goes at
 *   once, so when the user sends shows, unless "Hide when I send" (off
 *   unless chosen) holds it for the next frame;
 * - onion first: contacts are reached through two-relay onion circuits
 *   when approved relays allow (spec §9 layer 2);
 * - photo metadata: location, camera and times are removed from images
 *   before they are sent;
 * - private notifications: a notification says only "New message", not
 *   who it is from or what it says, wherever it shows (the shade, banners,
 *   watches and apps allowed to read notifications).
 *
 * One connectivity setting, also on unless turned off: reaching contacts
 * across the internet (Appendix N). Its cost is that strangers in the
 * public DHT see this device's IP address, though not who it talks to.
 * Anonymous identities never use it.
 *
 * GIF search is off until the user agrees to it, as GIPHY sees what is
 * searched for and this device's IP address ([Giphy]).
 */
object Privacy {
    private const val PREFS = "privacy"
    private const val SCREEN = "screen_security"
    private const val COVER = "cover_traffic"
    private const val PACE = "pace_messages"
    private const val ONION = "onion_first"
    private const val STRIP = "strip_metadata"
    private const val REACH = "reach_internet"
    private const val VOLUNTEERS = "use_volunteers"
    private const val MEETING = "meeting_point"
    private const val READ_RECEIPTS = "send_read_receipts"
    private const val TYPING = "send_typing"
    private const val GIPHY = "giphy_search"
    private const val ANCHOR = "always_on_relay"
    private const val TUNNELS = "wireguard_tunnels"
    private const val NOTIFY_PRIVATE = "private_notifications"
    private const val AUTO_FETCH = "fetch_from_own_devices"
    private const val SLOW_DARK = "slow_cover_screen_off"

    /** Cover interval on Wi-Fi and other unmetered networks. */
    const val COVER_UNMETERED_MS = 2_000u
    /** On metered (mobile) data: ~110 MB a day per connected contact. */
    const val COVER_METERED_MS = 10_000u

    /**
     * While the screen is off (with [slowCoverScreenOff]): a frame every 2 s
     * per session kept the radio and CPU from ever sleeping, and the app
     * used most of the battery. Peers learn the new beat at once (`Paths`),
     * so sessions survive the change.
     */
    const val COVER_SCREEN_OFF_MS = 30_000u

    @Volatile var metered = false
    /** The screen is off (kept by [Threnody]). */
    @Volatile var screenOff = false

    private const val TIMER = "default_timer"
    private const val SECRET_ONCE = "secrets_view_once"
    private const val SECRET_LIFE = "secrets_life_s"
    private const val KEEP_SECRETS = "keep_sent_secrets"
    /** Disappearing-timer choices, in seconds (null = off). */
    val TIMERS = listOf<Pair<String, UInt?>>(
        "Off" to null, "30 seconds" to 30u, "5 minutes" to 300u, "1 hour" to 3600u,
        "1 day" to 86_400u, "1 week" to 604_800u, "4 weeks" to 2_419_200u,
    )

    /** Timer for chats without their own: a week unless changed (0 = off). */
    fun defaultTimer(ctx: Context): UInt? =
        prefs(ctx).getLong(TIMER, 0L).takeIf { it > 0 }?.toUInt()

    fun setDefaultTimer(ctx: Context, secs: UInt?) {
        prefs(ctx).edit().putLong(TIMER, secs?.toLong() ?: 0L).apply()
        Threnody.applyPrivacy(ctx)
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun coverTraffic(ctx: Context) = prefs(ctx).getBoolean(COVER, true)
    /**
     * Messages wait for the next cover tick (off unless turned on: then
     * everything goes at once, which on mobile data and through relays is
     * the difference between a second and a minute).
     */
    fun paceMessages(ctx: Context) = prefs(ctx).getBoolean(PACE, false)
    /**
     * Cover traffic slows to [COVER_SCREEN_OFF_MS] while the screen is off
     * (on unless turned off). The cost: an observer can tell when the
     * screen is off.
     */
    fun slowCoverScreenOff(ctx: Context) = prefs(ctx).getBoolean(SLOW_DARK, true)
    fun onionFirst(ctx: Context) = prefs(ctx).getBoolean(ONION, true)
    fun stripMetadata(ctx: Context) = prefs(ctx).getBoolean(STRIP, true)
    /**
     * Photos and voice and video messages from our other devices download
     * by themselves (not sensitive or disappearing ones, at most 30 days
     * old), on unmetered networks only. On unless turned off.
     */
    fun autoFetchFiles(ctx: Context) = prefs(ctx).getBoolean(AUTO_FETCH, true)
    /** How long a secret (login, payment card, note) lasts, as the form first offers: label and seconds, 0 for for good. */
    val SECRET_LIVES = listOf("Kept for good" to 0u, "Gone after 1 hour" to 3600u, "Gone after 1 day" to 86_400u, "Gone after 1 week" to 604_800u)

    /** Whether a secret's form starts out "They can view it once" (it did before this was a setting). */
    fun secretsViewOnce(ctx: Context) = prefs(ctx).getBoolean(SECRET_ONCE, true)

    fun setSecretsViewOnce(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean(SECRET_ONCE, on).apply()

    /** Seconds a secret's form starts out with, 0 for for good: a day unless changed. */
    fun secretsLife(ctx: Context): UInt =
        prefs(ctx).getLong(SECRET_LIFE, 86_400L).toUInt().takeIf { s -> SECRET_LIVES.any { it.second == s } } ?: 86_400u

    fun setSecretsLife(ctx: Context, secs: UInt) = prefs(ctx).edit().putLong(SECRET_LIFE, secs.toLong()).apply()

    /** Whether this phone keeps all of a secret it sends, not only its title (off unless turned on). */
    fun keepSentSecrets(ctx: Context) = prefs(ctx).getBoolean(KEEP_SECRETS, false)

    fun setKeepSentSecrets(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(KEEP_SECRETS, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun privateNotifications(ctx: Context) = prefs(ctx).getBoolean(NOTIFY_PRIVATE, true)

    fun setPrivateNotifications(ctx: Context, on: Boolean) =
        prefs(ctx).edit().putBoolean(NOTIFY_PRIVATE, on).apply()
    fun reachInternet(ctx: Context) = prefs(ctx).getBoolean(REACH, true)
    /** Route through volunteer relays from subscribed directories (Appendix P). */
    fun useVolunteers(ctx: Context) = prefs(ctx).getBoolean(VOLUNTEERS, true)

    /** Keep a meeting point at a volunteer relay whatever the NAT looks like (behind a VPN). */
    fun meetingPoint(ctx: Context) = prefs(ctx).getBoolean(MEETING, false)

    /**
     * The always-on relay: a contact (a relay node you run on a server)
     * this device keeps a session with at all times, so contacts can
     * reach it through that relay wherever both are. None unless chosen.
     */
    fun alwaysOnRelay(ctx: Context): String? = prefs(ctx).getString(ANCHOR, null)

    fun setAlwaysOnRelay(ctx: Context, fingerprint: String?) {
        prefs(ctx).edit().putString(ANCHOR, fingerprint).apply()
        Threnody.applyPrivacy(ctx)
    }

    /**
     * WireGuard tunnels to mutually approved contacts (Appendix D), through
     * the phone's VPN slot. Off unless chosen: Android runs one VPN at a
     * time, so this would displace another VPN app. Tunnel peers are kept
     * (encrypted) across restarts while this is on.
     */
    fun tunnels(ctx: Context) = prefs(ctx).getBoolean(TUNNELS, false)

    fun setTunnels(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(TUNNELS, on).apply()
    }

    fun sendReadReceipts(ctx: Context) = prefs(ctx).getBoolean(READ_RECEIPTS, true)

    fun sendTyping(ctx: Context) = prefs(ctx).getBoolean(TYPING, true)

    /** Whether GIF search may contact GIPHY: only once the user agrees. */
    fun giphy(ctx: Context) = prefs(ctx).getBoolean(GIPHY, false)

    fun setGiphy(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean(GIPHY, on).apply()

    fun setSendTyping(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean(TYPING, on).apply()

    fun setSendReadReceipts(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(READ_RECEIPTS, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setUseVolunteers(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(VOLUNTEERS, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setMeetingPoint(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(MEETING, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setReachInternet(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(REACH, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setStripMetadata(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(STRIP, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setAutoFetchFiles(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(AUTO_FETCH, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setCoverTraffic(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(COVER, on).apply()
        Threnody.coverToggled(ctx, on)
    }

    fun setSlowCoverScreenOff(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(SLOW_DARK, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setPaceMessages(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(PACE, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    fun setOnionFirst(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(ONION, on).apply()
        Threnody.applyPrivacy(ctx)
    }

    /**
     * The cover interval to use now on a network that is [metered] or not,
     * or null when the user turned it off. With [followScreen] false (an
     * anonymous identity, and the main identity while one exists) it never
     * slows for the screen or a call.
     */
    fun coverMs(
        ctx: Context,
        metered: Boolean = Privacy.metered,
        followScreen: Boolean = true,
        on: Boolean = coverTraffic(ctx),
    ): UInt? = when {
        !on -> null
        // Not in a call: the proximity sensor turns the screen off at the
        // ear. Only the main identity's calls count: an anonymous
        // identity's must not show in the main identity's rate.
        followScreen && screenOff && Calls.current.let { it == null || it.persona != null } &&
            slowCoverScreenOff(ctx) -> COVER_SCREEN_OFF_MS
        metered -> COVER_METERED_MS
        else -> COVER_UNMETERED_MS
    }

    fun screenSecurity(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(SCREEN, true)

    fun setScreenSecurity(activity: Activity, on: Boolean) {
        activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(SCREEN, on).apply()
        apply(activity)
    }

    /**
     * Whether windows get FLAG_SECURE: with screen security, and while app
     * lock is on where recents can't be blanked otherwise (before API 33).
     */
    private fun secureWindows(ctx: Context): Boolean =
        screenSecurity(ctx) || (android.os.Build.VERSION.SDK_INT < 33 && AppLock.enabled(ctx))

    /**
     * A dialog's window is separate from its activity's, so it needs its
     * own FLAG_SECURE: without it, screenshots and the recents screen
     * show dialogs and trays while the screen behind them stays blank.
     */
    fun secure(dialog: android.app.Dialog) {
        if (secureWindows(dialog.context)) dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    /** Call from every Activity's onCreate (and again when these settings change). */
    fun apply(activity: Activity) {
        if (secureWindows(activity)) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        // While app lock is on, recents never shows the app, even with
        // screenshots allowed.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            activity.setRecentsScreenshotEnabled(!AppLock.enabled(activity) && !screenSecurity(activity))
        }
    }
}
