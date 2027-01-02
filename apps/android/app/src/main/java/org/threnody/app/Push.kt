package org.threnody.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.util.Base64
import java.util.concurrent.TimeUnit
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Waking with UnifiedPush instead of a permanent connection (Appendix R).
 * Off unless the user turns it on: the push server then sees when this
 * phone is woken and the IP addresses of the contacts that wake it, and
 * the phone gives up the constant cover traffic that hides when its owner
 * is messaging ([COVER_TRADE] says so where it is turned on).
 *
 * The endpoint goes to every mutually approved contact, or only to the
 * mailboxes the user chose ([mailboxes]): a household's mailbox at home,
 * whose operator allows the household's push server although it isn't on
 * a public host (docs/relay-node.md, *A household mailbox*).
 *
 * When on and a distributor gave an endpoint, the app keeps no foreground
 * service in the background: a minute after it leaves the screen it shuts
 * its nodes down and ends its process. A wake-up starts [ThrenodyService]
 * in wake mode, which syncs and sleeps again.
 */
object Push {
    private const val PREFS = "push"
    private const val ENABLED = "enabled"
    private const val URL = "url"
    private const val KEY = "p256dh"
    private const val AUTH = "auth"
    private const val SINCE = "registered_at"
    private const val MAILBOXES = "mailboxes"
    private const val RING = "ring"
    private const val HINT_MAILBOX = "hint_mailbox"
    /** Who gets mailbox hints: "nobody", "chosen" or "everyone". */
    private const val HINT_AUDIENCE = "hint_audience"
    private const val HINT_CHOSEN = "hint_chosen"
    /**
     * The node refused the endpoint, and why: a private one while it would
     * go to every contact, or one without Web Push keys for chosen mailboxes.
     */
    private const val REFUSED = "refused"
    private const val REFUSED_WHY = "refused_why"
    /**
     * What the holders answered about the current endpoint (Appendix R,
     * *The holder's answer*), kept here from [noteAnswers]: those that took
     * it and those that refused it (fingerprints). Cleared with a new one.
     */
    private const val TOOK = "answers_took"
    private const val REFUSED_BY = "answers_refused"
    /** Our one registration with the distributor. */
    const val INSTANCE = "default"
    /** A fresh endpoint this often, so an old one stops identifying us. */
    private val ROTATE_MS = TimeUnit.DAYS.toMillis(30)
    /** Grace in the background before sleeping, for a quick app switch. */
    private const val SLEEP_AFTER_S = 60L
    /** How soon to try sleeping again after a scheduled send held it off. */
    private const val SCHEDULED_RETRY_S = 20L
    /** Longest a wake-up sync runs. */
    const val WAKE_MS = 60_000u

    /**
     * What push mode gives up, said plainly wherever it is turned on or
     * described: the constant cover traffic.
     */
    const val COVER_TRADE = "Push mode gives up the constant cover traffic that hides when you are " +
        "messaging. While Threnody sleeps, someone watching your network, or the push server, can tell " +
        "when messages reach you."

    /**
     * What letting calls wake the phone reveals, said where it is turned on.
     */
    const val RING_TRADE = "A call then wakes this phone at once, without the random delay other wake-ups " +
        "have. Over time the push server can tell which wake-ups are for calls, because they aren't " +
        "blurred and a call follows. The mailbox that wakes the phone learns that someone is calling you, " +
        "and when; a household member who calls through their own connection to it also shows it who is " +
        "calling. A device that holds this phone's wake-up address wakes it for a call when any of its own " +
        "contacts asks. If you chose mailboxes under \u201cWho can wake this phone\u201d, only the mailboxes " +
        "you chose hold the address. Any contact of a chosen mailbox can ask it to wake this phone for a call, " +
        "not only your own contacts. If you didn't choose one, every approved contact of yours holds the " +
        "address, so any contact of any of them can ask. Contacts you gave a mailbox hint can ask that mailbox " +
        "too. Each contact that holds this phone's wake-up address (only the mailboxes you chose, if you chose " +
        "any), if it keeps the rules, wakes it for calls at most 12 times an hour, and at most 20 times an hour " +
        "for everything together, counted over any hour while it keeps running (a restart starts its count " +
        "again). Turning this off reaches each of them when it next connects. " +
        "Without this, a call to this phone while it sleeps fails."

    /**
     * What mailbox hints reveal, said where they are turned on.
     */
    const val HINT_TRADE = "The contacts you choose are told to leave messages for you at the mailbox, when " +
        "they can't reach you or any mailbox they share with you. They learn the mailbox's identity key and the " +
        "volunteer relay where it can be met, never its address. The mailbox learns no more than from any " +
        "message left without a sender: that someone you chose left something for you, when, and roughly " +
        "how large. The key they get works only for messages to you and, if calls may wake this phone, to " +
        "wake it for a call; and only for a limited share of what the mailbox holds for you. The mailbox " +
        "stops taking it after 14 days at most. Taking someone off the list, blocking them or removing them " +
        "ends every hint you handed out, as soon as this phone next reaches the mailbox, and the contacts " +
        "still chosen get a new one."

    /** A wake-up sync is running: don't sleep under it. */
    @Volatile var waking = false

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The user turned it on. */
    fun enabled(ctx: Context) = prefs(ctx).getBoolean(ENABLED, false)

    /**
     * On, with an endpoint the node took: the app may sleep in the
     * background. One the node refused (a private push server, while it
     * would go to every contact) wakes nobody, so the app stays connected;
     * so does one every chosen mailbox refused ([WakeSetup.nothingCanWake]).
     * A mailbox that hasn't answered yet (or never does: an older version)
     * doesn't keep the app awake.
     */
    fun active(ctx: Context) = inUse(ctx) && !WakeSetup.nothingCanWake(mailboxes(ctx), answers(ctx))

    /**
     * On, with an endpoint the node took, whatever its holders answered.
     * [active] also needs one of them not to have refused it: when every
     * chosen mailbox refused it, nothing can wake the phone, so it stays
     * connected.
     */
    private fun inUse(ctx: Context) =
        enabled(ctx) && prefs(ctx).getString(URL, null) != null && !prefs(ctx).getBoolean(REFUSED, false)

    /** What each holder that answered said about the current endpoint: took it (true) or refused it. */
    fun answers(ctx: Context): Map<String, Boolean> {
        val p = prefs(ctx)
        val took = p.getStringSet(TOOK, null).orEmpty()
        val refused = p.getStringSet(REFUSED_BY, null).orEmpty()
        return refused.associateWith { false } + took.associateWith { true }
    }

    /** Whether wake-ups are confirmed to work, not yet, or won't. */
    fun confirmation(ctx: Context): WakeSetup.Confirm =
        WakeSetup.confirmation(inUse(ctx), mailboxes(ctx), answers(ctx))

    /**
     * Keeps what the holders answered about our endpoint, so the app knows
     * without asking the node. If every chosen mailbox has now refused it,
     * the app stays connected; if one now takes it, the app may sleep again.
     */
    fun noteAnswers(ctx: Context, node: ThrenodyNode) {
        val wasActive = active(ctx)
        val answers = try {
            node.pushAnswers()
        } catch (e: Exception) {
            Threnody.say("! push answers: ${e.message}")
            return
        }
        prefs(ctx).edit()
            .putStringSet(TOOK, answers.filter { it.taken }.map { it.peer }.toSet())
            .putStringSet(REFUSED_BY, answers.filter { !it.taken }.map { it.peer }.toSet())
            .apply()
        if (wasActive && !active(ctx)) {
            Threnody.say("* push: every chosen mailbox refused the endpoint; staying connected")
            try {
                ThrenodyService.start(ctx)
            } catch (e: Exception) {
                Threnody.say("! push: can't stay connected (${e.message})")
            }
        }
    }

    /** The node refused the endpoint: say so where push is set up. */
    fun refused(ctx: Context) = enabled(ctx) && prefs(ctx).getBoolean(REFUSED, false)

    /** Why the node refused it, in its words. */
    fun refusedWhy(ctx: Context): String? = prefs(ctx).getString(REFUSED_WHY, null).takeIf { refused(ctx) }

    /**
     * The mailboxes (fingerprints) the endpoint goes to, or null for every
     * mutually approved contact.
     */
    fun mailboxes(ctx: Context): List<String>? =
        prefs(ctx).getStringSet(MAILBOXES, null)?.sorted()?.takeIf { it.isNotEmpty() }

    /**
     * Gives the endpoint only to [fps] (null or empty: every mutually
     * approved contact) and hands that to the node. Returns the node's
     * refusal, if any, with the choice left as it was, and whether a new
     * endpoint was asked for.
     *
     * When the choice narrows while an endpoint is in use
     * ([WakeSetup.renews]), contacts left out may still hold it (those
     * offline now hear of the change only when they next connect, and one
     * could ignore it), so the phone registers a new one, which goes only
     * to those chosen. With no endpoint yet, no contact holds one.
     */
    fun setMailboxes(ctx: Context, node: ThrenodyNode, fps: List<String>?): WakeSetup.MailboxesResult {
        val before = mailboxes(ctx)
        val after = fps?.takeIf { it.isNotEmpty() }
        prefs(ctx).edit().apply {
            if (after == null) remove(MAILBOXES) else putStringSet(MAILBOXES, after.toSet())
        }.apply()
        return try {
            node.setPushMailboxes(after)
            val renews = WakeSetup.renews(before, after, enabled(ctx), prefs(ctx).getString(URL, null) != null)
            // Whether the distributor dropped the old endpoint and was asked for a new one (N3-5).
            val ok = if (renews) {
                Threnody.say("* push: a new endpoint, so contacts left out can't use the old one")
                renew(ctx)
            } else {
                true
            }
            // An endpoint refused before may be taken now.
            apply(ctx, node)
            WakeSetup.MailboxesResult(null, renewed = renews && ok, renewFailed = renews && !ok)
        } catch (e: Exception) {
            prefs(ctx).edit().apply {
                if (before == null) remove(MAILBOXES) else putStringSet(MAILBOXES, before.toSet())
            }.apply()
            WakeSetup.MailboxesResult(e.message ?: "refused", false)
        }
    }

    /** Calls may wake this phone at once (a ring): the person chooses during setup ([WakeSetup]). */
    fun ring(ctx: Context) = prefs(ctx).getBoolean(RING, false)

    /** Lets calls wake this phone at once, or stops that, and tells the node. */
    fun setRing(ctx: Context, node: ThrenodyNode?, on: Boolean) {
        prefs(ctx).edit().putBoolean(RING, on).apply()
        node?.let { n -> Threading.background { n.setPushRing(on) } }
    }

    /** The mailbox contacts are told to leave messages at, if any. */
    fun hintMailbox(ctx: Context): String? = prefs(ctx).getString(HINT_MAILBOX, null)

    /** Who is told: "nobody", "chosen" or "everyone". */
    fun hintAudience(ctx: Context): String = prefs(ctx).getString(HINT_AUDIENCE, null) ?: "nobody"

    /** The contacts chosen to be told (fingerprints). */
    fun hintChosen(ctx: Context): List<String> = prefs(ctx).getStringSet(HINT_CHOSEN, null)?.sorted().orEmpty()

    /**
     * Sets where contacts are told to leave messages, and who is told, and
     * hands that to the node. Returns the node's refusal, if any, with the
     * settings left as they were.
     */
    fun setHints(ctx: Context, node: ThrenodyNode, mailbox: String?, audience: String, chosen: List<String>): String? {
        val who = when {
            mailbox == null || audience == "nobody" -> uniffi.threnody_ffi.MailboxHintAudience.Nobody
            audience == "everyone" -> uniffi.threnody_ffi.MailboxHintAudience.Everyone
            else -> uniffi.threnody_ffi.MailboxHintAudience.Chosen(chosen)
        }
        return try {
            node.setMailboxHints(mailbox, who)
            prefs(ctx).edit()
                .putString(HINT_MAILBOX, mailbox)
                .putString(HINT_AUDIENCE, if (mailbox == null) "nobody" else audience)
                .putStringSet(HINT_CHOSEN, chosen.toSet())
                .apply()
            null
        } catch (e: Exception) {
            e.message ?: "refused"
        }
    }

    /** At least one UnifiedPush distributor is installed. */
    fun available(ctx: Context) = UnifiedPush.getDistributors(ctx).isNotEmpty()

    /**
     * Turns it on: picks the default distributor (asking the user if
     * there are several) and registers. [done] gets false when there is
     * no distributor.
     */
    fun enable(a: Activity, done: (Boolean) -> Unit) {
        UnifiedPush.tryUseCurrentOrDefaultDistributor(a) { ok ->
            if (ok) {
                prefs(a).edit().putBoolean(ENABLED, true).apply()
                UnifiedPush.register(a, INSTANCE, "Threnody wake-ups")
            }
            done(ok)
        }
    }

    /**
     * Turns it off: unregisters, withdraws the endpoint, and stays connected
     * again. The choice of mailboxes stays for next time.
     */
    fun disable(ctx: Context) {
        val keep = prefs(ctx).getStringSet(MAILBOXES, null)
        val ring = ring(ctx)
        val hints = Triple(hintMailbox(ctx), hintAudience(ctx), prefs(ctx).getStringSet(HINT_CHOSEN, null))
        prefs(ctx).edit().clear().apply {
            if (keep != null) putStringSet(MAILBOXES, keep)
            putBoolean(RING, ring)
            putString(HINT_MAILBOX, hints.first)
            putString(HINT_AUDIENCE, hints.second)
            if (hints.third != null) putStringSet(HINT_CHOSEN, hints.third)
        }.apply()
        try {
            UnifiedPush.unregister(ctx, INSTANCE)
        } catch (e: Exception) {
            Threnody.say("! push unregister: ${e.message}")
        }
        Threading.background { Threnody.running()?.let { apply(ctx, it) } }
        ThrenodyService.start(ctx)
    }

    /**
     * After an erase: unregisters with the distributor and forgets the
     * endpoint, without touching the (erased) node or the service.
     */
    fun forget(ctx: Context) {
        try {
            UnifiedPush.unregister(ctx, INSTANCE)
        } catch (e: Exception) {
            Threnody.say("! push unregister: ${e.message}")
        }
        prefs(ctx).edit().clear().commit()
    }

    /**
     * Hands the node our endpoint, or withdraws it; rotates an old one.
     * Main identity only: anonymous identities are never woken by push.
     */
    fun apply(ctx: Context, node: ThrenodyNode) {
        val p = prefs(ctx)
        val url = p.getString(URL, null)
        if (enabled(ctx) && url != null && System.currentTimeMillis() - p.getLong(SINCE, 0) > ROTATE_MS) {
            Threnody.say("* push: rotating the endpoint")
            renew(ctx)
        }
        val endpoint = if (enabled(ctx) && p.getString(URL, null) != null) {
            uniffi.threnody_ffi.PushEndpoint(
                p.getString(URL, null)!!,
                p.getString(KEY, null)?.let(::b64),
                p.getString(AUTH, null)?.let(::b64),
            )
        } else null
        // A private endpoint (the household's push server) is taken only
        // for chosen mailboxes: choose them before handing it over, and
        // drop it before going back to every contact.
        val mailboxes = mailboxes(ctx)
        val setMailboxes = {
            try {
                node.setPushMailboxes(mailboxes)
            } catch (e: Exception) {
                Threnody.say("! push mailboxes: ${e.message}")
            }
        }
        val setEndpoint = {
            val wasActive = active(ctx)
            var why: String? = null
            val refused = try {
                node.setPushEndpoint(endpoint)
                false
            } catch (e: Exception) {
                Threnody.say("! push endpoint: ${e.message}; staying connected")
                why = e.message
                endpoint != null
            }
            p.edit().putBoolean(REFUSED, refused).putString(REFUSED_WHY, why).apply()
            if (wasActive && !active(ctx)) {
                try {
                    ThrenodyService.start(ctx)
                } catch (e: Exception) {
                    Threnody.say("! push: can't stay connected (${e.message})")
                }
            }
        }
        if (endpoint == null || mailboxes == null) {
            setEndpoint()
            setMailboxes()
        } else {
            setMailboxes()
            setEndpoint()
        }
        // The node keeps it too; this keeps the two in step.
        node.setPushRing(ring(ctx))
        noteAnswers(ctx, node)
    }

    /**
     * Forgets the endpoint and registers again, so the distributor drops
     * the old one and gives a new one ([onEndpoint] hands it to the node).
     * Returns false if either call failed: the old endpoint may then still
     * work at the push server.
     */
    private fun renew(ctx: Context): Boolean {
        prefs(ctx).edit().remove(URL).remove(KEY).remove(AUTH).remove(TOOK).remove(REFUSED_BY).apply()
        return try {
            UnifiedPush.unregister(ctx, INSTANCE)
            UnifiedPush.register(ctx, INSTANCE, "Threnody wake-ups")
            true
        } catch (e: Exception) {
            Threnody.say("! push rotate: ${e.message}")
            false
        }
    }

    private fun b64(s: String): ByteArray = Base64.decode(s, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    internal fun onEndpoint(ctx: Context, e: PushEndpoint) {
        if (!enabled(ctx)) return
        // Answers were about the old endpoint, if any; the node clears its own too.
        val same = prefs(ctx).getString(URL, null) == e.url
        prefs(ctx).edit()
            .putString(URL, e.url)
            .putString(KEY, e.pubKeySet?.pubKey)
            .putString(AUTH, e.pubKeySet?.auth)
            .putLong(SINCE, System.currentTimeMillis())
            .apply {
                if (!same) remove(TOOK).remove(REFUSED_BY)
            }
            .apply()
        Threnody.say("* push: new endpoint${if (e.pubKeySet == null) " (no Web Push keys)" else ""}")
        Threnody.running()?.let { n -> Threading.background { apply(ctx, n) } }
    }

    internal fun onGone(ctx: Context, why: String) {
        prefs(ctx).edit().remove(URL).remove(KEY).remove(AUTH).remove(TOOK).remove(REFUSED_BY).apply()
        Threnody.say("* push: $why; staying connected instead")
        Threnody.running()?.let { n -> Threading.background { apply(ctx, n) } }
    }

    /** A wake-up: sync in the foreground service, or right here if that's refused. */
    internal fun onWake(ctx: Context) {
        if (!active(ctx)) return
        waking = true
        try {
            ctx.startForegroundService(Intent(ctx, ThrenodyService::class.java).setAction(ThrenodyService.ACTION_WAKE))
        } catch (e: Exception) {
            Threnody.say("! push: no foreground service (${e.message}); syncing anyway")
            Thread { sync(ctx); sleepIfIdle(ctx) }.start()
        }
    }

    /** Brings every identity's node up and lets contacts deliver what they held. */
    fun sync(ctx: Context) {
        waking = true
        try {
            val main = Threnody.start(ctx)
            if (Threnody.visible > 0) {
                main.reconnect()
                return
            }
            val nodes = listOf(main) + Threnody.personaIds().mapNotNull(Threnody::personaNode)
            val threads = nodes.map { n ->
                Thread {
                    val r = n.wakeSync(WAKE_MS)
                    Threnody.say("* woken: ${r.connected} of ${r.contacts} contacts connected")
                }.apply { start() }
            }
            threads.forEach { it.join() }
            // Let the event pump post the notifications.
            Thread.sleep(1500)
        } catch (e: Exception) {
            Threnody.say("! push sync: ${e.message}")
        } finally {
            waking = false
        }
    }

    /** The app left the screen: sleep after a grace period if still unseen. */
    fun backgrounded(ctx: Context) {
        if (!active(ctx)) return
        Threading.scheduleOnce(SLEEP_AFTER_S, TimeUnit.SECONDS) { sleepIfIdle(ctx) }
    }

    /**
     * Sleeps if nothing needs the node: shuts every node down and ends the
     * process, so nothing runs until the next wake-up or the user opens
     * the app. Never during a call, a wake-up, a scheduled send, or with
     * WireGuard tunnels on.
     */
    @Synchronized
    fun sleepIfIdle(ctx: Context) {
        if (!active(ctx) || Threnody.visible > 0 || waking || Scheduled.sending || Calls.current != null ||
            Privacy.tunnels(ctx)) return
        // A scheduled message is going out: look again once it has.
        if (Scheduled.inFlight()) {
            Threading.scheduleOnce(SCHEDULED_RETRY_S, TimeUnit.SECONDS) { sleepIfIdle(ctx) }
            return
        }
        // Scheduled messages still wake the phone to go out.
        Scheduled.arm(ctx)
        Threnody.say("* push: sleeping until woken")
        ctx.stopService(Intent(ctx, ThrenodyService::class.java))
        for (id in Threnody.personaIds()) Threnody.personaNode(id)?.shutdown()
        Threnody.running()?.shutdown()
        Runtime.getRuntime().exit(0)
    }
}

/** Receives endpoints and wake-ups from the UnifiedPush distributor. */
class ThrenodyPushService : PushService() {
    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        if (instance == Push.INSTANCE) Push.onEndpoint(applicationContext, endpoint)
    }

    override fun onMessage(message: PushMessage, instance: String) {
        // The content is random: a wake-up says only "come and look".
        if (instance == Push.INSTANCE) Push.onWake(applicationContext)
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        if (instance == Push.INSTANCE) Push.onGone(applicationContext, "registration failed ($reason)")
    }

    override fun onUnregistered(instance: String) {
        if (instance == Push.INSTANCE) Push.onGone(applicationContext, "unregistered by the distributor")
    }
}
