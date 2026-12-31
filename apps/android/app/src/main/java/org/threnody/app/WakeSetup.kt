package org.threnody.app

import android.app.Activity
import android.content.Context
import uniffi.threnody_ffi.ThrenodyNode

/**
 * The setup step for rings (calls that wake a sleeping phone, Appendix R,
 * *Rings*) and, in the household-mailbox setup, mailbox hints (Appendix H,
 * *Mailbox hints*). Neither has a silent default: the person chooses during
 * setup, after being told what each is, why it exists and what it reveals,
 * and can change it later in Settings › Connections.
 *
 * The decisions and texts live here, apart from Android, so unit tests
 * check them; [WakeSetupUi] shows them.
 */
object WakeSetup {
    /** One question of the step. */
    enum class Step { RING, HINTS }

    /** What a ring is and why it exists, before what it reveals. */
    const val RING_WHAT = "When Threnody sleeps to save battery, nothing is running to hear a call, so a call " +
        "to this phone would fail. A ring wakes this phone at once when someone calls: the caller asks the " +
        "mailbox that holds this phone's wake-up address to wake it (or wakes it directly, if it holds that " +
        "address), the phone comes online, and the call rings."

    /** The small household's reveal, said in the household-mailbox setup. */
    const val RING_HOUSEHOLD = "In a small household, a member's call usually goes to the mailbox over their own " +
        "connection to it, so your household's mailbox sees who is calling whom, as it already sees who writes " +
        "to whom."

    /** Where the choice can be changed later. */
    const val LATER = "You can change this later in Settings › Connections."

    /** What mailbox hints are, before what they reveal. */
    fun hintWhat(mailbox: String) = "Contacts outside your household can't wake this phone. With hints, the " +
        "contacts you choose can leave messages for you at $mailbox while you can't be reached, and $mailbox " +
        "wakes this phone as it does for your household."

    /**
     * The questions to ask now: rings only in builds with calls, once in
     * onboarding and once more in the household-mailbox setup (where the
     * person learns what the household's mailbox would see), so `ringAsked`
     * is that setup's own record; hints only in the household-mailbox setup,
     * where the mailbox to name is known. Never for an anonymous identity.
     */
    fun steps(
        callsBuiltIn: Boolean,
        ringAsked: Boolean,
        household: Boolean,
        hintsAsked: Boolean,
        persona: Boolean,
    ): List<Step> {
        if (persona) return emptyList()
        val out = mutableListOf<Step>()
        if (callsBuiltIn && !ringAsked) out += Step.RING
        if (household && !hintsAsked) out += Step.HINTS
        return out
    }

    /** The ring question's text: what, why, what it reveals, where to change it. */
    fun ringText(household: Boolean): String =
        listOfNotNull(RING_WHAT, Push.RING_TRADE, RING_HOUSEHOLD.takeIf { household }, LATER).joinToString("\n\n")

    /** The hint question's text, naming the household's mailbox. */
    fun hintText(mailbox: String): String = listOf(hintWhat(mailbox), Push.HINT_TRADE, LATER).joinToString("\n\n")

    /**
     * Said when calls may no longer wake this phone: contacts holding the
     * wake-up address hear it only when they next connect.
     */
    const val RING_OFF = "Calls won't wake this phone once each contact that holds its wake-up address has " +
        "connected again"

    /**
     * Whether choosing [after] (null: every approved contact) instead of
     * [before] leaves out someone who may hold the wake-up address: then a
     * new address is registered, so the old one stops working.
     */
    fun narrows(before: List<String>?, after: List<String>?): Boolean = when {
        after == null -> false
        before == null -> true
        else -> before.any { it !in after }
    }

    /** What the choice under "Who can wake this phone" did, said once it is made. */
    fun mailboxesSaved(refused: String?, chosen: Boolean, pushOn: Boolean, renewed: Boolean): String = when {
        refused != null -> "Not changed: $refused"
        !pushOn && chosen -> "Saved. Once push is on, only the chosen mailboxes can wake this phone"
        !pushOn -> "Saved. Once push is on, every approved contact holding a message for you can wake this phone"
        !chosen -> "Every approved contact can wake this phone"
        renewed -> "Only the chosen mailboxes can wake this phone. It gets a new wake-up address, and the old " +
            "one stops working; other contacts' messages wait until it next connects"
        else -> "Only the chosen mailboxes can wake this phone; other contacts' messages wait until it next connects"
    }

    /**
     * Whether the hint question was answered for [mailbox]: once the phone
     * is woken through another mailbox, hints would still name the old one,
     * so it is asked again.
     */
    fun hintsAskedFor(askedFor: String?, mailbox: String): Boolean = askedFor == mailbox

    /** The hint question's choices, in order, and what each sets. */
    val HINT_CHOICES = listOf("Nobody" to "nobody", "Every approved contact" to "everyone", "Choose contacts" to "chosen")

    /** The audience a choice of the hint question sets ("nobody" for anything out of range). */
    fun hintAudience(choice: Int): String = HINT_CHOICES.getOrNull(choice)?.second ?: "nobody"
}

/** Shows [WakeSetup]'s questions. */
object WakeSetupUi {
    private const val PREFS = "wake_setup"
    private const val RING_ASKED = "ring_asked"
    private const val HINTS_ASKED = "hints_asked"
    /** The mailbox the hint question was answered for (a fingerprint). */
    private const val HINTS_ASKED_FOR = "hints_asked_for"
    private const val HOUSEHOLD_RING_ASKED = "household_ring_asked"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun ringAsked(ctx: Context) = prefs(ctx).getBoolean(RING_ASKED, false)

    /**
     * The onboarding step: asks about rings once, if not yet asked. Returns
     * whether it asked (so the first-run sequence shows one dialog at a time).
     */
    fun onboarding(a: Activity, node: ThrenodyNode?): Boolean {
        val steps = WakeSetup.steps(
            uniffi.threnody_ffi.callsBuiltIn(), ringAsked(a), household = false, hintsAsked = true, persona = false,
        )
        if (steps.isEmpty() || a.isFinishing) return false
        run(a, node, steps, null) {}
        return true
    }

    /**
     * The household-mailbox setup's step, once `mailbox` (a fingerprint) is
     * chosen to wake this phone: rings, then hints naming that mailbox.
     */
    fun household(a: Activity, node: ThrenodyNode, mailbox: String, done: () -> Unit = {}) {
        // Before the mailbox was recorded, an answer counts for the mailbox
        // hints already name.
        val askedFor = prefs(a).getString(HINTS_ASKED_FOR, null)
            ?: Push.hintMailbox(a).takeIf { prefs(a).getBoolean(HINTS_ASKED, false) }
        val steps = WakeSetup.steps(
            uniffi.threnody_ffi.callsBuiltIn(), prefs(a).getBoolean(HOUSEHOLD_RING_ASKED, false), household = true,
            hintsAsked = WakeSetup.hintsAskedFor(askedFor, mailbox), persona = false,
        )
        run(a, node, steps, mailbox, done)
    }

    private fun hintsAnswered(a: Activity, mailbox: String) {
        prefs(a).edit().putBoolean(HINTS_ASKED, true).putString(HINTS_ASKED_FOR, mailbox).apply()
    }

    private fun run(a: Activity, node: ThrenodyNode?, steps: List<WakeSetup.Step>, mailbox: String?, done: () -> Unit) {
        val step = steps.firstOrNull() ?: return done()
        val rest = steps.drop(1)
        val next = { run(a, node, rest, mailbox, done) }
        when (step) {
            WakeSetup.Step.RING -> SecureBuilder(a)
                .setTitle("Calls while this phone sleeps")
                .setMessage(WakeSetup.ringText(household = mailbox != null))
                .setPositiveButton("Let calls wake it") { _, _ ->
                    asked(a, mailbox != null)
                    Push.setRing(a, node, true)
                    next()
                }
                .setNegativeButton("Don't") { _, _ ->
                    asked(a, mailbox != null)
                    Push.setRing(a, node, false)
                    next()
                }
                .setCancelable(false)
                .show()
            WakeSetup.Step.HINTS -> {
                val m = mailbox ?: return next()
                val n = node ?: return next()
                val name = Threnody.nameOf(n, m)
                SecureBuilder(a)
                    .setTitle("Messages from outside your household")
                    .setMessage(WakeSetup.hintText(name))
                    .setPositiveButton(WakeSetup.HINT_CHOICES[1].first) { _, _ ->
                        hintsAnswered(a, m)
                        Threading.background { Push.setHints(a, n, m, WakeSetup.hintAudience(1), emptyList()) }
                        next()
                    }
                    .setNegativeButton(WakeSetup.HINT_CHOICES[0].first) { _, _ ->
                        hintsAnswered(a, m)
                        Threading.background { Push.setHints(a, n, null, WakeSetup.hintAudience(0), emptyList()) }
                        next()
                    }
                    .setNeutralButton(WakeSetup.HINT_CHOICES[2].first) { _, _ ->
                        hintsAnswered(a, m)
                        chooseContacts(a, n, m, next)
                    }
                    .setCancelable(false)
                    .show()
            }
        }
    }

    /** The ring question was answered (in the household setup too: then onboarding needn't ask). */
    private fun asked(a: Activity, household: Boolean) {
        prefs(a).edit().putBoolean(RING_ASKED, true).apply {
            if (household) putBoolean(HOUSEHOLD_RING_ASKED, true)
        }.apply()
    }

    private fun chooseContacts(a: Activity, n: ThrenodyNode, mailbox: String, next: () -> Unit) {
        Threading.background {
            val contacts = n.contacts().filter { it.mutuallyApproved && !it.blocked && it.fingerprint != mailbox }
            a.runOnUiThread {
                val names = contacts.map { it.name ?: Threnody.short(it.fingerprint) }
                val on = BooleanArray(contacts.size)
                SecureBuilder(a)
                    .setTitle("Who is told")
                    .setMultiChoiceItems(names.toTypedArray(), on) { _, i, c -> on[i] = c }
                    .setPositiveButton("Only these") { _, _ ->
                        val pick = contacts.filterIndexed { i, _ -> on[i] }.map { it.fingerprint }
                        val audience = if (pick.isEmpty()) "nobody" else WakeSetup.hintAudience(2)
                        Threading.background { Push.setHints(a, n, mailbox.takeIf { pick.isNotEmpty() }, audience, pick) }
                        next()
                    }
                    .setCancelable(false)
                    .show()
            }
        }
    }
}
