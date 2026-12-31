package org.threnody.app

import android.Manifest
import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Person
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.RingtoneManager
import android.os.Build
import android.os.SystemClock
import android.widget.Toast
import uniffi.threnody_ffi.NodeEvent
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Calls (Appendix Q). The node runs the call and its audio (WebRTC on the
 * microphone and earpiece or speaker); this keeps track of the one call,
 * routes its audio, rings for incoming ones and opens [CallActivity], which
 * runs the camera ([CallCamera]) and shows the video. The system knows of
 * each call through [Telecom] (car audio, headset buttons, phone calls
 * putting ours on hold), where it allows that. A group call (up to
 * eight people in a group) is a call too, with [Call.group] set: it rings
 * as an invitation to join, and its screen shows everyone's video.
 */
object Calls {
    /** The call in progress, as the screen shows it. */
    data class Call(
        val node: ThrenodyNode,
        val persona: String?,
        val id: ULong,
        val peer: String,
        val title: String,
        val outgoing: Boolean,
        /**
         * "reaching", "waking" (reaching, and their sleeping phone is being woken for the call),
         * "calling", "ringing", "incoming", "connecting", "connected", "interrupted".
         */
        val state: String,
        /** When audio connected ([SystemClock.elapsedRealtime]), 0 before. */
        val since: Long = 0,
        val muted: Boolean = false,
        val speaker: Boolean = false,
        /** We send video (the camera runs while the call screen is open). */
        val video: Boolean = false,
        /** They say they send video. */
        val peerVideo: Boolean = false,
        /** Which camera we send: the front one, or the back one. */
        val frontCamera: Boolean = true,
        /** A group call's group (hex id); null for a call with one contact. */
        val group: String? = null,
        /** A group call's other participants (device fingerprints), and whether each sends video. */
        val members: Map<String, Boolean> = emptyMap(),
        /** Where the user chose to hear the call ([Output.key]); null lets the app pick. */
        val output: String? = null,
        /** What's wrong with the connection, to show on the call screen; null when it's fine. */
        val quality: String? = null,
    )

    /** Somewhere a call can be heard: the phone held to an ear, the speaker, a headset. */
    data class Output(val key: String, val label: String)

    @Volatile var current: Call? = null
        private set

    /** Why the last call ended, for the screen to show as it closes. */
    @Volatile var ended: String? = null
        private set

    private val listeners = java.util.concurrent.CopyOnWriteArrayList<() -> Unit>()

    fun listen(l: () -> Unit): () -> Unit {
        listeners.add(l)
        return { listeners.remove(l) }
    }

    private fun changed() {
        earSensor()
        ringback()
        listeners.forEach { it() }
    }

    /** The ringback tone, while it plays. */
    private var ringTone: android.media.ToneGenerator? = null

    /**
     * Plays the ringback tone while our call rings at the other end (for a
     * group call, until someone joins), as a phone does: without it, a
     * call that's ringing sounded the same as one that wasn't going
     * anywhere. In the call's own audio, so it comes from wherever the
     * call will.
     */
    @Synchronized
    private fun ringback() {
        val c = current
        val want = c != null && c.outgoing &&
            (c.state == "ringing" || (c.group != null && c.state == "calling"))
        if (want && ringTone == null) {
            ringTone = try {
                android.media.ToneGenerator(AudioManager.STREAM_VOICE_CALL, 70).also {
                    it.startTone(android.media.ToneGenerator.TONE_SUP_RINGTONE)
                }
            } catch (e: Exception) {
                Threnody.say("! ringback: ${e.javaClass.simpleName}")
                null
            }
        } else if (!want && ringTone != null) {
            ringTone?.let {
                try { it.stopTone() } catch (_: Exception) {}
                it.release()
            }
            ringTone = null
        }
    }

    /** A short tone in the call's audio (see the callers). */
    private fun cue(tone: Int) {
        try {
            val g = android.media.ToneGenerator(AudioManager.STREAM_VOICE_CALL, 60)
            g.startTone(tone, 150)
            android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({ g.release() }, 400)
        } catch (e: Exception) {
            // Some devices refuse a tone generator now and then: no cue.
            Threnody.say("! call tone: ${e.javaClass.simpleName}")
        }
    }

    /** The app's context while a call runs, for [earSensor]. */
    @Volatile private var appContext: Context? = null

    /** Turns the screen off while the phone is held to an ear (see [earSensor]). */
    private var proximity: android.os.PowerManager.WakeLock? = null

    /**
     * Whether the call's sound comes from the earpiece, so the phone is
     * likely held to an ear: answered and audio only, both ways, with no
     * speaker and no headset. Not while ringing (the screen is how you
     * answer), nor with video either way (the screen is the call).
     */
    private fun atEar(ctx: Context): Boolean {
        val c = current ?: return false
        if (c.state == "incoming" || c.video || c.peerVideo) return false
        if (c.members.values.any { it }) return false
        return outputNow(ctx) == "earpiece"
    }

    /**
     * Holds the proximity wake lock while the phone is likely at an ear:
     * the system turns the screen off, and ignores touches, while
     * something is close to the sensor, so a cheek can't press Mute or
     * Hang up. Self-managed calls (ours) don't get this from the system
     * phone app. Run on every change of the call and of where its audio
     * goes, wherever the user is in the app.
     */
    @Synchronized
    private fun earSensor() {
        val ctx = appContext ?: return
        val want = atEar(ctx)
        val held = proximity?.isHeld == true
        if (want && !held) {
            val pm = ctx.getSystemService(android.os.PowerManager::class.java) ?: return
            if (!pm.isWakeLockLevelSupported(android.os.PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) return
            proximity = (proximity ?: pm.newWakeLock(
                android.os.PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK, "threnody:call-proximity",
            ).apply { setReferenceCounted(false) }).also {
                try { it.acquire(4 * 60 * 60 * 1000L) } catch (e: Exception) {
                    Threnody.say("! proximity: ${e.javaClass.simpleName}")
                }
            }
        } else if (!want && held) {
            // Wait for the phone to leave the ear before the screen comes
            // back, or it lights up against the cheek.
            try {
                proximity?.release(android.os.PowerManager.RELEASE_FLAG_WAIT_FOR_NO_PROXIMITY)
            } catch (e: Exception) {
                Threnody.say("! proximity: ${e.javaClass.simpleName}")
            }
        }
    }

    private val reactionListeners = java.util.concurrent.CopyOnWriteArrayList<(String) -> Unit>()

    /** Emoji to float over the video: the peer's, and ours as we send them. */
    fun listenReactions(l: (String) -> Unit): () -> Unit {
        reactionListeners.add(l)
        return { reactionListeners.remove(l) }
    }

    /** Floats `emoji` over both sides' video (calls with one contact only). */
    fun react(ctx: Context, emoji: String) {
        val c = current?.takeIf { (it.state == "connected" || it.state == "interrupted") && it.group == null } ?: return
        EmojiPicker.remember(ctx, emoji)
        reactionListeners.forEach { it(emoji) }
        Threading.background {
            try { c.node.sendCallReaction(emoji) } catch (e: Exception) { Threnody.say("! reaction: ${e.message}") }
        }
    }

    /**
     * Hands WebRTC what it needs before the node opens: loading the library
     * through Android (not only JNA) runs WebRTC's own JNI_OnLoad, which
     * keeps the JavaVM; ContextUtils gives its audio the app context.
     */
    fun prepare(ctx: Context) {
        try {
            System.loadLibrary("threnody_ffi")
            livekit.org.webrtc.ContextUtils.initialize(ctx.applicationContext)
        } catch (e: Throwable) {
            Threnody.say("! calls unavailable: ${e.message}")
        }
    }

    fun hasMicrophone(ctx: Context) =
        ctx.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    /** The permissions a call needs: the microphone, and the camera for video. */
    private fun missing(ctx: Context, video: Boolean) =
        listOfNotNull(
            Manifest.permission.RECORD_AUDIO,
            Manifest.permission.CAMERA.takeIf { video },
        ).filter { ctx.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }

    /** Calls a contact, with our camera on if `video` (asking for permissions first if need be). */
    fun start(a: Activity, node: ThrenodyNode, persona: String?, device: String, title: String, video: Boolean = false) {
        if (current != null) return Toast.makeText(a, "You're already in a call.", Toast.LENGTH_SHORT).show()
        val need = missing(a, video)
        if (need.isNotEmpty()) {
            pendingCall = { start(a, node, persona, device, title, video) }
            return a.requestPermissions(need.toTypedArray(), MICROPHONE)
        }
        // The screen shows at once: without a session, reaching them first
        // can take a while (the node gives up after 45 s).
        ended = null
        val mine = ++attempt
        current = Call(node, persona, REACHING, device, title, outgoing = true, state = "reaching", video = video,
            speaker = video && headset(a) == null)
        inCall(a, true)
        Telecom.outgoing(a, video)
        changed()
        a.startActivity(Intent(a, CallActivity::class.java))
        Threading.background {
            val id = try { node.startCall(device, video) } catch (e: Exception) {
                Threnody.say("! call ${Threnody.short(device)}: ${e.message}")
                synchronized(early) { early.clear() }
                if (attempt == mine && current?.id == REACHING) {
                    current = null
                    ended = "Couldn't reach $title"
                    Telecom.ended(android.telecom.DisconnectCause.ERROR)
                    inCall(a, false)
                    ongoing(a)
                    changed()
                    a.runOnUiThread { Toast.makeText(a, "Couldn't call $title: ${e.message}", Toast.LENGTH_LONG).show() }
                }
                return@background
            }
            val held = synchronized(early) {
                val now = current?.takeIf { it.id == REACHING && attempt == mine }
                if (now != null) current = now.copy(id = id, state = "calling")
                early.filter { callOf(it) == id }.also { early.clear() }.takeIf { now != null }
            }
            if (held == null) {
                // Hung up while we were reaching them.
                node.hangupCall(id)
                return@background
            }
            changed()
            held.forEach { onEvent(a.applicationContext, node, persona, it) }
        }
    }

    /**
     * Starts a call in `group` (hex id), named `title`, ringing every other
     * member; we relay for members without a session of their own.
     */
    fun startGroup(a: Activity, node: ThrenodyNode, persona: String?, group: String, title: String, video: Boolean = false) {
        if (current != null) return Toast.makeText(a, "You're already in a call.", Toast.LENGTH_SHORT).show()
        val need = missing(a, video)
        if (need.isNotEmpty()) {
            pendingCall = { startGroup(a, node, persona, group, title, video) }
            return a.requestPermissions(need.toTypedArray(), MICROPHONE)
        }
        ended = null
        val id = try { node.startGroupCall(group, video) } catch (e: Exception) {
            Threnody.say("! group call: ${e.message}")
            return Toast.makeText(a, "Couldn't start the call: ${e.message}", Toast.LENGTH_LONG).show()
        }
        current = Call(node, persona, id, group, title, outgoing = true, state = "calling", video = video,
            speaker = video && headset(a) == null, group = group)
        inCall(a, true)
        Telecom.outgoing(a, video)
        changed()
        a.startActivity(Intent(a, CallActivity::class.java))
    }

    /** The id of a call still reaching its peer (no node call yet). */
    private const val REACHING: ULong = 0u

    /** Counts calls placed, so a slow reach can tell whether it's still the one shown. */
    @Volatile private var attempt = 0

    /** A call waiting on the microphone permission. */
    private var pendingCall: (() -> Unit)? = null
    const val MICROPHONE = 7

    /** From an activity's onRequestPermissionsResult. */
    fun permissionResult(code: Int, results: IntArray) {
        if (code != MICROPHONE) return
        val run = pendingCall
        pendingCall = null
        if (results.isNotEmpty() && results.all { it == PackageManager.PERMISSION_GRANTED }) run?.invoke()
    }

    /** Answers the incoming call, with our camera on if `video`. */
    fun answer(a: Activity, video: Boolean = false) {
        current?.takeIf { it.state == "incoming" } ?: return
        val need = missing(a, video)
        if (need.isNotEmpty()) {
            pendingCall = { answer(a, video) }
            return a.requestPermissions(need.toTypedArray(), MICROPHONE)
        }
        answerNow(a, video)
    }

    /**
     * Answered from a headset, a car or a watch (through [Telecom]): with
     * the microphone already allowed, at once, without the camera if it
     * isn't; else the call screen opens to ask.
     */
    fun answerFromSystem(ctx: Context, video: Boolean) {
        current?.takeIf { it.state == "incoming" } ?: return
        if (missing(ctx, false).isNotEmpty()) {
            ctx.startActivity(Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        }
        answerNow(ctx, video && missing(ctx, true).isEmpty())
    }

    private fun answerNow(ctx: Context, video: Boolean) {
        val c = current?.takeIf { it.state == "incoming" } ?: return
        cancelRinging(ctx)
        Threading.background {
            try {
                if (c.group != null) c.node.joinGroupCall(c.id, video) else c.node.answerCall(c.id, video)
                current = c.copy(state = "connecting", video = video, speaker = video && headset(ctx) == null)
                inCall(ctx, true)
                Telecom.answered()
            } catch (e: Exception) {
                Threnody.say("! answer: ${e.message}")
            }
            changed()
        }
    }

    /** The system rang an incoming call through [Telecom]: our ringing shows it. */
    fun showRinging(ctx: Context) = ring(ctx)

    /** A phone call took over (or gave the call back): ours goes quiet meanwhile. */
    @Volatile private var held = false

    fun hold(on: Boolean) {
        val c = current ?: return
        held = on
        Threading.background { c.node.setCallMuted(on || c.muted) }
    }

    /** Telecom changed the route or mute (a car, a headset button): show it. */
    fun systemRoute(speaker: Boolean, muted: Boolean) {
        val c = current ?: return
        if (c.speaker == speaker && c.muted == muted) return
        current = c.copy(speaker = speaker, muted = muted)
        if (muted != c.muted) Threading.background { c.node.setCallMuted(muted || held) }
        changed()
    }

    /** Telecom holds the call now: it routes the audio, not us. */
    fun handOverAudio(ctx: Context) {
        val am = ctx.getSystemService(AudioManager::class.java) ?: return
        deviceWatch?.let { am.unregisterAudioDeviceCallback(it) }
        deviceWatch = null
        unroute(am)
        route(ctx)
    }

    /** Hangs up, declines or cancels the current call. */
    fun hangUp(ctx: Context) {
        val c = current ?: return
        if (c.id == REACHING) {
            // No call in the node yet: `start` hangs it up if it gets one.
            current = null
            ended = "Call ended"
            Telecom.ended(android.telecom.DisconnectCause.LOCAL)
            inCall(ctx, false)
            ongoing(ctx)
            return changed()
        }
        Threading.background { if (c.group != null) c.node.leaveGroupCall() else c.node.hangupCall(c.id) }
        cancelRinging(ctx)
    }

    /**
     * Erasing: the node is going away, so no event will end the call. Ends
     * it here, and Telecom's account with it, as on a fresh install.
     */
    fun forget(ctx: Context) {
        current?.let { c -> runCatching { if (c.group != null) c.node.leaveGroupCall() else c.node.hangupCall(c.id) } }
        current = null
        ended = null
        cancelRinging(ctx)
        inCall(ctx, false)
        Telecom.forget(ctx)
        changed()
    }

    fun setMuted(muted: Boolean) {
        val c = current ?: return
        current = c.copy(muted = muted)
        Threading.background { c.node.setCallMuted(muted || held) }
        changed()
    }

    /** Turns our camera on or off (asking for it first if need be); the peer is told. */
    fun setVideo(a: Activity, on: Boolean) {
        val c = current ?: return
        if (on && missing(a, true).isNotEmpty()) {
            pendingCall = { setVideo(a, true) }
            return a.requestPermissions(missing(a, true).toTypedArray(), MICROPHONE)
        }
        current = c.copy(video = on)
        Telecom.video(on)
        Threading.background {
            try {
                if (c.group != null) c.node.setGroupCallVideo(on) else c.node.setCallVideo(on)
            } catch (e: Exception) { Threnody.say("! video: ${e.message}") }
        }
        // Video is for a speaker (or a headset), not an ear.
        if (on && !c.speaker && headset(a) == null) setSpeaker(a, true)
        changed()
    }

    /**
     * The call screen left (or came back): the camera stops with it, so the
     * peer is told our video paused, rather than seeing a frozen picture.
     * Whether we want video ([Call.video]) doesn't change.
     */
    fun pauseVideo(paused: Boolean) {
        val c = current?.takeIf { it.video && it.state != "incoming" } ?: return
        Threading.background {
            try {
                if (c.group != null) c.node.setGroupCallVideo(!paused) else c.node.setCallVideo(!paused)
            } catch (_: Exception) {}
        }
    }

    /** Switches between the front and back cameras (the call screen restarts the camera). */
    fun switchCamera() {
        val c = current ?: return
        current = c.copy(frontCamera = !c.frontCamera)
        changed()
    }

    fun setSpeaker(ctx: Context, on: Boolean) {
        val c = current ?: return
        current = c.copy(speaker = on, output = if (on) "speaker" else null)
        route(ctx)
        changed()
    }

    /**
     * Events for a one-to-one call that came while we were still waiting
     * for [start]'s call to have an id: they may be that call's. Over a
     * session already open, its ringing (or busy) answer can come back
     * before the id does, and then the ringback tone never played.
     */
    private val early = mutableListOf<NodeEvent>()

    private fun callOf(e: NodeEvent): ULong? = when (e) {
        is NodeEvent.CallRinging -> e.call
        is NodeEvent.CallStarted -> e.call
        is NodeEvent.CallEnded -> e.call
        else -> null
    }

    /** Call events from a node's event thread (the main identity's or a persona's). */
    fun onEvent(ctx: Context, node: ThrenodyNode, persona: String?, e: NodeEvent) {
        callOf(e)?.let { id ->
            synchronized(early) {
                if (current?.id == REACHING && id != REACHING) {
                    early.add(e)
                    return
                }
            }
        }
        when (e) {
            is NodeEvent.CallIncoming -> {
                ended = null
                current = Call(node, persona, e.call, e.peer, Threnody.nameOf(node, e.peer), outgoing = false,
                    state = "incoming", peerVideo = e.video)
                // Telecom asks us to ring (onShowIncomingCallUi) when it takes the call.
                if (!Telecom.incoming(ctx, e.video)) ring(ctx)
            }
            is NodeEvent.GroupCallRinging -> {
                if (current != null) return
                ended = null
                val name = try { node.groups().firstOrNull { it.id == e.group }?.name } catch (_: Exception) { null }
                current = Call(node, persona, e.call, e.group, name ?: "Group", outgoing = false,
                    state = "incoming", group = e.group, members = mapOf(e.from to false))
                if (!Telecom.incoming(ctx, false)) ring(ctx)
            }
            is NodeEvent.GroupCallMember -> update(e.call) {
                // Whether a newcomer sends video is the node's to say.
                val sends = try {
                    node.currentGroupCall()?.participants?.firstOrNull { p -> p.device == e.device }?.video
                } catch (_: Exception) { null }
                val members = if (e.joined) it.members + (e.device to (sends ?: it.members[e.device] ?: false))
                    else it.members - e.device
                // Someone joined the call we started: it's under way.
                val state = if (e.joined && it.state == "calling") "connecting" else it.state
                if (state != it.state) Telecom.answered()
                it.copy(members = members, state = state)
            }
            is NodeEvent.GroupCallVideo -> update(e.call) { it.copy(members = it.members + (e.device to e.video)) }
            is NodeEvent.GroupCallEnded -> {
                val c = current?.takeIf { it.id == e.call } ?: return
                current = null
                cancelRinging(ctx)
                Telecom.ended(if (c.state == "incoming") android.telecom.DisconnectCause.MISSED
                    else android.telecom.DisconnectCause.LOCAL)
                ongoing(ctx)
                inCall(ctx, false)
                ended = if (c.state == "incoming") "Missed group call" else "Call ended"
                if (c.state == "incoming") missed(ctx, c)
            }
            is NodeEvent.CallRinging -> update(e.call) { it.copy(state = "ringing") }
            // Their phone sleeps, and a mailbox (or we) asked it to wake
            // for the call: the screen says so while we wait for it.
            is NodeEvent.CallWaking -> if (e.status == "rang") {
                update(REACHING) { if (it.state == "reaching") it.copy(state = "waking") else it }
            } else return
            is NodeEvent.CallStarted -> update(e.call) {
                Telecom.answered()
                it.copy(state = "connecting", peerVideo = e.peerVideo)
            }
            is NodeEvent.CallVideo -> update(e.call) { it.copy(peerVideo = e.video) }
            is NodeEvent.CallReaction -> if (current?.id == e.call) reactionListeners.forEach { it(e.emoji) }
            is NodeEvent.CallMedia -> update(e.call) {
                when (e.state) {
                    "connected" -> {
                        // The first time: a short tone, so someone with the
                        // phone at their ear (screen off) hears that it's up.
                        if (it.since == 0L) cue(android.media.ToneGenerator.TONE_PROP_ACK)
                        it.copy(state = "connected", since = if (it.since == 0L) SystemClock.elapsedRealtime() else it.since)
                    }
                    "interrupted" -> it.copy(state = "interrupted")
                    else -> it
                }
            }
            is NodeEvent.CallEnded -> {
                val c = current?.takeIf { it.id == e.call } ?: return
                current = null
                cancelRinging(ctx)
                Telecom.ended(when {
                    e.reason == "busy" -> android.telecom.DisconnectCause.BUSY
                    e.reason == "declined" && !e.byUs -> android.telecom.DisconnectCause.REMOTE
                    e.reason == "declined" -> android.telecom.DisconnectCause.REJECTED
                    e.reason == "failed" -> android.telecom.DisconnectCause.ERROR
                    e.reason.endsWith("elsewhere") -> android.telecom.DisconnectCause.ANSWERED_ELSEWHERE
                    c.since == 0L && !c.outgoing && !e.byUs -> android.telecom.DisconnectCause.MISSED
                    e.byUs -> android.telecom.DisconnectCause.LOCAL
                    else -> android.telecom.DisconnectCause.REMOTE
                })
                // They hung up, or it dropped, mid-call: a tone says so.
                if (c.since != 0L && !e.byUs) cue(android.media.ToneGenerator.TONE_PROP_PROMPT)
                ongoing(ctx)
                inCall(ctx, false)
                ended = when {
                    e.reason == "answered elsewhere" -> "Answered on another device"
                    e.reason == "declined elsewhere" -> "Declined on another device"
                    e.reason == "declined" && !e.byUs -> "Declined"
                    e.reason == "busy" -> "Busy"
                    e.reason == "unanswered" && !e.byUs -> "No answer"
                    e.reason == "failed" -> "Call failed"
                    c.since == 0L && !c.outgoing && !e.byUs -> "Missed call"
                    else -> "Call ended"
                }
                if (ended == "Missed call") missed(ctx, c)
            }
            else -> return
        }
        current?.takeIf { it.state == "connected" && e is NodeEvent.CallMedia }?.let {
            ongoing(ctx)
            logMedia(it)
        }
        changed()
    }

    /** How often the call's connection is checked (and every other time logged). */
    private const val QUALITY_EVERY_MS = 2500L

    /** The call whose media is being logged. */
    @Volatile private var logging: ULong = 0u

    /** For the diagnostics log, every 5 s while the call lasts: how its media moves (counts only). */
    private fun logMedia(c: Call) {
        if (logging == c.id) return
        logging = c.id
        Thread {
            var prev: uniffi.threnody_ffi.CallStats? = null
            var silent = 0
            var round = 0
            while (current?.id == c.id) {
                Thread.sleep(QUALITY_EVERY_MS)
                val s = try { c.node.callStats() } catch (_: Exception) { null } ?: break
                if (++round % 2 == 0) {
                    Threnody.say("* call media: sent ${s.sentDatagrams} datagrams, ${s.sentStream} in stream, " +
                        "${s.sendFailed} failed; got ${s.received}, ${s.rejected} rejected, ${s.dropped} dropped")
                    try { c.node.callMediaReport() } catch (_: Exception) { null }?.let { Threnody.say("* call quality: $it") }
                }
                val p = prev
                prev = s
                if (p == null) continue
                val got = (s.received - p.received).toLong()
                val lost = (s.rejected - p.rejected + s.dropped - p.dropped).toLong()
                val sent = (s.sentDatagrams - p.sentDatagrams + s.sentStream - p.sentStream).toLong()
                val failed = (s.sendFailed - p.sendFailed).toLong()
                silent = if (got == 0L) silent + 1 else 0
                val now = current?.takeIf { it.id == c.id } ?: break
                val quality = when {
                    now.state != "connected" -> null
                    silent >= 2 -> "Not hearing from them"
                    lost * 10 > got + lost || failed * 10 > sent + failed -> "Weak connection"
                    else -> null
                }
                if (quality != now.quality) {
                    update(c.id) { it.copy(quality = quality) }
                    changed()
                }
            }
        }.apply { isDaemon = true; name = "call-stats" }.start()
    }

    private fun update(id: ULong, f: (Call) -> Call) {
        current?.takeIf { it.id == id }?.let { current = f(it) }
    }

    /** Keeps Wi-Fi out of power saving while a call runs (honoured while the app is in front). */
    @Volatile private var wifiLock: android.net.wifi.WifiManager.WifiLock? = null

    /** Voice-call audio mode while a call runs (echo cancellation, earpiece), and the microphone kept. */
    private fun inCall(ctx: Context, on: Boolean) {
        appContext = if (on) ctx.applicationContext else null
        if (!on) {
            try {
                proximity?.takeIf { it.isHeld }?.release()
            } catch (_: Exception) {}
        }
        try {
            if (on && wifiLock == null) {
                val wm = ctx.applicationContext.getSystemService(android.net.wifi.WifiManager::class.java)
                wifiLock = wm?.createWifiLock(android.net.wifi.WifiManager.WIFI_MODE_FULL_LOW_LATENCY, "threnody-call")
                    ?.apply { setReferenceCounted(false); acquire() }
            } else if (!on) {
                wifiLock?.release()
                wifiLock = null
            }
        } catch (e: Exception) {
            Threnody.say("! wifi lock: ${e.javaClass.simpleName}")
        }
        try {
            ThrenodyService.inCall(ctx, on)
        } catch (e: Exception) {
            Threnody.say("! call service: ${e.javaClass.simpleName}")
        }
        val am = ctx.getSystemService(AudioManager::class.java) ?: return
        // While Telecom holds the call, it sets the audio mode and routes.
        if (!Telecom.active()) am.mode = if (on) AudioManager.MODE_IN_COMMUNICATION else AudioManager.MODE_NORMAL
        if (on && Telecom.active()) {
            route(ctx)
        } else if (on) {
            route(ctx)
            if (deviceWatch == null) {
                val app = ctx.applicationContext
                deviceWatch = object : AudioDeviceCallback() {
                    override fun onAudioDevicesAdded(added: Array<out AudioDeviceInfo>) = route(app)
                    override fun onAudioDevicesRemoved(removed: Array<out AudioDeviceInfo>) = route(app)
                }.also { am.registerAudioDeviceCallback(it, android.os.Handler(android.os.Looper.getMainLooper())) }
            }
        } else {
            deviceWatch?.let { am.unregisterAudioDeviceCallback(it) }
            deviceWatch = null
            unroute(am)
        }
        Threnody.updateStandby()
    }

    /** Headsets (Bluetooth, or a hearing aid) take a call's audio when connected, in this order. */
    private val HEADSETS = listOf(
        26, // AudioDeviceInfo.TYPE_BLE_HEADSET (API 31)
        AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
        AudioDeviceInfo.TYPE_HEARING_AID,
    )

    /** Watches headsets come and go while a call runs. */
    private var deviceWatch: AudioDeviceCallback? = null

    /** The connected headset a call's audio would go to, if any. */
    private fun headset(ctx: Context): AudioDeviceInfo? {
        val am = ctx.getSystemService(AudioManager::class.java) ?: return null
        val devices = if (Build.VERSION.SDK_INT >= 31) am.availableCommunicationDevices
            else am.getDevices(AudioManager.GET_DEVICES_OUTPUTS).toList()
        return HEADSETS.firstNotNullOfOrNull { t -> devices.firstOrNull { it.type == t } }
    }

    /** Where the call's audio was last sent, for the log. */
    @Volatile private var routedTo: String? = null

    /**
     * Sends the call's audio where it belongs now: the speaker if chosen,
     * else a connected headset, else the speaker for video or the
     * earpiece (or a wired headset). Runs again whenever a headset
     * connects or drops, so audio follows it without a gap to silence.
     */
    private fun route(ctx: Context) {
        try {
            routeNow(ctx)
        } finally {
            // A headset coming or going changes whether the phone is at an ear.
            earSensor()
        }
    }

    private fun routeNow(ctx: Context) {
        val c = current ?: return
        if (Telecom.active()) {
            val chosen = c.output
            if (chosen != null) Telecom.setOutput(chosen)
            else Telecom.speaker(c.speaker || (c.video && headset(ctx) == null))
            return
        }
        val am = ctx.getSystemService(AudioManager::class.java) ?: return
        if (c.output != null && routeChosen(am, c.output)) return
        val headset = if (c.speaker) null else headset(ctx)
        val speaker = c.speaker || (headset == null && c.video)
        val to = when {
            speaker -> "speaker"
            headset != null -> "dev:${headset.id}"
            else -> "earpiece"
        }
        try {
            if (Build.VERSION.SDK_INT >= 31) {
                val want = headset ?: if (speaker) {
                    am.availableCommunicationDevices.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                } else null
                if (want == null) am.clearCommunicationDevice()
                else if (am.communicationDevice?.id != want.id) am.setCommunicationDevice(want)
            } else {
                legacyRoute(am, speaker, headset?.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO)
            }
        } catch (e: Exception) {
            Threnody.say("! call audio: ${e.javaClass.simpleName}")
        }
        noteRoute(to)
    }

    private fun noteRoute(to: String) {
        if (to != routedTo) {
            routedTo = to
            Threnody.say("* call audio: ${if (to.startsWith("dev:")) "headset" else if (to.startsWith("bt:")) "Bluetooth" else to}")
        }
    }

    /**
     * Sends the audio where the user chose ([Output.key]); false when that
     * isn't there any more (a headset switched off), so the app picks.
     */
    private fun routeChosen(am: AudioManager, key: String): Boolean {
        try {
            if (Build.VERSION.SDK_INT >= 31) {
                val devs = am.availableCommunicationDevices
                val pick = when {
                    key == "speaker" -> devs.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                    key == "earpiece" -> devs.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE }
                    else -> devs.firstOrNull { "dev:${it.id}" == key }
                } ?: return false
                if (am.communicationDevice?.id != pick.id) am.setCommunicationDevice(pick)
            } else {
                when {
                    key == "speaker" -> legacyRoute(am, speaker = true, sco = false)
                    key == "earpiece" -> legacyRoute(am, speaker = false, sco = false)
                    else -> {
                        val d = am.getDevices(AudioManager.GET_DEVICES_OUTPUTS).firstOrNull { "dev:${it.id}" == key }
                            ?: return false
                        legacyRoute(am, speaker = false, sco = d.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO)
                    }
                }
            }
        } catch (e: Exception) {
            Threnody.say("! call audio: ${e.javaClass.simpleName}")
            return false
        }
        noteRoute(key)
        return true
    }

    /** Where the call can be heard now, the phone itself first. */
    fun outputs(ctx: Context): List<Output> {
        if (Telecom.active()) return Telecom.outputs()
        val am = ctx.getSystemService(AudioManager::class.java) ?: return emptyList()
        val list = mutableListOf<Output>()
        fun name(d: AudioDeviceInfo, fallback: String) =
            d.productName?.toString()?.takeIf { it.isNotBlank() && it != android.os.Build.MODEL } ?: fallback
        val devs = if (Build.VERSION.SDK_INT >= 31) am.availableCommunicationDevices
            else am.getDevices(AudioManager.GET_DEVICES_OUTPUTS).toList()
        for (d in devs) {
            when (d.type) {
                AudioDeviceInfo.TYPE_BUILTIN_EARPIECE -> list += Output("earpiece", "Phone")
                AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> list += Output("speaker", "Speaker")
                AudioDeviceInfo.TYPE_WIRED_HEADSET, AudioDeviceInfo.TYPE_WIRED_HEADPHONES,
                AudioDeviceInfo.TYPE_USB_HEADSET -> list += Output("dev:${d.id}", name(d, "Wired headset"))
                AudioDeviceInfo.TYPE_BLUETOOTH_SCO, 26 -> list += Output("dev:${d.id}", name(d, "Bluetooth"))
                AudioDeviceInfo.TYPE_HEARING_AID -> list += Output("dev:${d.id}", name(d, "Hearing aid"))
            }
        }
        if (list.none { it.key == "earpiece" } && Build.VERSION.SDK_INT < 31) list.add(0, Output("earpiece", "Phone"))
        return list.distinctBy { it.key }.distinctBy { it.label }
    }

    /** The [Output.key] the call is heard on now. */
    fun outputNow(ctx: Context): String? =
        if (Telecom.active()) Telecom.outputNow() else routedTo

    /** The user picked where to hear the call. */
    fun setOutput(ctx: Context, key: String) {
        val c = current ?: return
        current = c.copy(output = key, speaker = key == "speaker")
        route(ctx)
        changed()
    }

    /** Gives audio routing back to the system after a call. */
    private fun unroute(am: AudioManager) {
        routedTo = null
        try {
            if (Build.VERSION.SDK_INT >= 31) am.clearCommunicationDevice()
            else legacyRoute(am, speaker = false, sco = false)
        } catch (_: Exception) {}
    }

    /** Android 10 and 11: the speakerphone switch, and Bluetooth SCO by hand. */
    @Suppress("DEPRECATION")
    private fun legacyRoute(am: AudioManager, speaker: Boolean, sco: Boolean) {
        am.isSpeakerphoneOn = speaker
        if (sco && !am.isBluetoothScoOn) {
            am.startBluetoothSco()
            am.isBluetoothScoOn = true
        } else if (!sco && am.isBluetoothScoOn) {
            am.isBluetoothScoOn = false
            am.stopBluetoothSco()
        }
    }

    // ----- Notifications -----

    /** Rings with the phone's ringtone, as a ringtone (silent mode and Do Not Disturb apply). */
    private const val CHANNEL_RING = "calls_ring"
    private const val CHANNEL_MISSED = "calls_missed"
    private const val CHANNEL_ONGOING = "calls_in_progress"
    private const val ID_RINGING = 30
    private const val ID_MISSED = 31

    private fun channels(ctx: Context): NotificationManager {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        // The first test builds' channel, which only chimed.
        nm.deleteNotificationChannel("calls")
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_RING, "Incoming calls", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Rings for an incoming call"
                setSound(
                    RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE),
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build(),
                )
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 1000, 1000)
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_MISSED, "Missed calls", NotificationManager.IMPORTANCE_DEFAULT),
        )
        // Shown (not tucked away with the silent ones), but quiet.
        nm.deleteNotificationChannel("calls_ongoing")
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ONGOING, "Call in progress", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "While a call runs: back to it, or hang up"
                setSound(null, null)
                enableVibration(false)
            },
        )
        return nm
    }

    /** Rings: a full-screen call notification (the screen itself when unlocked and in use). */
    private fun ring(ctx: Context) {
        val c = current ?: return
        val open = PendingIntent.getActivity(
            ctx, 0, Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // Distinct request codes, so the voice and video answers stay two intents.
        fun answering(code: Int, video: Boolean) = PendingIntent.getActivity(
            ctx, code,
            Intent(ctx, CallActivity::class.java).setAction(CallActivity.ANSWER)
                .putExtra(CallActivity.VIDEO, video).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val answer = answering(1, false)
        val decline = PendingIntent.getBroadcast(
            ctx, 2, Intent(ctx, Decline::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // They call with video: answering from here turns our camera on too
        // (voice only stays one tap away).
        val video = c.group == null && c.peerVideo
        val answerVideo = answering(5, true)
        // Named while the phone is unlocked, if asked (see CallerId).
        val hide = hideCaller(ctx) && !CallerId.nameNow(ctx)
        val n = Notification.Builder(ctx, CHANNEL_RING)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(when {
                hide -> if (c.group != null) "Incoming group call" else "Incoming call"
                c.group != null -> "Group call in ${c.title}"
                else -> "${c.title} is calling"
            })
            .setContentText(when {
                c.group != null -> "Threnody group call"
                video -> "Threnody video call"
                else -> "Threnody voice call"
            })
            .apply {
                // A call notification (Android 12+): the system rings it as
                // a call, with Answer and Decline (on the lock screen too);
                // for a video call, Answer is the video one.
                if (Build.VERSION.SDK_INT >= 31) {
                    setStyle(
                        Notification.CallStyle.forIncomingCall(person(c, hide), decline, if (video) answerVideo else answer)
                            .setIsVideo(video),
                    )
                    if (video) addAction(action(ctx, R.drawable.ic_call, "Voice only", answer))
                } else {
                    addAction(action(ctx, R.drawable.ic_call_end, "Decline", decline))
                    addAction(action(ctx, R.drawable.ic_call, if (video) "Voice only" else "Answer", answer))
                    if (video) addAction(action(ctx, R.drawable.ic_videocam, "Video", answerVideo))
                }
            }
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public(ctx, "Incoming call"))
            .setCategory(Notification.CATEGORY_CALL)
            .setOnlyAlertOnce(quietUpdate)
            .setFullScreenIntent(open, true)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
        // Rings (and vibrates) over and over until answered or declined.
        n.flags = n.flags or Notification.FLAG_INSISTENT
        post(ctx, ID_RINGING, n)
        // Said aloud while unlocked, if asked; shown again (unnamed) when the
        // phone locks, named again when it unlocks. Showing it again doesn't
        // start the ringing over.
        CallerId.ringing(
            ctx,
            if (c.group != null) "Group call in ${c.title}" else "${c.title} is calling",
        ) { if (current?.state == "incoming") ringAgain(ctx) }
    }

    /**
     * While a call runs, the background service's notification is the
     * call's: the way back to the call screen, and Hang up (see
     * [callNotification]). This refreshes it, the timer once audio connects.
     */
    private fun ongoing(ctx: Context) = ThrenodyService.inCall(ctx, current != null)

    /**
     * The call's notification for the background service to show (null
     * when there's no call): ranked with calls (Android 12+), Hang up on it.
     */
    fun callNotification(ctx: Context): Notification? {
        val c = current?.takeIf { it.state != "incoming" } ?: return null
        channels(ctx)
        val open = PendingIntent.getActivity(
            ctx, 3, Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val hangUp = PendingIntent.getBroadcast(
            ctx, 4, Intent(ctx, Decline::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val hide = hideCaller(ctx)
        return Notification.Builder(ctx, CHANNEL_ONGOING)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(when {
                hide -> if (c.group != null) "Group call" else "Call in progress"
                c.group != null -> "Group call in ${c.title}"
                else -> "Call with ${c.title}"
            })
            .setContentText("Tap to return to the call")
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public(ctx, "Call in progress"))
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(open)
            .setOngoing(true)
            .apply {
                if (c.since != 0L) {
                    setUsesChronometer(true)
                    setWhen(System.currentTimeMillis() - (SystemClock.elapsedRealtime() - c.since))
                }
                if (Build.VERSION.SDK_INT >= 31) {
                    setStyle(Notification.CallStyle.forOngoingCall(person(c, hide), hangUp))
                } else {
                    addAction(Notification.Action.Builder(null, "Hang up", hangUp).build())
                }
            }
            .build()
    }

    /** Decline, from the ringing notification. */
    class Decline : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) = hangUp(ctx)
    }

    private fun cancelRinging(ctx: Context) {
        CallerId.stop()
        ctx.getSystemService(NotificationManager::class.java)?.cancel(ID_RINGING)
    }

    /** The ringing notification again, as the phone now is: it doesn't ring anew. */
    private fun ringAgain(ctx: Context) {
        quietUpdate = true
        try { ring(ctx) } finally { quietUpdate = false }
    }

    /** While [ringAgain] shows the ringing call again. */
    private var quietUpdate = false

    private fun missed(ctx: Context, c: Call) {
        val n = Notification.Builder(ctx, CHANNEL_MISSED)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(when {
                hideCaller(ctx) -> if (c.group != null) "Missed group call" else "Missed call"
                c.group != null -> "Missed group call in ${c.title}"
                else -> "Missed call from ${c.title}"
            })
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public(ctx, "Missed call"))
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_MISSED_CALL)
            .build()
        post(ctx, ID_MISSED, n)
    }

    private fun action(ctx: Context, icon: Int, label: String, intent: PendingIntent) =
        Notification.Action.Builder(android.graphics.drawable.Icon.createWithResource(ctx, icon), label, intent).build()

    /**
     * Whether call notifications keep quiet about who calls: with app lock
     * on (they show past the lock) or private notifications on, as message
     * notifications do.
     */
    private fun hideCaller(ctx: Context) = AppLock.enabled(ctx) || Privacy.privateNotifications(ctx)

    /**
     * Who a call notification names: when [hide], no one, a generic person
     * with no contact key or picture, so it says only that there's a call.
     */
    private fun person(c: Call, hide: Boolean) =
        Person.Builder().setName(if (hide) "Threnody" else c.title).build()

    /** On the lock screen: only that there's a call, not who. */
    private fun public(ctx: Context, text: String) = Notification.Builder(ctx, CHANNEL_MISSED)
        .setSmallIcon(R.drawable.ic_notification)
        .setContentTitle("Threnody")
        .setContentText(text)
        .build()

    private fun post(ctx: Context, id: Int, n: Notification) {
        try {
            channels(ctx).notify(id, n)
        } catch (_: SecurityException) {
            // Notifications not permitted: the call screen still opens in the app.
        }
    }
}
