package org.threnody.app

import android.app.Activity
import android.content.Context
import android.widget.Toast
import uniffi.threnody_ffi.FileInfo
import uniffi.threnody_ffi.FileOptions
import uniffi.threnody_ffi.HistoryEntry
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Forwarding and deleting messages, for the chat and its photo and video
 * viewer. `done` runs on the background thread, with whether it worked.
 */
class MessageActions(
    private val activity: Activity,
    private val node: ThrenodyNode,
    private val persona: String?,
    /** The chat the messages are in: a group, the notes to self, or else the contact's device. */
    private val device: String,
    private val group: String?,
    private val note: Boolean,
) {
    private fun attempt(what: String, f: () -> Unit): Boolean = try {
        f()
        true
    } catch (e: Exception) {
        toast("Couldn't $what: ${e.message}")
        false
    }

    private fun toast(text: String) = activity.runOnUiThread {
        Toast.makeText(activity, text, Toast.LENGTH_LONG).show()
    }

    /** Whether these are our own messages to a contact, which can be deleted for them too. */
    fun canDeleteForEveryone(entries: List<HistoryEntry>): Boolean =
        group == null && !note && entries.all { it.outgoing && it.id != 0uL && it.device == node.deviceFingerprint() }

    fun delete(entries: List<HistoryEntry>, everyone: Boolean, noTrace: Boolean, done: (Boolean) -> Unit) = Threading.background {
        val ok = attempt("delete") {
            when {
                note -> entries.forEach { node.deleteNote(it.atMs, it.device) }
                group != null -> entries.forEach { node.deleteGroupEntry(group, it.atMs, it.device) }
                entries.all { it.id != 0uL } -> node.deleteMessages(device, entries.map { it.id }, everyone, noTrace)
                else -> entries.forEach { node.deleteEntry(device, it.atMs, it.device) }
            }
        }
        if (ok) {
            entries.forEach { Media.forget(activity, it.file?.location) }
            if (everyone) toast(
                if (noTrace) "Deleted without a trace where it hadn't been seen yet. Anyone who saw it sees “This message was deleted”."
                else "Deleted. They see “This message was deleted” in its place."
            )
        }
        done(ok)
    }

    /** Forwards messages (a whole album) to a chat the user picks, marked as forwarded. */
    fun forward(entries: List<HistoryEntry>, done: (Boolean) -> Unit = {}) = Threading.background {
        data class Target(val title: String, val send: (HistoryEntry) -> Unit)
        fun options(f: FileInfo, e: HistoryEntry) = FileOptions(f.sensitive, e.text, 0uL, f.clip, true)
        val targets = mutableListOf<Target>()
        val listed = attempt("forward") {
            targets += Target("Note to self") { e ->
                val f = e.file
                if (f == null) node.writeNote(e.text, null, null)
                else node.addNoteFile(f.name, f.size, copyOf(f).second, options(f, e))
            }
            for (c in Threnody.conversations(node, persona).filter { it.accepted && !it.blocked }) {
                targets += Target(c.title) { e ->
                    val f = e.file
                    if (f == null) node.forwardText(c.device, e.text)
                    else copyOf(f).let { (data, loc) -> node.sendFile(c.device, f.name, data, loc, options(f, e)) }
                }
            }
            for (g in node.groups()) {
                targets += Target(g.name) { e ->
                    val f = e.file
                    if (f == null) node.forwardGroupText(g.id, e.text)
                    else copyOf(f).let { (data, loc) -> node.sendGroupFile(g.id, f.name, data, loc, options(f, e)) }
                }
            }
        }
        if (listed) activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
            SecureBuilder(activity)
                .setTitle("Forward to")
                .setItems(targets.map { it.title }.toTypedArray()) { _, i ->
                    Threading.background {
                        val ok = attempt("forward") { entries.forEach { targets[i].send(it) } }
                        if (ok) toast("Forwarded to ${targets[i].title}")
                        done(ok)
                    }
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }

    /**
     * A file's bytes, and where the forwarded copy is kept: a private copy,
     * so deleting one message never takes another's file.
     */
    private fun copyOf(f: FileInfo): Pair<ByteArray, String?> {
        if (f.size > node.maxFileSize()) throw IllegalStateException("files this large can't be forwarded yet")
        val l = f.location ?: throw IllegalStateException("that file isn't on this device")
        val data = Media.read(activity, l, Long.MAX_VALUE) ?: throw IllegalStateException("that file is gone")
        return data to (Media.savePrivate(activity, f.name, data, persona) ?: f.location)
    }

    companion object {
        /** What the copy in Downloads means, if it needs asking about first. */
        fun saveWarning(sensitive: Boolean, disappearing: Boolean): String? = when {
            sensitive -> "This was sent as sensitive. "
            disappearing -> "This message disappears. "
            else -> null
        }?.plus("The copy in Downloads stays after the message is gone, and any app with access to your files can read it.")

        /** Runs `save`, after asking if [saveWarning] has something to say. */
        fun confirmSave(ctx: Context, sensitive: Boolean, disappearing: Boolean, save: () -> Unit) {
            val warning = saveWarning(sensitive, disappearing) ?: return save()
            SecureBuilder(ctx)
                .setTitle("Save to Downloads?")
                .setMessage(warning)
                .setPositiveButton("Save") { _, _ -> save() }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }
}
