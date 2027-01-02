package org.threnody.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.text.InputType
import android.text.format.DateUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.animation.AnimationUtils
import android.view.animation.LayoutAnimationController
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.graphics.drawable.ColorDrawable
import uniffi.threnody_ffi.DeviceInfo
import uniffi.threnody_ffi.FolderInfo
import uniffi.threnody_ffi.HistoryEntry
import uniffi.threnody_ffi.LinkInfo
import uniffi.threnody_ffi.LinkKind
import uniffi.threnody_ffi.ThrenodyNode
import uniffi.threnody_ffi.classifyLink
import uniffi.threnody_ffi.qrMatrix
import uniffi.threnody_ffi.qrMatrix

/** The conversation list, plus invites, adding contacts and device linking. */
class MainActivity : Activity() {

    private var node: ThrenodyNode? = null
    private lateinit var list: LinearLayout
    /** The built-in tabs; the user's folders, and the archive, come after. */
    private enum class Tab(val label: String) { All("All"), Chats("Chats"), Groups("Groups") }
    /** The tab shown: a built-in's name, "folder:<id>", or [ARCHIVED]. */
    private var tabKey = Tab.All.name
    private lateinit var tabBar: LinearLayout
    private var folders: List<FolderInfo> = emptyList()
    /** The chats each folder shows (chat keys). */
    private var folderChats: Map<ULong, Set<String>> = emptyMap()
    /** Every row from the last refresh, before the tab picks some. */
    private var allRows: List<Row> = emptyList()
    private lateinit var scroll: ScrollView
    private lateinit var emptyStateContainer: LinearLayout
    private var unsubscribe: (() -> Unit)? = null
    /** Search across every conversation: while it has a query, the list shows what it found. */
    private lateinit var search: SearchBox
    /** Bumped per search, so a slow one's results don't replace a newer one's. */
    private var searches = 0

    /** The way back to a call running elsewhere. */
    private val callBanner by lazy { CallBanner(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)

        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // A large title and the main menu; search is the pill below it, and
        // a new conversation the button at the foot.
        val bar = TopBar(this, null).apply {
            title.text = "Threnody"
            large()
            action(R.drawable.ic_more, "More") { more(it) }
        }
        lateinit var searchPill: View
        search = SearchBox(this, bar, "Search messages", stepper = false, query = ::find) {
            searchPill.visibility = View.VISIBLE
            refreshSoon()
        }
        searchPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(color(R.color.field), dp(28).toFloat())
            foreground = ripple()
            minimumHeight = dp(52)
            setPadding(dp(Design.lg), 0, dp(Design.lg), 0)
            isClickable = true
            isFocusable = true
            contentDescription = "Search messages"
            addView(android.widget.ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_search)
                imageTintList = android.content.res.ColorStateList.valueOf(color(R.color.muted))
            }, LinearLayout.LayoutParams(dp(24), dp(24)))
            addView(label("Search messages", Design.typeSubtitle, R.color.muted), LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply {
                marginStart = dp(Design.md)
            })
            setOnClickListener { v ->
                Design.lightHaptic(v)
                visibility = View.GONE
                search.open()
            }
        }

        // Empty state container (shown when no conversations)
        emptyStateContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(dp(Design.xl), dp(Design.xxl), dp(Design.xl), dp(Design.xxl))
        }

        // Conversation list (its foot clear of the New chat button)
        list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            clipToPadding = false
            setPadding(dp(Design.sm), dp(Design.xs), dp(Design.sm), dp(96))
        }

        // Scroll content container holds both list and empty state
        val scrollContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(list, MATCH_PARENT, WRAP_CONTENT)
            addView(emptyStateContainer, MATCH_PARENT, WRAP_CONTENT)
        }

        scroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            addView(scrollContent, MATCH_PARENT, WRAP_CONTENT)
        }

        tabKey = getSharedPreferences(UI_PREFS, MODE_PRIVATE).getString(TAB, null) ?: Tab.All.name
        tabBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(Design.lg), dp(Design.md), dp(Design.lg), dp(Design.sm))
        }
        drawTabs()

        // New chat: an extended button at the foot, where the thumb is.
        val newChat = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = rounded(color(R.color.accent_container), dp(18).toFloat())
            foreground = ripple()
            elevation = dp(3).toFloat()
            minimumHeight = dp(56)
            setPadding(dp(Design.lg), 0, dp(Design.xl - 4), 0)
            isClickable = true
            isFocusable = true
            contentDescription = "New conversation"
            addView(android.widget.ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_edit)
                imageTintList = android.content.res.ColorStateList.valueOf(color(R.color.on_accent_container))
            }, LinearLayout.LayoutParams(dp(24), dp(24)))
            addView(label("New chat", Design.typeSubtitle, R.color.on_accent_container, Design.weightBold), LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
                marginStart = dp(Design.md)
            })
            setOnClickListener { v -> Design.mediumHaptic(v); add(v) }
        }
        val listArea = android.widget.FrameLayout(this).apply {
            addView(scroll, android.widget.FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(newChat, android.widget.FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.END).apply {
                setMargins(0, 0, dp(Design.lg), dp(Design.lg))
            })
        }

        root.addView(bar, matchWrap)
        root.addView(searchPill, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
            setMargins(dp(Design.lg), dp(Design.xs), dp(Design.lg), 0)
        })
        root.addView(callBanner.view, matchWrap)
        root.addView(android.widget.HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            addView(tabBar)
        }, matchWrap)
        root.addView(listArea, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        setContentView(root)
        fitSystemBars(root, bar, listArea)

        // Woken by pushes: no permanent connection (and notification).
        if (!Push.active(this)) ThrenodyService.start(this)
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 3)
        }
        Threading.background {
            try {
                node = Threnody.start(this)
                refresh()
                // App lock comes on by itself where the phone has a screen lock.
                // Then, on a later start, staying reachable while closed.
                // Calls that wake this phone are the person's choice, asked
                // once during setup (no silent default).
                runOnUiThread {
                    if (!AppLockUi.firstRun(this) && !WakeSetupUi.onboarding(this, node)) Reachable.ask(this)
                }
            } catch (e: Exception) {
                runOnUiThread { failed("Couldn't start: ${e.message}") }
            }
        }
        if (savedInstanceState == null) handleLink(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleLink(intent)
    }

    override fun onStart() {
        super.onStart()
        Threnody.started(persona = false)
        ThrenodyService.clearLocked(this)
        unsubscribe = Threnody.subscribe { refreshSoon() }
        refreshSoon()
        callBanner.start()
        // "My invite" still showing: serve it to a tapping phone again.
        nfcInvite?.let { (dialog, link) -> if (dialog.isShowing) armNfc(dialog, link) }
    }

    override fun onStop() {
        Threnody.stopped(persona = false)
        unsubscribe?.invoke()
        callBanner.stop()
        // A stopped activity never answers taps.
        NfcShare.disarm(this)
        super.onStop()
    }

    /** Conversation row data with section info. */
    private data class Row(
        val title: String,
        val avatarKey: String,
        val preview: CharSequence,
        val atMs: Long,
        val connected: Boolean?,
        val open: () -> Unit,
        val manage: (() -> Unit)? = null,
        val section: Section = Section.Contacts,
        val isSectionHeader: Boolean = false,
        val sectionTitle: String? = null,
        /** The chat's key, for the main identity's chats (folders, pins, archive). */
        val chatKey: String? = null,
        val unread: Int = 0,
        /** Where it is among the pinned chats (-1: not pinned). */
        val pinned: Int = -1,
        val archived: Boolean = false,
        /** A group's picture (Appendix W), in place of its initial. */
        val picture: uniffi.threnody_ffi.PictureInfo? = null,
    ) {
        enum class Section { Requests, Invites, Contacts, Groups, Anonymous }
    }

    /** What the list last drew (see [shown]); null after a search or before the first draw. */
    private var lastShown: List<Any?>? = null

    /** A refresh is queued and hasn't started yet. */
    private val refreshQueued = java.util.concurrent.atomic.AtomicBoolean(false)
    /** Counts refreshes, so only the newest one is drawn. */
    private val refreshGen = java.util.concurrent.atomic.AtomicInteger(0)

    /**
     * Reloads on the worker thread, once for however many asks arrive
     * meanwhile: a burst of events (a backlog of messages arriving) would
     * otherwise rebuild the list once per message.
     */
    private fun refreshSoon() {
        if (refreshQueued.compareAndSet(false, true)) Threading.background {
            refreshQueued.set(false)
            refresh()
        }
    }

    /** Reloads the list (on the worker thread). */
    private fun refresh() {
        val gen = refreshGen.incrementAndGet()
        val n = node ?: return
        val all = Threnody.conversations(n).filter { !it.blocked }
        // Quiet hours follow the local time.
        n.setUtcOffset(java.util.TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 60_000)
        val unread = try { n.unreadCounts().associateBy { it.chat } } catch (_: Exception) { emptyMap() }
        val pinnedKeys = try { n.pinnedChats() } catch (_: Exception) { emptyList() }
        val archivedKeys = try { n.archivedChats().toSet() } catch (_: Exception) { emptySet() }
        val fl = try { n.folders() } catch (_: Exception) { emptyList() }
        val fc = fl.associate { f -> f.id to (try { n.folderChats(f.id).toSet() } catch (_: Exception) { emptySet() }) }

        val rows = mutableListOf<Row>()

        // Section: Message Requests
        val requests = all.filter { !it.accepted }.mapNotNull { c ->
            val last = try { n.history(c.device, 1u).lastOrNull() } catch (_: Exception) { null } ?: return@mapNotNull null
            Row(c.title, c.key, "Message request · tap to review", Long.MAX_VALUE, null,
                open = { openChat(c.key, c.device) }, section = Row.Section.Requests)
        }
        if (requests.isNotEmpty()) {
            rows.add(Row("", "", "", 0, null, {}, isSectionHeader = true, sectionTitle = "Message requests", section = Row.Section.Requests))
            rows.addAll(requests)
        }

        // Section: Group Invitations
        val invites = n.groupInvites().map { i ->
            Row(i.name, i.group, "${Threnody.nameOf(n, i.from)} invites you", Long.MAX_VALUE, null,
                open = { openGroup(i.group, inviter = i.from) }, section = Row.Section.Invites)
        }
        if (invites.isNotEmpty()) {
            rows.add(Row("", "", "", 0, null, {}, isSectionHeader = true, sectionTitle = "Invitations", section = Row.Section.Invites))
            rows.addAll(invites)
        }

        // Section: Contacts
        val notes = try { n.noteHistory(1u).lastOrNull() } catch (_: Exception) { null }
        val noteDraft = try { n.noteDraft() } catch (_: Exception) { "" }
        val noteRow = Row("Note to self", "notes",
            if (noteDraft.isNotEmpty()) "Draft: $noteDraft" else notes?.let { preview(it) } ?: "Notes on all your devices",
            notes?.atMs?.toLong() ?: 0, null, open = { openNote() },
            manage = { manage(n, "Note to self", null, null, "notes") },
            section = Row.Section.Contacts, chatKey = "notes")
        val contacts = listOf(noteRow) + all.filter { it.accepted }.map { c ->
            val last = try { n.history(c.device, 1u).lastOrNull() } catch (_: Exception) { null }
            val draft = try { n.draft(c.device) } catch (_: Exception) { "" }
            Row(c.title, c.key, if (draft.isNotEmpty()) "Draft: $draft" else last?.let { (if (it.outgoing && it.notice == null) "You: " else "") + preview(it) } ?: status(c),
                last?.atMs?.toLong() ?: 0, c.connected,
                open = { openChat(c.key, c.device) },
                manage = { manage(n, c.title, c.device, null, c.key) },
                section = Row.Section.Contacts, chatKey = c.key)
        }
        if (contacts.isNotEmpty()) {
            rows.add(Row("", "", "", 0, null, {}, isSectionHeader = true, sectionTitle = "Conversations", section = Row.Section.Contacts))
            rows.addAll(contacts)
        }

        // Section: Groups
        val groups = n.groups().map { g ->
            val last = try { n.groupHistory(g.id, 1u).lastOrNull() } catch (_: Exception) { null }
            val who = last?.let { if (it.outgoing) "You" else Threnody.nameOf(n, it.device) }
            val draft = try { n.groupDraft(g.id) } catch (_: Exception) { "" }
            // The group's picture, unless we keep our own look there.
            val picture = try { if (n.groupOwnLook(g.id)) null else n.groupTheme(g.id)?.picture } catch (_: Exception) { null }
            Row(g.name, g.id, if (draft.isNotEmpty()) "Draft: $draft" else last?.let { "$who: ${preview(it)}" } ?: members(g.members.size),
                last?.atMs?.toLong() ?: 0, null,
                open = { openGroup(g.id) },
                manage = { manage(n, g.name, null, g.id, g.id) },
                section = Row.Section.Groups, chatKey = g.id, picture = picture)
        }
        if (groups.isNotEmpty()) {
            rows.add(Row("", "", "", 0, null, {}, isSectionHeader = true, sectionTitle = "Groups", section = Row.Section.Groups))
            rows.addAll(groups)
        }

        // Section: Anonymous Identities
        val anonymous = Threnody.personaIds().flatMap { id ->
            val p = Threnody.personaNode(id) ?: return@flatMap emptyList()
            val tag = "🎭 ${Threnody.personaLabels[id] ?: "anonymous"}"
            Threnody.conversations(p, id).filter { !it.blocked }.map { c ->
                val last = try { p.history(c.device, 1u).lastOrNull() } catch (_: Exception) { null }
                val what = when {
                    !c.accepted -> "Message request · tap to review"
                    last != null -> (if (last.outgoing && last.notice == null) "You: " else "") + preview(last)
                    else -> status(c)
                }
                Row(c.title, c.key, "$tag · $what",
                    if (c.accepted) last?.atMs?.toLong() ?: 0 else Long.MAX_VALUE,
                    c.connected,
                    open = { openChat(c.key, c.device, id) },
                    manage = { manage(p, c.title, c.device, null, null) },
                    section = Row.Section.Anonymous)
            }
        }
        if (anonymous.isNotEmpty()) {
            rows.add(Row("", "", "", 0, null, {}, isSectionHeader = true, sectionTitle = "Anonymous identities", section = Row.Section.Anonymous))
            rows.addAll(anonymous)
        }

        // Unread counts, pins and the archive.
        val marked = rows.map { r ->
            val k = r.chatKey ?: return@map r
            r.copy(unread = unread[k]?.unread?.toInt() ?: 0, pinned = pinnedKeys.indexOf(k), archived = k in archivedKeys)
        }
        // Pinned chats first, then newest first, within each section.
        val sortedRows = marked.groupBy { it.section }.flatMap { (_, sectionRows) ->
            val header = sectionRows.first { it.isSectionHeader }
            listOf(header) + sectionRows.filter { !it.isSectionHeader }.sortedWith(byPinThenTime)
        }

        // Search results stay until the search is cleared.
        runOnUiThread {
            // A newer refresh will draw instead; search results stay put.
            if (gen == refreshGen.get()) {
                folders = fl
                folderChats = fc
                val gone = tabKey.startsWith(FOLDER) && fl.none { "$FOLDER${it.id}" == tabKey }
                if (gone) tabKey = Tab.All.name
                allRows = sortedRows
                drawTabs()
                if (!search.isOpen || search.text.isEmpty()) showTab()
            }
        }
    }

    private val byPinThenTime = compareBy<Row> { if (it.pinned >= 0) it.pinned else Int.MAX_VALUE }
        .thenByDescending { it.atMs }

    /** Which sections a tab shows. */
    private fun Tab.has(s: Row.Section) = when (this) {
        Tab.All -> true
        Tab.Chats -> s == Row.Section.Requests || s == Row.Section.Contacts || s == Row.Section.Anonymous
        Tab.Groups -> s == Row.Section.Invites || s == Row.Section.Groups
    }

    /** The rows a tab shows, archived chats aside. */
    private fun rowsOf(key: String): List<Row> {
        val items = allRows.filter { !it.isSectionHeader && !it.archived }
        if (key.startsWith(FOLDER)) {
            val chats = folderChats[key.removePrefix(FOLDER).toULongOrNull()] ?: emptySet()
            return items.filter { it.chatKey in chats }.sortedWith(byPinThenTime)
        }
        val t = Tab.entries.firstOrNull { it.name == key } ?: Tab.All
        return allRows.filter { (it.isSectionHeader || !it.archived) && t.has(it.section) }
    }

    /** Shows the rows of the current tab; one section needs no heading. */
    private fun showTab() {
        val key = tabKey
        var rows = if (key == ARCHIVED) allRows.filter { !it.isSectionHeader && it.archived } else rowsOf(key)
        // Headings of sections left empty go.
        rows = rows.filterIndexed { i, r ->
            !r.isSectionHeader || rows.getOrNull(i + 1)?.let { !it.isSectionHeader } == true
        }
        // A lone section needs no heading: the tab already says what it is.
        if (rows.count { it.isSectionHeader } == 1) rows = rows.filter { !it.isSectionHeader }
        // The archive, at the end of the built-in tabs.
        if (Tab.entries.any { it.name == key }) {
            val t = Tab.valueOf(key)
            val archived = allRows.count { !it.isSectionHeader && it.archived && t.has(it.section) }
            if (archived > 0) rows = rows + Row("Archived", "archive", "$archived chat${if (archived == 1) "" else "s"}",
                0, null, open = { selectTab(ARCHIVED) }, section = Row.Section.Contacts)
        }
        if (rows.none { !it.isSectionHeader }) {
            emptyStateContainer.removeAllViews()
            val folder = folders.firstOrNull { "$FOLDER${it.id}" == key }
            when {
                key == Tab.Groups.name -> emptyStateContainer.addView(emptyState(
                    title = "No groups yet",
                    message = "Start one and invite your contacts. Group messages are end-to-end encrypted with MLS.",
                    actionText = "New group",
                    action = { newGroup() },
                    iconRes = R.drawable.ic_add,
                ))
                folder != null -> emptyStateContainer.addView(emptyState(
                    title = "Nothing in ${folder.name} right now",
                    message = "Pick chats for it, or change its rules.",
                    actionText = "Edit folder",
                    action = { editFolder(folder) },
                    iconRes = R.drawable.ic_edit,
                ))
                key == ARCHIVED -> emptyStateContainer.addView(emptyState(
                    title = "No archived chats",
                    message = "Long-press a chat to archive it. A new message brings it back.",
                    actionText = "Back to all chats",
                    action = { selectTab(Tab.All.name) },
                    iconRes = R.drawable.ic_back,
                ))
                else -> empty()
            }
        }
        show(rows)
    }

    private fun selectTab(key: String) {
        if (tabKey == key) return
        tabKey = key
        getSharedPreferences(UI_PREFS, MODE_PRIVATE).edit().putString(TAB, key).apply()
        drawTabs()
        if (!search.isOpen || search.text.isEmpty()) showTab()
        scroll.scrollTo(0, 0)
    }

    /**
     * The tabs: All, Chats, Groups, the folders, and "+" for a new one;
     * each says how many of its chats are unread or wait for an answer.
     */
    private fun drawTabs() {
        tabBar.removeAllViews()
        fun chip(key: String, label: String, onLong: (() -> Unit)? = null, onClick: () -> Unit) {
            val selected = key == tabKey
            val rows = if (key.isEmpty() || key == ARCHIVED) emptyList() else rowsOf(key).filter { !it.isSectionHeader }
            val waiting = rows.count {
                key != Tab.All.name && (it.unread > 0 || it.section == Row.Section.Requests || it.section == Row.Section.Invites)
            }
            tabBar.addView(filterChip(if (waiting > 0) "$label  $waiting" else label, selected) { onClick() }.apply {
                contentDescription = "$label tab" + (if (waiting > 0) ", $waiting unread or waiting" else "") +
                    (if (selected) ", selected" else "")
                onLong?.let { l -> setOnLongClickListener { v -> Design.mediumHaptic(v); l(); true } }
            }, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginEnd = dp(8) })
        }
        for (t in Tab.entries) chip(t.name, t.label) { selectTab(t.name) }
        for (f in folders) {
            val key = "$FOLDER${f.id}"
            chip(key, listOf(f.emoji, f.name).filter { it.isNotBlank() }.joinToString(" "), onLong = { folderMenu(f) }) {
                if (tabKey == key) folderMenu(f) else selectTab(key)
            }
        }
        if (tabKey == ARCHIVED) chip(ARCHIVED, "Archived") {}
        chip("", "+") { editFolder(null) }
        tabBar.getChildAt(tabBar.childCount - 1)?.contentDescription = "New folder"
    }

    /** Every chat a folder can hold: key and title. */
    private fun chatChoices(): List<Pair<String, String>> =
        allRows.filter { !it.isSectionHeader && it.chatKey != null }.map { it.chatKey!! to it.title }
            .distinctBy { it.first }

    /** Makes a folder (`f` null) or changes one, on all our devices. */
    private fun editFolder(f: FolderInfo?) {
        val n = node ?: return
        FolderEditor.show(this, f, chatChoices()) { folder ->
            Threading.background {
                val id = try { n.saveFolder(folder) } catch (e: Exception) {
                    runOnUiThread { Toast.makeText(this, "Couldn't save: ${e.message}", Toast.LENGTH_LONG).show() }
                    return@background
                }
                refresh()
                runOnUiThread { selectTab("$FOLDER$id") }
            }
        }
    }

    /** A folder's tab, long-pressed: change it, move it, or delete it. */
    private fun folderMenu(f: FolderInfo) {
        val n = node ?: return
        val ids = folders.map { it.id }
        val at = ids.indexOf(f.id)
        val options = buildList {
            add("Edit")
            if (at > 0) add("Move left")
            if (at < ids.size - 1) add("Move right")
            add("Delete")
        }
        SecureBuilder(this)
            .setTitle(f.name)
            .setItems(options.toTypedArray()) { _, i ->
                when (options[i]) {
                    "Edit" -> editFolder(f)
                    "Move left", "Move right" -> {
                        val to = if (options[i] == "Move left") at - 1 else at + 1
                        val order = ids.toMutableList().apply { add(to, removeAt(at)) }
                        Threading.background { n.orderFolders(order); refresh() }
                    }
                    else -> SecureBuilder(this)
                        .setTitle("Delete ${f.name}?")
                        .setMessage("The folder goes on all your devices. Its chats stay.")
                        .setPositiveButton("Delete") { _, _ ->
                            Threading.background { n.deleteFolder(f.id); refresh() }
                        }
                        .setNegativeButton("Cancel", null)
                        .show()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Searches every conversation, ours and the anonymous identities'. */
    private fun find(q: String) {
        val terms = Search.terms(q)
        val n = ++searches
        if (terms.isEmpty()) return refreshSoon()
        val main = node ?: return
        Threading.background {
            val rows = found(main, q, terms)
            runOnUiThread { if (n == searches && search.isOpen) showFound(rows) }
        }
    }

    /**
     * What a search found (on the worker thread): conversations named for
     * it, then messages, newest first, each tagged with its conversation.
     */
    private fun found(main: ThrenodyNode, q: String, terms: List<String>): Pair<List<Row>, List<Row>> {
        val nodes = listOf<Pair<String?, ThrenodyNode>>(null to main) +
            Threnody.personaIds().mapNotNull { id -> Threnody.personaNode(id)?.let { id to it } }
        val named = mutableListOf<Row>()
        val messages = mutableListOf<Row>()
        val tint = color(R.color.accent)
        for ((persona, n) in nodes) {
            val tag = persona?.let { "🎭 ${Threnody.personaLabels[it] ?: "anonymous"}" }
            val section = if (persona != null) Row.Section.Anonymous else Row.Section.Contacts
            val convos = Threnody.conversations(n, persona)
            val groups = try { n.groups() } catch (_: Exception) { emptyList() }
            for (c in convos) if (!c.blocked && Search.all(c.title, terms)) {
                named.add(Row(c.title, c.key, listOfNotNull(tag, status(c)).joinToString(" · "), 0, c.connected,
                    open = { openChat(c.key, c.device, persona) }, section = section))
            }
            for (g in groups) if (Search.all(g.name, terms)) {
                named.add(Row(g.name, g.id, listOfNotNull(tag, members(g.members.size)).joinToString(" · "), 0, null,
                    open = { openGroup(g.id, persona) }, section = section))
            }
            val hits = try { n.searchAll(q, MAX_RESULTS.toUInt()) } catch (e: Exception) {
                Threnody.say("! search: ${e.message}")
                emptyList()
            }
            val names = mutableMapOf<String, String>()
            for (h in hits) {
                val e = h.entry
                val gid = h.group
                val peer = h.peer
                val title: String
                val key: String
                val open: () -> Unit
                if (gid != null) {
                    title = groups.firstOrNull { it.id == gid }?.name ?: "Group"
                    key = gid
                    open = { openGroup(gid, persona, e, q) }
                } else if (peer != null) {
                    val c = convos.firstOrNull { peer in it.devices }
                    if (c?.blocked == true) continue
                    title = c?.title ?: Threnody.short(peer)
                    key = c?.key ?: peer
                    open = { openChat(key, c?.device ?: peer, persona, e, q) }
                } else continue
                val who = if (e.outgoing) "You" else names.getOrPut(e.device) { Threnody.nameOf(n, e.device) }
                // The text, or the file's name when that's what matched.
                val name = e.file?.name
                val what = if (name != null && Search.ranges(e.text, terms).isEmpty()) "📎 $name" else e.text
                val preview = android.text.SpannableStringBuilder()
                    .append(listOfNotNull(tag, "$who: ").joinToString(" · "))
                    .append(Search.snippet(what, terms, tint))
                messages.add(Row(title, key, preview, e.atMs.toLong(), null, open = open, section = section))
            }
        }
        return named to messages.sortedByDescending { it.atMs }.take(MAX_RESULTS)
    }

    private fun showFound(found: Pair<List<Row>, List<Row>>) {
        val (named, messages) = found
        lastShown = null
        list.removeAllViews()
        emptyStateContainer.visibility = View.GONE
        list.visibility = View.VISIBLE
        if (named.isNotEmpty()) {
            addSectionHeader("Conversations")
            named.forEach { list.addView(row(it)) }
        }
        if (messages.isNotEmpty()) {
            if (named.isNotEmpty()) addSectionDivider()
            addSectionHeader("Messages")
            messages.forEach { list.addView(row(it)) }
        }
        if (named.isEmpty() && messages.isEmpty()) {
            list.addView(label("No messages match", Design.typeBody, R.color.muted).apply {
                gravity = Gravity.CENTER
                setPadding(0, dp(Design.xxl), 0, 0)
            }, matchWrap)
        }
        scroll.scrollTo(0, 0)
    }

    /** One line for the chat list: shared with the other apps (polls 📊, lists 📋). */
    private fun preview(e: HistoryEntry) = uniffi.threnody_ffi.entryPreview(e)

    private fun status(c: Conversation) = when {
        c.approved && c.verified -> "Approved · verified"
        c.approved -> "Approved"
        else -> "Not approved yet"
    }

    /** What a list of rows looks like, without their actions. */
    private fun shown(rows: List<Row>): List<Any?> = rows.map {
        listOf(it.title, it.avatarKey, it.preview.toString(), it.atMs, it.connected, it.section, it.isSectionHeader,
            it.sectionTitle, it.manage != null, it.unread, it.pinned, it.archived,
            // By content: a photo's bytes compare by reference.
            when (val p = it.picture) {
                is uniffi.threnody_ffi.PictureInfo.Emoji -> p.emoji + p.color
                is uniffi.threnody_ffi.PictureInfo.Photo -> p.data.contentHashCode()
                null -> null
            })
    }

    private fun show(rows: List<Row>) {
        // Most events change nothing here: redrawing would flicker.
        val now = shown(rows)
        if (now == lastShown) return
        val first = lastShown == null
        lastShown = now
        list.removeAllViews()

        val hasContent = rows.any { !it.isSectionHeader }
        emptyStateContainer.visibility = if (hasContent) View.GONE else View.VISIBLE
        list.visibility = if (hasContent) View.VISIBLE else View.GONE

        if (!hasContent) return

        if (!first) {
            // The entrance animation, if any, is left to finish: clearing
            // the controller while it runs crashes the next frame (Android
            // asks the missing controller whether it is done).
            addRows(rows)
            return
        }

        // Apply staggered entrance animation (once: it runs only when set)
        val animation = AnimationUtils.loadAnimation(this, android.R.anim.fade_in)
        animation.duration = Design.durationFast.toLong()
        val controller = LayoutAnimationController(animation)
        controller.delay = 0.1f
        controller.order = LayoutAnimationController.ORDER_NORMAL
        list.layoutAnimation = controller
        addRows(rows)
        list.startLayoutAnimation()
    }

    private fun addRows(rows: List<Row>) {
        var lastSection: Row.Section? = null
        // Runs of chats between headings: a chat is dragged within its own.
        val runs = mutableListOf(mutableListOf<Pair<View, Row>>())
        for (r in rows) {
            // Add divider between sections
            if (r.isSectionHeader) {
                if (lastSection != null) {
                    addSectionDivider()
                }
                addSectionHeader(r.sectionTitle!!)
                lastSection = r.section
                runs += mutableListOf<Pair<View, Row>>()
            } else {
                val v = row(r)
                list.addView(v)
                if (r.chatKey != null && !r.archived) runs.last() += v to r
            }
        }
        // Long-press and drag a chat to reorder the pinned ones (dropping it
        // among them pins it); a long press alone opens its menu.
        for (run in runs) for ((v, r) in run) {
            val manage = r.manage ?: continue
            DragReorder.attach(list, v, { run.map { it.first } }, { from, to -> reorderChat(run.map { it.second }, from, to) }) {
                manage()
            }
        }
    }

    /**
     * A chat dragged from `from` to `to` among `run`: where pinned chats
     * are, it's pinned there; below them, it's unpinned (the rest follow
     * recent activity).
     */
    private fun reorderChat(run: List<Row>, from: Int, to: Int) {
        val n = node ?: return
        val moved = run.getOrNull(from) ?: return
        val key = moved.chatKey ?: return
        val others = run.filterIndexed { i, _ -> i != from }
        val pinnedHere = others.count { it.pinned >= 0 }
        val all = allRows.filter { !it.isSectionHeader && it.pinned >= 0 && it.chatKey != null }
            .sortedBy { it.pinned }.map { it.chatKey!! }.distinct().filter { it != key }.toMutableList()
        if (to > pinnedHere) {
            if (moved.pinned < 0) {
                Toast.makeText(this, "Drag it up among the pinned chats to pin it there; the others follow recent activity.",
                    Toast.LENGTH_LONG).show()
                return
            }
        } else {
            // Next to the pinned chat it now follows (or before the first here).
            val before = others.getOrNull(to - 1)?.chatKey
            val first = others.firstOrNull { it.pinned >= 0 }?.chatKey
            val at = when {
                before != null -> all.indexOf(before) + 1
                first != null -> all.indexOf(first).coerceAtLeast(0)
                else -> all.size
            }
            all.add(at.coerceIn(0, all.size), key)
        }
        Threading.background {
            try { n.setPinnedChats(all) } catch (_: Exception) {}
            refresh()
        }
    }

    private fun addSectionHeader(title: String) {
        list.addView(TextView(this).apply {
            text = title
            textSize = 14f
            setTextColor(color(R.color.accent))
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding(dp(Design.lg), dp(Design.lg), dp(Design.lg), dp(Design.xs))
        }, matchWrap)
    }

    /** Sections are set apart by their headings and a little air. */
    private fun addSectionDivider() {
        list.addView(View(this), LinearLayout.LayoutParams(MATCH_PARENT, dp(Design.sm)))
    }

    private fun row(r: Row): View {
        val face = Avatar(this, 52).apply { if (!Themes.showPicture(this, r.picture)) show(r.title, r.avatarKey) }
        // Connected: a small green dot on the avatar's corner; nothing otherwise,
        // so a list of mostly-offline contacts isn't a column of grey dots.
        val avatar = android.widget.FrameLayout(this).apply {
            addView(face)
            if (r.connected == true) addView(View(this@MainActivity).apply {
                background = android.graphics.drawable.GradientDrawable().apply {
                    shape = android.graphics.drawable.GradientDrawable.OVAL
                    setColor(color(R.color.online))
                    setStroke(dp(2), color(R.color.surface))
                }
                contentDescription = "connected"
            }, android.widget.FrameLayout.LayoutParams(dp(14), dp(14), Gravity.BOTTOM or Gravity.END))
        }

        val title = label(r.title, 17f, R.color.text, Design.weightMedium).apply {
            setTypeface(android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.NORMAL))
            isSingleLine = true
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }

        val previewColor = if (r.atMs == Long.MAX_VALUE) R.color.accent else R.color.muted
        val preview = label("", 14f, previewColor, Design.weightRegular).apply {
            text = iconized(r.preview, currentTextColor)
            isSingleLine = true
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }

        val texts = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(title)
            addView(preview, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(2) })
        }

        val timeText = if (r.atMs in 1 until Long.MAX_VALUE) ago(r.atMs) else ""
        val time = label(timeText, Design.typeCaption, if (r.unread > 0) R.color.accent else R.color.muted, Design.weightRegular).apply {
            isSingleLine = true
            if (r.unread > 0) setTypeface(typeface, android.graphics.Typeface.BOLD)
        }
        if (r.unread > 0) {
            title.setTypeface(title.typeface, android.graphics.Typeface.BOLD)
            preview.setTextColor(color(R.color.text))
        }

        val side = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.END
            addView(time, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
            val marks = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL or Gravity.END
            }
            if (r.pinned >= 0) marks.addView(android.widget.ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_pin)
                imageTintList = android.content.res.ColorStateList.valueOf(color(R.color.muted))
                contentDescription = "pinned"
            }, LinearLayout.LayoutParams(dp(18), dp(18)))
            if (r.unread > 0) {
                marks.addView(TextView(this@MainActivity).apply {
                    text = if (r.unread > 99) "99+" else r.unread.toString()
                    textSize = 12f
                    setTextColor(color(R.color.on_accent))
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    background = rounded(color(R.color.accent), dp(11).toFloat())
                    setPadding(dp(7), 0, dp(7), 0)
                    gravity = Gravity.CENTER
                    minWidth = dp(22)
                    minHeight = dp(22)
                    contentDescription = "${r.unread} unread"
                }, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginStart = dp(Design.xs) })
            }
            if (marks.childCount > 0) addView(marks, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
                topMargin = dp(6); gravity = Gravity.END
            })
        }

        val rowView = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(Design.md), dp(10), dp(Design.md), dp(10))
            minimumHeight = dp(76)
            // Rounded touch feedback, inset from the screen's edges.
            background = android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(withAlpha(color(R.color.text), 0x1F)), null,
                rounded(android.graphics.Color.BLACK, dp(20).toFloat()),
            )
            addView(avatar)
            addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dp(Design.lg); marginEnd = dp(Design.sm) })
            addView(side)
            setOnClickListener { v -> Design.lightHaptic(v); r.open() }
            r.manage?.let { m -> setOnLongClickListener { v -> Design.mediumHaptic(v); m(); true } }
        }

        // Add section color accent for anonymous identities
        // An anonymous identity's chat wears a mask on its avatar.
        if (r.section == Row.Section.Anonymous) avatar.addView(iconTile(R.drawable.ic_mask, 22, color(R.color.on_accent), color(R.color.accent)).apply {
            setPadding(dp(3), dp(3), dp(3), dp(3))
            contentDescription = "anonymous"
        }, android.widget.FrameLayout.LayoutParams(dp(22), dp(22), Gravity.BOTTOM or Gravity.START))

        return rowView
    }

    /**
     * A preview with its kind marks (📎 file, 📊 poll, 📋 list, shared with
     * the other apps) drawn as the app's own icons, in the text's colour.
     */
    private fun iconized(text: CharSequence, tint: Int): CharSequence {
        val marks = mapOf("📎" to R.drawable.ic_file, "📊" to R.drawable.ic_poll, "📋" to R.drawable.ic_list)
        if (marks.keys.none { text.contains(it) }) return text
        val out = android.text.SpannableStringBuilder(text)
        for ((mark, icon) in marks) {
            var at = out.indexOf(mark)
            while (at >= 0) {
                val d = getDrawable(icon)!!.mutate().apply {
                    setTint(tint)
                    setBounds(0, 0, dp(16), dp(16))
                }
                out.setSpan(android.text.style.ImageSpan(d, android.text.style.DynamicDrawableSpan.ALIGN_CENTER),
                    at, at + mark.length, android.text.Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                at = out.indexOf(mark, at + mark.length)
            }
        }
        return out
    }

    private fun ago(ms: Long): String = when {
        System.currentTimeMillis() - ms < DateUtils.MINUTE_IN_MILLIS -> "now"
        DateUtils.isToday(ms) -> DateUtils.formatDateTime(this, ms, DateUtils.FORMAT_SHOW_TIME)
        else -> DateUtils.formatDateTime(this, ms, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH)
    }

    private fun empty() {
        emptyStateContainer.removeAllViews()
        emptyStateContainer.addView(emptyState(
            title = "No conversations yet",
            message = "Show your invite to someone nearby, or paste theirs. " +
                "Scanning a Threnody QR code with your camera opens it here.",
            actionText = "Show my invite",
            action = { showInvite() },
            iconRes = R.drawable.ic_qr,
        ))
        emptyStateContainer.addView(secondaryButton("Add a contact") { addContact(null) },
            matchWrap.apply { topMargin = dp(Design.md) })
    }

    /** Long-press on a conversation: clear it, or delete the contact. */
    /** Long-press on a conversation: pin, archive, file in folders, clear it, or delete the contact. */
    private fun manage(n: ThrenodyNode, title: String, device: String?, group: String?, key: String?) {
        val row = key?.let { k -> allRows.firstOrNull { it.chatKey == k } }
        val options = buildList {
            if (key != null) {
                add(if ((row?.pinned ?: -1) >= 0) "Unpin" else "Pin to top")
                add(if (row?.archived == true) "Unarchive" else "Archive")
                add("Folders…")
            }
            if (device != null || group != null) add("Clear chat")
            if (group == null && device != null) add("Delete contact")
        }
        SecureBuilder(this)
            .setTitle(title)
            .setItems(options.toTypedArray()) { _, i ->
                val k = key ?: ""
                when (options[i]) {
                    "Pin to top", "Unpin" -> Threading.background {
                        try { n.setChatPinned(k, options[i] == "Pin to top") } catch (_: Exception) {}
                        refresh()
                    }
                    "Archive", "Unarchive" -> Threading.background {
                        try { n.setChatArchived(k, options[i] == "Archive") } catch (_: Exception) {}
                        refresh()
                    }
                    "Folders…" -> fileInFolders(n, title, k)
                    "Clear chat" -> Chats.clear(this, n, title, device, group) { refreshSoon() }
                    else -> Chats.delete(this, n, title, device!!) { refreshSoon() }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Puts a chat in folders, or takes it out. */
    private fun fileInFolders(n: ThrenodyNode, title: String, key: String) {
        if (folders.isEmpty()) {
            return editFolder(null)
        }
        val on = folders.map { key in it.chats }.toBooleanArray()
        val start = on.copyOf()
        SecureBuilder(this)
            .setTitle("Folders for $title")
            .setMultiChoiceItems(folders.map { listOf(it.emoji, it.name).filter(String::isNotBlank).joinToString(" ") }.toTypedArray(), on) { _, i, c ->
                on[i] = c
            }
            .setPositiveButton("Done") { _, _ ->
                Threading.background {
                    for ((i, f) in folders.withIndex()) if (on[i] != start[i]) {
                        try { n.setInFolder(f.id, key, on[i]) } catch (_: Exception) {}
                    }
                    refresh()
                }
            }
            .setNeutralButton("New folder") { _, _ -> editFolder(null) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun add(anchor: View) {
        PopupMenu(this, anchor).apply {
            item(this@MainActivity, "Scan a QR code", R.drawable.ic_qr) { scan() }
            item(this@MainActivity, "Add a contact", R.drawable.ic_person) { addContact(null) }
            item(this@MainActivity, "New group", R.drawable.ic_group) { newGroup() }
            item(this@MainActivity, "Anonymous invite", R.drawable.ic_mask) { newPersona() }
            show()
        }
    }

    private fun newGroup() {
        val field = input("Group name", null, InputType.TYPE_TEXT_FLAG_CAP_WORDS)
        SecureBuilder(this)
            .setTitle("New group")
            .setMessage("You'll own the group: only you can add and remove members. Everyone in it sees who else is.")
            .setView(padded(field))
            .setPositiveButton("Create") { _, _ ->
                val name = field.text.toString().trim()
                val n = node ?: return@setPositiveButton
                if (name.isEmpty()) return@setPositiveButton
                Threading.background {
                    try {
                        val id = n.createGroup(name)
                        runOnUiThread { openGroup(id) }
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't create the group: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun openNote() {
        startActivity(Intent(this, ChatActivity::class.java).putExtra(ChatActivity.NOTE, true))
    }

    private fun openGroup(
        id: String, persona: String? = null, jump: HistoryEntry? = null, query: String? = null, inviter: String? = null,
    ) {
        startActivity(Intent(this, ChatActivity::class.java)
            .putExtra(ChatActivity.GROUP, id)
            .putExtra(ChatActivity.PERSONA, persona)
            .putExtra(ChatActivity.INVITER, inviter)
            .jumpTo(jump, query))
    }

    /** Opens the chat at a search result, with the search still open on it. */
    private fun Intent.jumpTo(e: HistoryEntry?, query: String?): Intent {
        if (e == null) return this
        return putExtra(ChatActivity.JUMP_AT_MS, e.atMs.toLong())
            .putExtra(ChatActivity.JUMP_DEVICE, e.device)
            .putExtra(ChatActivity.JUMP_QUERY, query)
    }

    /** The main menu: the few things people look for, then Settings. */
    private fun more(anchor: View) {
        PopupMenu(this, anchor).apply {
            val a = this@MainActivity
            item(a, "My invite", R.drawable.ic_qr) { showInvite() }
            item(a, "Lists", R.drawable.ic_list) { startActivity(Intent(a, ListsActivity::class.java)) }
            item(a, "Your profile", R.drawable.ic_person) { node?.let { ProfileUi.edit(a, it, "Your profile") } }
            item(a, "Devices", R.drawable.ic_phone_device) { devices() }
            item(a, "Anonymous identities", R.drawable.ic_mask) { personas() }
            if (AppLock.enabled(a)) item(a, "Lock now", R.drawable.ic_lock) { AppLock.lockNow(a) }
            item(a, "Settings", R.drawable.ic_settings) { settings() }
            show()
        }
    }

    /**
     * Every setting on one page, in sections, each switch saying what its
     * state means. These used to be five submenus of the main menu, with
     * the meaning shown in a toast only after the change.
     */
    private fun settings() {
        val ctx = this@MainActivity
        SettingsPage(this, "Settings").apply {
            section("Privacy")
            toggle("Cover traffic", { Privacy.coverTraffic(ctx) }, {
                if (it) "An observer can't tell a busy connection from an idle one, and sizes are padded. What you send " +
                    "still goes at once, so when you send shows unless \u201cHide when I send\u201d is on. Costs data: " +
                    "about 110 MB a day per contact on mobile data"
                else "An observer can see when messages are sent"
            }) { Privacy.setCoverTraffic(ctx, it) }
            toggle("Save battery with the screen off", { Privacy.slowCoverScreenOff(ctx) }, {
                if (it) "Cover traffic slows to one beat every 30 s while the screen is off, both ways with contacts on 2.1.1 or later, so the phone can sleep. " +
                    "An observer can tell when your screen is off. Not while you have an anonymous identity: " +
                    "then cover traffic keeps its full rate, which uses more battery, so the two can't be tied together"
                else "Cover traffic keeps its full rate with the screen off: it hides more, but uses much more battery"
            }) { Privacy.setSlowCoverScreenOff(ctx, it) }
            toggle("Hide when I send", { Privacy.paceMessages(ctx) }, {
                if (it) "Messages wait for the next cover-traffic beat (up to 2 s on Wi-Fi, 10 s on mobile data, 30 s with the screen off), so sending looks like idling"
                else "Messages go at once and arrive faster, but an observer can see when you send"
            }) { Privacy.setPaceMessages(ctx, it) }
            toggle("Onion routing first", { Privacy.onionFirst(ctx) }, {
                if (it) "Contacts are reached through onion circuits when possible"
                else "Contacts are dialed directly: the network sees who you talk to"
            }) { Privacy.setOnionFirst(ctx, it) }
            toggle("Remove photo metadata", { Privacy.stripMetadata(ctx) }, {
                if (it) "Photos are sent without location, camera or time details"
                else "Photos are sent with their metadata, which can include where they were taken"
            }) { Privacy.setStripMetadata(ctx, it) }
            toggle("Private notifications", { Privacy.privateNotifications(ctx) }, {
                if (it) "Notifications say only \u201cNew message\u201d, without sender or text"
                else "Notifications show who wrote and what they said, where other apps and watches can read them"
            }) { Privacy.setPrivateNotifications(ctx, it) }

            section("Messages")
            toggle("Send read receipts", { Privacy.sendReadReceipts(ctx) }, {
                if (it) "When you open a chat, the sender learns you've displayed their messages"
                else "The sender won't know when you've read their messages"
            }) { Privacy.setSendReadReceipts(ctx, it) }
            toggle("Send typing indicators", { Privacy.sendTyping(ctx) }, {
                if (it) "Contacts see \u201c\u2026\u201d while you write to them"
                else "Contacts don't see when you're typing"
            }) { Privacy.setSendTyping(ctx, it) }
            link("Default disappearing timer", "For new chats") { defaultTimer() }
            toggle("Secrets are view once", { Privacy.secretsViewOnce(ctx) }, {
                if (it) "Logins, payment cards and notes you share start out seen once, then gone"
                else "Logins, payment cards and notes you share stay with them until they expire (you can still pick view once)"
            }) { Privacy.setSecretsViewOnce(ctx, it) }
            link("How long secrets last", "What a shared login, payment card or note starts out with") { secretsLife() }
            toggle("Keep secrets I send", { Privacy.keepSentSecrets(ctx) }, {
                if (it) "This phone keeps what you shared in a secret, to look at again (still left out of backups)"
                else "This phone keeps only a secret's title once it's sent"
            }) { Privacy.setKeepSentSecrets(ctx, it) }
            toggle("GIF search with GIPHY", { Privacy.giphy(ctx) }, {
                if (it) "GIPHY sees your searches and this phone's IP address"
                else "The GIF button offers only GIFs on this phone"
            }) { Privacy.setGiphy(ctx, it) }
            toggle("Get photos from my other devices", { Privacy.autoFetchFiles(ctx) }, {
                if (it) "Photos, voice and video messages up to 30 days old, on Wi-Fi. Sensitive and disappearing ones only when you tap them"
                else "Files from your other devices download only when you tap them"
            }) { Privacy.setAutoFetchFiles(ctx, it) }

            if (uniffi.threnody_ffi.callsBuiltIn()) {
                section("Calls")
                toggle("Show who's calling when unlocked", { CallerId.showWhenUnlocked(ctx) }, {
                    if (it) "While your phone is unlocked, a ringing call names the caller even with app lock or private notifications on. The lock screen still doesn't"
                    else "With app lock or private notifications on, a ringing call says only that there's a call"
                }) { CallerId.setShowWhenUnlocked(ctx, it) }
                toggle("Say who's calling", { CallerId.announce(ctx) }, {
                    if (it) "While your phone is unlocked and its ringer is on, a ringing call says the caller's name aloud"
                    else "Calls only ring"
                }) { CallerId.setAnnounce(ctx, it) }
            }

            section("Security")
            link("App lock", if (AppLock.enabled(ctx)) "On" else "Off") { AppLockUi.show(ctx) }
            toggle("Screen security", { Privacy.screenSecurity(ctx) }, {
                if (it) "Screenshots blocked; hidden in recent apps" else "Screenshots allowed"
            }) { Privacy.setScreenSecurity(ctx, it) }
            link("Credentials", "Attributes others vouched for, to prove without revealing the rest") {
                node?.let { CredentialUi.list(ctx, it) }
            }

            section("Connections")
            toggle("Reach contacts over the internet", { Privacy.reachInternet(ctx) }, {
                if (it) "Works on mobile data and other networks. Strangers in the public DHT see this phone's IP address, not who you talk to"
                else "Contacts are reached only nearby, through relays, or at addresses you dial"
            }) { Privacy.setReachInternet(ctx, it) }
            toggle("Route through volunteer relays", { Privacy.useVolunteers(ctx) }, {
                if (it) "When contacts can't relay for you, circuits go through volunteers from your directories"
                else "Only your own contacts relay for you"
            }) { Privacy.setUseVolunteers(ctx, it) }
            toggle("I'm behind a VPN", { Privacy.meetingPoint(ctx) }, {
                if (it) "Keeps a meeting point at a volunteer relay, so contacts reach you whatever NAT either of you is behind. " +
                    "The relay sees this phone's address, not who you talk to"
                else "A meeting point opens only when this network looks like it needs one"
            }) { Privacy.setMeetingPoint(ctx, it) }
            link("Relay directories", "Volunteer relays for circuits and meeting points") { DirectoryUi.show(ctx) }
            link("Always-on relay", "A contact that keeps you reachable when you move") { alwaysOnRelay() }
            toggle("WireGuard tunnels", { Privacy.tunnels(ctx) }, {
                if (it) "Approved contacts get private network tunnels to this phone"
                else "No tunnels"
            }) {
                node?.let { n -> if (it) Tunnels.enable(ctx, n) else Tunnels.disable(ctx, n) }
            }
            toggle("Wake up with UnifiedPush", { Push.enabled(ctx) }, {
                when {
                    it && Push.active(ctx) -> "A push distributor wakes Threnody; no permanent notification. No " +
                        "constant cover traffic while it sleeps, so when you are messaging can show"
                    it && Push.confirmation(ctx) == WakeSetup.Confirm.FAILS -> "On, but the mailbox refused the " +
                        "wake-up address, so Threnody stays connected, with its notification and constant cover traffic"
                    it -> "On, but no wake-up address is in use yet, so Threnody stays connected, with its " +
                        "notification and constant cover traffic"
                    else -> "Threnody keeps a notification to stay running, with constant cover traffic"
                }
            }) { togglePush() }
            link("Who can wake this phone", pushMailboxesSummary()) { pushMailboxes() }
            if (uniffi.threnody_ffi.callsBuiltIn()) {
                toggle("Let calls wake this phone", { Push.ring(ctx) }, {
                    if (it) "While Threnody sleeps (with push on), a call wakes this phone at once. The push server " +
                        "can tell those wake-ups apart over time, and the mailbox that wakes it learns that someone is calling"
                    else "A call to this phone while it sleeps fails"
                }) { on ->
                    if (on) {
                        askRing { refresh() }
                    } else {
                        Push.setRing(ctx, node, false)
                        Toast.makeText(ctx, WakeSetup.RING_OFF, Toast.LENGTH_LONG).show()
                    }
                }
            }
            link("Where contacts leave messages", hintsSummary()) { mailboxHints() }
            if (!Push.active(ctx)) {
                toggle("Stay reachable when closed", { Reachable.unrestricted(ctx) }, {
                    if (it) "Battery optimisation is off for Threnody, so contacts reach you while it's closed"
                    else "Android may stop Threnody in the background; messages arrive when you open it"
                }) { Reachable.request(ctx) }
            }

            section("Invites")
            link("Your handle", "A short name people can type to find you") {
                node?.let { Handles.show(ctx, it) }
            }
            link("Reset invite links", "Links you shared before stop finding you once you move") { resetInvites() }

            section("Devices and backup")
            link("Link a new device") { linkDevice() }
            link("Join another device's account") { joinAccount(null) }
            link("Back up\u2026") { node?.let { BackupUi.backUp(ctx, it) } }
            link("Restore from a backup\u2026") { node?.let { BackupUi.restore(ctx, it) } }

            section("Advanced")
            link("Diagnostics", "Addresses, NAT type and the connection log") {
                startActivity(Intent(ctx, LogActivity::class.java))
            }
            link("Erase all Threnody data\u2026", danger = true) { AppLockUi.eraseAll(ctx) }
        }.show()
    }

    private fun openChat(key: String, device: String, persona: String? = null, jump: HistoryEntry? = null, query: String? = null) {
        startActivity(Intent(this, ChatActivity::class.java)
            .putExtra(ChatActivity.KEY, key)
            .putExtra(ChatActivity.DEVICE, device)
            .putExtra(ChatActivity.PERSONA, persona)
            .jumpTo(jump, query))
    }

    /** Burn-after choices for a new anonymous identity (null = keep it). */
    private val burnChoices = listOf<Pair<String, Long?>>(
        "Keep it until I burn it" to null,
        "Burn after 1 day" to DateUtils.DAY_IN_MILLIS,
        "Burn after 1 week" to DateUtils.WEEK_IN_MILLIS,
        "Burn after 4 weeks" to 4 * DateUtils.WEEK_IN_MILLIS,
    )

    /** A new anonymous identity and its invite. */
    private fun newPersona() {
        val field = input("Your label for it (only you see this)", null, InputType.TYPE_TEXT_FLAG_CAP_SENTENCES)
        var burn = 2
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
            addView(field, matchWrap)
            val group = android.widget.RadioGroup(this@MainActivity)
            burnChoices.forEachIndexed { i, (name, _) ->
                group.addView(android.widget.RadioButton(this@MainActivity).apply {
                    id = i + 1
                    text = name
                    isChecked = i == burn
                })
            }
            group.setOnCheckedChangeListener { _, id -> burn = id - 1 }
            addView(group, matchWrap)
        }
        SecureBuilder(this)
            .setTitle("Anonymous invite")
            .setMessage(
                "A new identity with its own keys and conversations. Nothing links it to you unless you reveal it. " +
                    "Anyone you reach directly can still see your network address. While you have one, cover " +
                    "traffic no longer slows when the screen is off, so the two identities can't be tied " +
                    "together by it: that uses more battery.",
            )
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton("Create") { _, _ ->
                val label = field.text.toString().trim().ifEmpty { "Anonymous" }
                val expires = burnChoices[burn].second?.let { System.currentTimeMillis() + it }
                Threading.background {
                    try {
                        val rec = Threnody.createPersona(this, label, expires)
                        runOnUiThread { personaInvite(rec.id) }
                        refresh()
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't create it: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /**
     * An anonymous identity's invite. It carries no address (that would be
     * this phone's, the same as your own invites show): it names the
     * identity's meeting point at a volunteer relay, which can take a few
     * seconds to open the first time.
     */
    private fun personaInvite(id: String) {
        val p = Threnody.personaNode(id) ?: return
        Toast.makeText(this, "Getting its invite ready\u2026", Toast.LENGTH_SHORT).show()
        Threading.background {
            val ready = p.waitMeetingPoint(15_000uL)
            val link = if (ready) p.inviteLink("") else null
            runOnUiThread {
                if (link == null) {
                    failed(
                        "This anonymous identity can't be reached yet: it needs a volunteer relay " +
                            "to meet people at. Subscribe to a relay directory in Settings \u2192 " +
                            "Relay directories, then try again.",
                    )
                    return@runOnUiThread
                }
                showCode(
                    "Anonymous invite \u00b7 ${Threnody.personaLabels[id] ?: ""}",
                    "Whoever uses this reaches your anonymous identity, not you, through a volunteer relay. " +
                        "It doesn't show where this phone is.",
                    link,
                    "Anonymous identity ${p.deviceFingerprint()}",
                )
            }
        }
    }

    /** The anonymous identities, each with its invite, profile, rename and burn. */
    private fun personas() {
        val n = node ?: return
        Threading.background {
            val list = try { n.personas() } catch (_: Exception) { emptyList() }
            runOnUiThread {
                if (list.isEmpty()) {
                    SecureBuilder(this)
                        .setTitle("Anonymous identities")
                        .setMessage("None yet. + → Anonymous invite makes one.")
                        .setPositiveButton("Make one") { _, _ -> newPersona() }
                        .setNegativeButton("Close", null)
                        .show()
                    return@runOnUiThread
                }
                val rows = list.map { p ->
                    p.label + (p.expiresMs?.let { " · burns " + DateUtils.getRelativeTimeSpanString(it.toLong()).toString().replaceFirstChar(Char::lowercase) } ?: "")
                }
                SecureBuilder(this)
                    .setTitle("Anonymous identities")
                    .setItems(rows.toTypedArray()) { _, i -> persona(list[i].id, list[i].label) }
                    .setPositiveButton("New") { _, _ -> newPersona() }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }

    private fun persona(id: String, label: String) {
        val p = Threnody.personaNode(id) ?: return
        val options = listOf("Show its invite", "Its profile", "Rename", "Burn it")
        SecureBuilder(this)
            .setTitle(label)
            .setItems(options.toTypedArray()) { _, i ->
                when (i) {
                    0 -> personaInvite(id)
                    1 -> ProfileUi.edit(this, p, "$label's profile")
                    2 -> renamePersona(id, label)
                    3 -> burnPersona(id, label)
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun renamePersona(id: String, label: String) {
        val field = input("Label", label)
        SecureBuilder(this)
            .setTitle("Rename")
            .setView(padded(field))
            .setPositiveButton("Save") { _, _ ->
                val new = field.text.toString().trim()
                if (new.isNotEmpty()) Threading.background {
                    try { Threnody.renamePersona(this, id, new) } catch (e: Exception) { runOnUiThread { failed("${e.message}") } }
                    refresh()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun burnPersona(id: String, label: String) {
        SecureBuilder(this)
            .setTitle("Burn $label?")
            .setMessage("Its keys, contacts, messages and files are deleted for good. Nobody can reach it again.")
            .setPositiveButton("Burn") { _, _ ->
                Threading.background {
                    try { Threnody.burnPersona(this, id) } catch (e: Exception) { runOnUiThread { failed("${e.message}") } }
                    refresh()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showInvite() {
        val n = node ?: return
        val addr = Threnody.inviteAddr(this, Threnody.listenAddr.substringAfterLast(':'))
        // With internet reachability on, the link finds us without one.
        if (addr.isEmpty() && !n.reachInternet()) return failed("No network: connect to a network to make an invite.")
        val link = n.inviteLink(addr)
        val hce = NfcShare.hce(this)
        // Armed before the dialog shows, so its text says whether tapping
        // works; a tap can't come before the dialog is up anyway.
        var shown: android.app.AlertDialog? = null
        // Only the main identity's invite is ever served over NFC.
        val armed = hce && NfcShare.arm(this, link) { fp -> shown?.let { onTapped(it, fp) } }
        val dialog = showCode(
            "Your invite",
            "Let the other person scan this, or send them the link. " +
                "Anyone with it can contact this device.",
            link,
            "Device ${n.deviceFingerprint()}",
            extraHelp = nfcTapHint(hce, armed, NfcShare.on(this), link.toByteArray().size),
        )
        shown = dialog
        // While the invite shows, this device answers people new to it on
        // the local network and over Bluetooth, who can't show they are
        // contacts yet (the node's discoverable mode); it ends with the
        // dialog, a little later after a tap, so the tapper can connect.
        Threading.background { n.setDiscoverable(INVITE_DISCOVERABLE_S) }
        dialog.setOnDismissListener {
            Threading.background { n.setDiscoverable(0u) }
            if (armed) {
                NfcShare.disarm(this)
                nfcInvite = null
            }
        }
        if (armed) nfcInvite = dialog to link
    }

    /** How long "My invite" keeps the device discoverable at most (it ends when the dialog closes). */
    private val INVITE_DISCOVERABLE_S = 15u * 60u
    /** How long the device stays discoverable after a phone tapped it. */
    private val TAPPED_DISCOVERABLE_S = 2u * 60u

    /** "My invite" while it shows, for serving it over NFC (Appendix T). */
    private var nfcInvite: Pair<android.app.AlertDialog, String>? = null

    private fun armNfc(dialog: android.app.AlertDialog, link: String) {
        NfcShare.arm(this, link) { fp -> onTapped(dialog, fp) }
    }

    /** A phone tapped ours while "My invite" showed: it has our invite, we its fingerprint. */
    private fun onTapped(dialog: android.app.AlertDialog, fp: String) {
        // NfcShare turns the service off itself, once its last answer is out.
        dialog.setOnDismissListener(null)
        // The tapper connects next: stay discoverable a little longer.
        node?.let { n -> Threading.background { n.setDiscoverable(TAPPED_DISCOVERABLE_S) } }
        nfcInvite = null
        dialog.dismiss()
        tick(window.decorView)
        addTapper(fp)
    }

    /** Asks whether to take the phone that tapped ours as a contact when it connects. */
    private fun addTapper(fp: String) {
        val n = node ?: return
        val name = input("Name (optional; only you see it)", null,
            InputType.TYPE_TEXT_FLAG_CAP_WORDS or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val dialog = SecureBuilder(this)
            .setTitle("Add the person who tapped you?")
            .setMessage(
                "Their device: $fp. When it connects in the next few minutes, it's a contact, " +
                    "not a message request. You'll check their safety number together later."
            )
            .setView(padded(name))
            .setPositiveButton("Add") { _, _ ->
                val given = name.text.toString().trim().ifEmpty { null }
                Threading.background {
                    try {
                        n.expectContact(fp, given)
                        runOnUiThread {
                            Toast.makeText(this, "Added: they'll appear when their device connects", Toast.LENGTH_LONG).show()
                        }
                        refresh()
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't add them: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Not now", null)
            .show()
        name.requestFocus()
        dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE)
    }

    /**
     * New invite key (Appendix S): links made so far stop finding this
     * device through the DHT, and keep only the addresses they carry.
     */
    private fun resetInvites() {
        val n = node ?: return
        SecureBuilder(this)
            .setTitle("Reset invite links?")
            .setMessage(
                "Invite links you've shared stop finding this device across the internet. They still " +
                    "work at the addresses they carry while this device is there, so someone on the same " +
                    "network could still use one. Contacts you've already added aren't affected.",
            )
            .setPositiveButton("Reset") { _, _ ->
                n.resetInvites()
                Toast.makeText(this, "Invite links reset: make a new invite to share", Toast.LENGTH_LONG).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** The disappearing timer for chats that haven't chosen their own. */
    private fun secretsLife() {
        val choices = Privacy.SECRET_LIVES
        val checked = choices.indexOfFirst { it.second == Privacy.secretsLife(this) }
        SecureBuilder(this)
            .setTitle("How long secrets last")
            .setSingleChoiceItems(choices.map { it.first }.toTypedArray(), checked) { d, i ->
                d.dismiss()
                Privacy.setSecretsLife(this, choices[i].second)
                Toast.makeText(this, "Secrets: ${choices[i].first.lowercase()}", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun defaultTimer() {
        val choices = Privacy.TIMERS
        val checked = choices.indexOfFirst { it.second == Privacy.defaultTimer(this) }
        SecureBuilder(this)
            .setTitle("Default disappearing timer")
            .setSingleChoiceItems(choices.map { it.first }.toTypedArray(), checked) { d, i ->
                d.dismiss()
                Privacy.setDefaultTimer(this, choices[i].second)
                Toast.makeText(this, "New chats: ${choices[i].first.lowercase()}", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /**
     * UnifiedPush wake-ups (Appendix R): off unless chosen, after saying
     * what the push server learns.
     */
    private fun togglePush() {
        if (Push.enabled(this)) {
            Push.disable(this)
            Toast.makeText(this, "Staying connected in the background again", Toast.LENGTH_LONG).show()
            return
        }
        if (!Push.available(this)) {
            SecureBuilder(this)
                .setTitle("No UnifiedPush distributor")
                .setMessage("Install a UnifiedPush distributor app (ntfy, for example), ideally with a push " +
                    "server you run or trust, then turn this on.")
                .setPositiveButton("OK", null)
                .show()
            return
        }
        SecureBuilder(this)
            .setTitle("Wake up with UnifiedPush?")
            .setMessage(
                Push.COVER_TRADE + "\n\n" +
                "Threnody stops running in the background, so there is no permanent notification and less " +
                    "battery use. Contacts holding a message for you wake this phone through your push server " +
                    "instead.\n\n" +
                    "Wake-ups carry nothing: no content, no sender. But the push server sees when this phone is " +
                    "woken and the IP addresses of the contacts that wake it, and while it sleeps the phone sends " +
                    "no cover traffic, so sessions start when wake-ups come. Random cover wake-ups make real " +
                    "ones less telling. Messages wait while their holder is offline. Anonymous identities are " +
                    "never woken this way; their messages arrive whenever the app wakes. With WireGuard " +
                    "tunnels on, the app stays connected.\n\n" +
                    "A push server your household runs at home works only for its own mailbox: choose that " +
                    "mailbox under \u201cWho can wake this phone\u201d.",
            )
            .setPositiveButton("Turn on") { _, _ ->
                Push.enable(this) { ok ->
                    runOnUiThread {
                        Toast.makeText(
                            this,
                            if (ok) "Wake-ups on: Threnody sleeps a minute after you leave it"
                            else "No UnifiedPush distributor chosen; staying connected",
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Calls waking this phone: says first what that reveals; [after] redraws the switch. */
    private fun askRing(after: () -> Unit) {
        SecureBuilder(this)
            .setTitle("Let calls wake this phone?")
            .setMessage(WakeSetup.ringText(household = Push.mailboxes(this) != null))
            .setPositiveButton("Turn on") { _, _ ->
                Push.setRing(this, node, true)
                after()
                Toast.makeText(this, "Calls can wake this phone", Toast.LENGTH_LONG).show()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /** Mailbox hints, from the app's own record of them (no node call on the UI thread). */
    private fun hintsSummary(): String {
        val mailbox = Push.hintMailbox(this) ?: return "Off: contacts who can't reach you wait until you connect"
        val name = node?.let { n -> Threnody.nameOf(n, mailbox) } ?: Threnody.short(mailbox)
        return when (Push.hintAudience(this)) {
            "everyone" -> "Every approved contact is told to use $name"
            "chosen" -> when (val k = Push.hintChosen(this).size) {
                1 -> "One contact is told to use $name"
                else -> "$k contacts are told to use $name"
            }
            else -> "Off"
        }
    }

    /**
     * Tells chosen contacts where to leave messages for you when they can't
     * reach you: at a mailbox (your household's, at home) that never shows
     * them its address and learns no more than from any message left
     * without a sender. First the mailbox, then who is told.
     */
    private fun mailboxHints() {
        val n = node ?: return
        Threading.background {
            val contacts = n.contacts().filter { it.mutuallyApproved && !it.blocked }
            runOnUiThread {
                if (contacts.isEmpty()) {
                    Toast.makeText(this, "No approved contacts yet", Toast.LENGTH_LONG).show()
                    return@runOnUiThread
                }
                val names = contacts.map { it.name ?: Threnody.short(it.fingerprint) }
                val current = contacts.indexOfFirst { it.fingerprint == Push.hintMailbox(this) }
                var pick = current
                SecureBuilder(this)
                    .setTitle("Where contacts leave messages")
                    .setMessage(Push.HINT_TRADE + "\n\nChoose the mailbox (your household's mailbox at home):")
                    .setSingleChoiceItems(names.toTypedArray(), current) { _, i -> pick = i }
                    .setPositiveButton("Next") { _, _ ->
                        contacts.getOrNull(pick)?.let { m -> hintAudience(n, m.fingerprint, contacts) }
                    }
                    .setNeutralButton("Turn off") { _, _ -> applyHints(n, null, "nobody", emptyList()) }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
        }
    }

    private fun hintAudience(
        n: uniffi.threnody_ffi.ThrenodyNode,
        mailbox: String,
        contacts: List<uniffi.threnody_ffi.ContactInfo>,
    ) {
        val others = contacts.filter { it.fingerprint != mailbox }
        val chosen = Push.hintChosen(this).toSet()
        val names = others.map { it.name ?: Threnody.short(it.fingerprint) }
        val on = BooleanArray(others.size) { others[it].fingerprint in chosen }
        SecureBuilder(this)
            .setTitle("Who is told")
            .setMultiChoiceItems(names.toTypedArray(), on) { _, i, c -> on[i] = c }
            .setPositiveButton("Only these") { _, _ ->
                val pick = others.filterIndexed { i, _ -> on[i] }.map { it.fingerprint }
                applyHints(n, mailbox, if (pick.isEmpty()) "nobody" else "chosen", pick)
            }
            .setNeutralButton("Every contact") { _, _ -> applyHints(n, mailbox, "everyone", emptyList()) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun applyHints(n: uniffi.threnody_ffi.ThrenodyNode, mailbox: String?, audience: String, chosen: List<String>) {
        Threading.background {
            val refused = Push.setHints(this, n, mailbox, audience, chosen)
            val ready = refused == null && mailbox != null && n.mailboxHints().ready
            runOnUiThread {
                Toast.makeText(
                    this,
                    when {
                        refused != null -> "Not changed: $refused"
                        mailbox == null || audience == "nobody" -> "No one is told where to leave messages"
                        ready -> "Contacts you chose are told where to leave messages"
                        else -> "Saved. Hints go out once the mailbox offers a meeting point (it needs volunteer relays)"
                    },
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    /** Who gets the endpoint, without touching the node on the UI thread. */
    private fun pushMailboxesSummary(): String {
        val who = when (val n = Push.mailboxes(this)?.size) {
            null -> "With push on, every approved contact holding a message for you"
            1 -> "Only the mailbox you chose"
            else -> "Only the $n mailboxes you chose"
        }
        val why = Push.refusedWhy(this) ?: return listOfNotNull(
            who,
            WakeSetup.confirmationText(Push.confirmation(this), Push.mailboxes(this), Push.answers(this)),
        ).joinToString(". ")
        return when {
            why.contains("Web Push keys") ->
                "$who. Your push distributor gave no encryption keys, which a household's push server needs; staying connected"
            else -> "$who. Your push server isn't public, so choose your household's mailbox; staying connected until then"
        }
    }

    /**
     * Chooses who gets this phone's push endpoint: every mutually approved
     * contact, or only chosen mailboxes (the household's mailbox at home,
     * whose operator allows the household's push server). Contacts left out
     * can't wake the phone; what they hold waits in a mailbox you share, or
     * until Threnody next connects.
     */
    private fun pushMailboxes() {
        val n = node ?: return
        Threading.background {
            val contacts = n.contacts().filter { it.mutuallyApproved && !it.blocked }
            val chosen = Push.mailboxes(this).orEmpty().toSet()
            runOnUiThread {
                val names = contacts.map { it.name ?: Threnody.short(it.fingerprint) }
                val on = BooleanArray(contacts.size) { contacts[it].fingerprint in chosen }
                SecureBuilder(this)
                    .setTitle("Who can wake this phone")
                    .setMultiChoiceItems(names.toTypedArray(), on) { _, i, c -> on[i] = c }
                    .setPositiveButton("Only these") { _, _ ->
                        val pick = contacts.filterIndexed { i, _ -> on[i] }.map { it.fingerprint }
                        applyPushMailboxes(n, pick.ifEmpty { null })
                    }
                    .setNeutralButton("Every contact") { _, _ -> applyPushMailboxes(n, null) }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
        }
    }

    private fun applyPushMailboxes(n: uniffi.threnody_ffi.ThrenodyNode, pick: List<String>?) {
        Threading.background {
            val (refused, renewed, renewFailed) = Push.setMailboxes(this, n, pick)
            runOnUiThread {
                // Household builds: with the household's mailbox chosen,
                // push is the default, offered here with what it gives up.
                // The household-mailbox setup: then rings and hints are asked,
                // each with what it reveals.
                val wakeSetup = { pick?.singleOrNull()?.let { m -> WakeSetupUi.household(this, n, m) } }
                if (refused == null && pick != null && BuildConfig.HOUSEHOLD_PUSH && !Push.enabled(this)) {
                    householdPush { wakeSetup() }
                    return@runOnUiThread
                }
                if (refused == null) wakeSetup()
                Toast.makeText(
                    this,
                    WakeSetup.mailboxesSaved(
                        refused,
                        chosen = pick != null,
                        pushOn = Push.enabled(this),
                        renewed = renewed,
                        renewFailed = renewFailed,
                    ),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    /**
     * Household builds ([BuildConfig.HOUSEHOLD_PUSH]): once the household's
     * mailbox is chosen, push is the default. Setup says plainly what it
     * gives up, and staying connected is one tap away.
     */
    private fun householdPush(after: () -> Unit) {
        if (!Push.available(this)) {
            Toast.makeText(this, "No push distributor yet: staying connected", Toast.LENGTH_LONG).show()
            return after()
        }
        SecureBuilder(this)
            .setTitle("Use push with your household's mailbox?")
            .setMessage(
                Push.COVER_TRADE + "\n\n" +
                    "Threnody then sleeps in the background, and your household's mailbox wakes it through your " +
                    "push server at home when a message comes. You can turn this off under \u201cWake up with " +
                    "UnifiedPush\u201d.",
            )
            .setPositiveButton("Use push") { _, _ ->
                Push.enable(this) { ok ->
                    runOnUiThread {
                        Toast.makeText(
                            this,
                            if (ok) "Wake-ups on: Threnody sleeps a minute after you leave it"
                            else "No push distributor chosen; staying connected",
                            Toast.LENGTH_LONG,
                        ).show()
                        after()
                    }
                }
            }
            .setNegativeButton("Stay connected") { _, _ -> after() }
            .setCancelable(false)
            .show()
    }

    /**
     * Chooses the always-on relay: a mutually approved contact (a relay node
     * run on a server, docs/relay-node.md) kept connected at all times, so
     * contacts who use it too can reach this phone through it anywhere.
     */
    private fun alwaysOnRelay() {
        val n = node ?: return
        Threading.background {
            val relays = n.contacts().filter { it.mutuallyApproved && !it.blocked }
            val current = Privacy.alwaysOnRelay(this)
            val connected = current != null && n.anchorConnected()
            runOnUiThread {
                val names = listOf("None") + relays.map { it.name ?: Threnody.short(it.fingerprint) }
                val checked = if (current == null) 0 else relays.indexOfFirst { it.fingerprint == current } + 1
                SecureBuilder(this)
                    .setTitle(
                        when {
                            current == null -> "Always-on relay"
                            connected -> "Always-on relay · connected"
                            else -> "Always-on relay · not connected"
                        },
                    )
                    .setSingleChoiceItems(names.toTypedArray(), checked) { d, i ->
                        d.dismiss()
                        val fp = if (i == 0) null else relays[i - 1].fingerprint
                        Threading.background {
                            Privacy.setAlwaysOnRelay(this, fp)
                            runOnUiThread {
                                Toast.makeText(
                                    this,
                                    if (fp == null) "No always-on relay" else "Keeping ${names[i]} connected",
                                    Toast.LENGTH_SHORT,
                                ).show()
                            }
                        }
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
        }
    }

    /** This account's devices; tap one to rename it, or to remove another one. */
    private fun devices() {
        val n = node ?: return
        Threading.background {
            val list = n.devices()
            runOnUiThread {
                // One row per device: its name, "This device" beside ours, and
                // its fingerprint underneath; tap to rename or remove.
                lateinit var dialog: android.app.AlertDialog
                val box = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, dp(Design.xs), 0, 0)
                }
                for (d in list) {
                    val name = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        addView(label(d.name, 16f, R.color.text, Design.weightMedium).apply {
                            ellipsize = android.text.TextUtils.TruncateAt.END
                        }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
                        if (d.thisDevice) addView(label("This device", 12f, R.color.accent, Design.weightMedium).apply {
                            background = rounded(color(R.color.accent_container), dp(10).toFloat())
                            setPadding(dp(8), dp(2), dp(8), dp(2))
                        })
                    }
                    val texts = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(name, matchWrap)
                        addView(label(Threnody.short(d.fingerprint), 13f, R.color.muted).apply {
                            typeface = android.graphics.Typeface.MONOSPACE
                        })
                    }
                    box.addView(LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(Design.xl), dp(Design.md), dp(Design.xl), dp(Design.md))
                        minimumHeight = dp(Design.touchTargetMin)
                        background = ripple()
                        addView(iconTile(R.drawable.ic_phone_device, 40))
                        addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dp(Design.lg) })
                        setOnClickListener { dialog.dismiss(); deviceActions(d, list.size) }
                    }, matchWrap)
                }
                dialog = SecureBuilder(this)
                    .setTitle("Your devices")
                    .setView(android.widget.ScrollView(this).apply { addView(box) })
                    .setPositiveButton("Link a new device") { _, _ -> linkDevice() }
                    .setNegativeButton("Close", null)
                    .create()
                dialog.show()
            }
        }
    }

    /** Rename; for another device (not the account's only one), remove it too. */
    private fun deviceActions(d: DeviceInfo, count: Int) {
        if (d.thisDevice || count < 2) return renameDevice(d.fingerprint, d.name)
        SecureBuilder(this)
            .setTitle(d.name)
            .setItems(arrayOf("Rename", "Remove from account")) { _, i ->
                if (i == 0) renameDevice(d.fingerprint, d.name) else removeDevice(d)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun removeDevice(d: DeviceInfo) {
        SecureBuilder(this)
            .setTitle("Remove ${d.name}?")
            .setMessage("It leaves your account: your other devices and your contacts stop trusting it, " +
                "and it gets no more of your messages. Do this for a lost or retired device. " +
                "To use it again, link it anew.")
            .setPositiveButton("Remove") { _, _ ->
                val n = node ?: return@setPositiveButton
                Threading.background {
                    try {
                        n.removeDevice(d.fingerprint)
                        runOnUiThread { Toast.makeText(this, "Removed ${d.name}", Toast.LENGTH_SHORT).show() }
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't remove it: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun renameDevice(fingerprint: String, current: String) {
        val field = input("Name", current, InputType.TYPE_TEXT_FLAG_CAP_WORDS)
        SecureBuilder(this)
            .setTitle("Rename device")
            .setMessage("Your other devices and your contacts see this name.")
            .setView(padded(field))
            .setPositiveButton("Save") { _, _ ->
                val name = field.text.toString().trim()
                val n = node ?: return@setPositiveButton
                if (name.isEmpty()) return@setPositiveButton
                Threading.background {
                    try {
                        n.renameDevice(fingerprint, name)
                        runOnUiThread { Toast.makeText(this, "Renamed to $name", Toast.LENGTH_SHORT).show() }
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't rename: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun linkDevice() {
        val n = node ?: return
        val addr = Threnody.inviteAddr(this, Threnody.listenAddr.substringAfterLast(':')).ifEmpty { null }
            ?: return failed("No network: both devices need to be on the same network.")
        showCode(
            "Link a new device",
            "On the new device, choose “Join another device's account” and scan or paste this. " +
                "It works once. Only show it to your own devices.",
            n.createLinkCode(addr),
            "Account ${n.accountFingerprint()}",
            secret = true,
            // Closed rather than shared: the code goes soon after.
            onDone = { Threading.background { n.closeLinkCodes() } },
        )
    }

    /**
     * A dialog showing [code] as a QR code, with copy and share. A [secret]
     * code is copied marked sensitive, kept out of clipboard previews.
     */
    private fun showCode(
        title: String,
        help: String,
        code: String,
        footer: String,
        secret: Boolean = false,
        extraHelp: String? = null,
        onDone: (() -> Unit)? = null,
    ): android.app.AlertDialog {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(Design.xl), dp(Design.md), dp(Design.xl), dp(Design.md))
        }
        val text = if (extraHelp == null) help else "$help $extraHelp"
        box.addView(label(text, Design.typeBody, R.color.text_secondary, maxLines = 0, weight = Design.weightMedium).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        }, matchWrap)
        try {
            box.addView(QrView(this, qrMatrix(code)), LinearLayout.LayoutParams(dp(240), dp(240)).apply {
                topMargin = dp(Design.lg); bottomMargin = dp(Design.lg)
                gravity = Gravity.CENTER_HORIZONTAL
            })
        } catch (e: Exception) {
            Threnody.say("! QR generation failed: ${e.message}")
        }
        // The link itself is for copying, not reading: small, monospaced, in a
        // tinted box, at most three lines (Copy and Share take all of it).
        box.addView(label(code, 12f, R.color.text_secondary, maxLines = 3).apply {
            typeface = android.graphics.Typeface.MONOSPACE
            ellipsize = android.text.TextUtils.TruncateAt.END
            background = roundedRes(R.color.bubble_in, dp(Design.radiusMd).toFloat())
            setPadding(dp(Design.md), dp(Design.sm), dp(Design.md), dp(Design.sm))
            setTextIsSelectable(true)
        }, matchWrap)
        box.addView(label(footer, Design.typeCaption, R.color.text_secondary, maxLines = 0).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(0, dp(Design.md), 0, 0)
        }, matchWrap)
        return SecureBuilder(this)
            .setTitle(title)
            .setView(android.widget.ScrollView(this).apply { addView(box) })
            .setPositiveButton("Share") { _, _ ->
                startActivity(Intent.createChooser(
                    Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, code), title))
            }
            .setNeutralButton("Copy") { _, _ ->
                val clip = ClipData.newPlainText(title, code)
                if (secret) {
                    // ClipDescription.EXTRA_IS_SENSITIVE from Android 13; the key works before it too.
                    clip.description.extras = android.os.PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                }
                getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
                onDone?.invoke()
            }
            .setNegativeButton("Done") { _, _ -> onDone?.invoke() }
            .setOnCancelListener { onDone?.invoke() }
            .show()
    }

    /** A one-value field (a name, a link) that wraps when long. */
    private fun input(hint: String, value: String?, flags: Int = InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS) = EditText(this).apply {
        this.hint = hint
        inputType = InputType.TYPE_CLASS_TEXT or flags
        wrapping(newlines = false, max = 4)
        setText(value ?: "")
    }

    private fun padded(v: View) = LinearLayout(this).apply {
        setPadding(dp(24), dp(8), dp(24), 0)
        addView(v, matchWrap)
    }

    /**
     * `scanned`: the invite came from a QR code or a tap, so naming them
     * comes next. `tapped`: from a tap; `mutual`: the other phone got our
     * fingerprint too, so we'll be each other's contacts once we connect.
     */
    private fun addContact(prefill: String?, scanned: Boolean = false, tapped: Boolean = false, mutual: Boolean = true) {
        val field = input("Invite link, handle or host:port", prefill)
        // A copied invite (say, from the camera app) fills itself in.
        if (prefill == null) fillFromClipboard(field, LinkKind.INVITE)
        val name = input("Name (optional; only you see it)", null,
            InputType.TYPE_TEXT_FLAG_CAP_WORDS or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
            addView(field, matchWrap)
            addView(name, matchWrap)
        }
        val both = tapped && mutual
        val dialog = SecureBuilder(this)
            .setTitle(if (both) "Add the person you tapped" else if (scanned) "Add the scanned contact" else "Add a contact")
            .setMessage(
                if (both) "Their phone has your fingerprint, so once you connect you'll be each other's contacts. " +
                    "Give them a name you'll recognise, if you like. You'll check their safety number together later."
                else if (scanned) "Give them a name you'll recognise, if you like. You'll check their safety number together later."
                else "Scan or paste their invite, or type their handle (name-XXXX-XXXX). You'll check their safety number together later."
            )
            .setView(fields)
            .setPositiveButton("Connect") { _, _ ->
                val target = field.text.toString().trim()
                // A hand-edited link isn't the phone we tapped.
                connect(target, name.text.toString().trim(), expect = tapped && target == prefill)
            }
            .setNeutralButton("Scan") { _, _ -> scan() }
            .setNegativeButton("Cancel", null)
            .show()
        if (scanned || tapped) {
            name.requestFocus()
            dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE)
        }
    }

    private val scanLauncher = ActivityResultRegistry.get(this)

    private fun scan() {
        scanLauncher.launch(Intent(this, ScanActivity::class.java)) { resultCode, data ->
            if (resultCode != RESULT_OK) return@launch
            val text = data?.getStringExtra(ScanActivity.RESULT)?.trim() ?: return@launch
            val info = classifyLink(text)
                ?: return@launch failed("That QR code isn't a Threnody invite, link code or directory link.")
            when (info.kind) {
                LinkKind.INVITE -> addContact(
                    info.link,
                    scanned = true,
                    tapped = data.getBooleanExtra(ScanActivity.TAPPED, false),
                    mutual = data.getBooleanExtra(ScanActivity.MUTUAL, true),
                )
                LinkKind.DEVICE_LINK -> joinAccount(info.link)
                LinkKind.DIRECTORY -> DirectoryUi.add(this, info.link)
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (!ActivityResultRegistry.dispatch(this, requestCode, resultCode, data)) {
            super.onActivityResult(requestCode, resultCode, data)
        }
    }

    /**
     * The Threnody invite, link code or directory link on the clipboard, if
     * it holds exactly one (`classifyLink`, shared with the Linux app).
     */
    private fun copiedLink(): LinkInfo? = try {
        getSystemService(ClipboardManager::class.java)?.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)?.coerceToText(this)?.toString()
            // classifyLink takes at most 4096 characters; don't pass a huge clip.
            ?.take(4097)
            ?.let { classifyLink(it) }
    } catch (_: SecurityException) {
        null
    }

    /**
     * Fingerprints our own invites and link codes carry: every device of the
     * account (this one included) and each anonymous identity. A node call:
     * run it in the background.
     */
    private fun ownFingerprints(n: ThrenodyNode): Set<String> =
        (n.devices().map { it.fingerprint } + n.deviceFingerprint() +
            Threnody.personaIds().mapNotNull { Threnody.personaNode(it)?.deviceFingerprint() }).toSet()

    private fun isOwn(info: LinkInfo, own: Set<String>) =
        info.kind != LinkKind.DIRECTORY && info.fingerprint in own

    /** Fills an empty `field` with a copied link of `kind` that isn't one of ours. */
    private fun fillFromClipboard(field: EditText, kind: LinkKind) {
        val info = copiedLink()?.takeIf { it.kind == kind } ?: return
        val n = node ?: return
        Threading.background {
            val own = ownFingerprints(n)
            runOnUiThread {
                if (!isOwn(info, own) && field.text.isEmpty()) field.setText(info.link)
            }
        }
    }

    /** The copied link last offered, so it's offered once. */
    private var offered: String? = null

    // The clipboard can only be read while the window has focus.
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) return
        val info = copiedLink() ?: return
        val n = node ?: return
        if (info.link == offered) return
        Threading.background {
            val own = ownFingerprints(n)
            val subscribed = n.directories().map { it.idHex }.toSet()
            runOnUiThread {
                if (isFinishing || info.link == offered) return@runOnUiThread
                // Not our own invite or link code (say, just copied from "My
                // invite" here or on another device of the account), nor a
                // directory we already subscribe to.
                if (isOwn(info, own)) return@runOnUiThread
                if (info.kind == LinkKind.DIRECTORY && info.directoryIdHex in subscribed) return@runOnUiThread
                offered = info.link
                offerCopied(info)
            }
        }
    }

    private fun offerCopied(info: LinkInfo) {
        val link = info.link
        when (info.kind) {
            LinkKind.DIRECTORY -> SecureBuilder(this)
                .setTitle("Subscribe to the copied directory?")
                .setMessage(link)
                .setPositiveButton("Subscribe") { _, _ -> DirectoryUi.subscribe(this, link) }
                .setNegativeButton("Not now", null)
                .show()
            LinkKind.INVITE -> SecureBuilder(this)
                .setTitle("Add the copied invite?")
                .setMessage(link)
                .setPositiveButton("Connect") { _, _ -> connect(link) }
                .setNegativeButton("Not now", null)
                .show()
            // Joining someone else's account is the worst a copied link can
            // lead to (a web page can write one): say so, and name the device.
            LinkKind.DEVICE_LINK -> SecureBuilder(this)
                .setTitle("Join with the copied link code?")
                .setMessage("$link\n\nDevice ${info.fingerprint ?: "?"}\n\n$OWN_DEVICES_ONLY")
                .setPositiveButton("Continue") { _, _ -> joinAccount(link) }
                .setNegativeButton("Not now", null)
                .show()
        }
    }

    /**
     * Dials `target`; a `name` given is what we call them (only here).
     * `expect`: we tapped phones with them, so take them as a contact even
     * if they reach us first (a request already waiting is accepted).
     */
    private fun connect(target: String, name: String = "", expect: Boolean = false) {
        if (target.isEmpty()) return
        val n = node ?: return
        val handle = !target.contains("://") && Regex("^@?[A-Za-z0-9_.]+[- ]").containsMatchIn(target) &&
            target.count { it.isLetterOrDigit() } >= 9 && !target.contains(':')
        // Finding someone can take a while (their app may be in the
        // background): say what is going on rather than a two-second toast.
        val status = label(connectStage(0, handle), maxLines = 4)
        val dialog = SecureBuilder(this)
            .setTitle(if (handle) "Looking for $target" else "Connecting")
            .setView(padded(status))
            .setNegativeButton("Hide") { _, _ -> }
            .show()
        val started = android.os.SystemClock.elapsedRealtime()
        val ticker = object : Runnable {
            override fun run() {
                if (!dialog.isShowing) return
                status.text = connectStage(android.os.SystemClock.elapsedRealtime() - started, handle)
                status.postDelayed(this, 1000)
            }
        }
        status.postDelayed(ticker, 1000)
        Threading.background {
            try {
                if (expect) n.expectContact(target, null)
                val peer = n.connect(target)
                if (name.isNotEmpty()) {
                    try { n.setName(peer, name) } catch (e: Exception) { Threnody.say("! naming a contact: ${e.message}") }
                }
                val key = Threnody.key(n.contacts(), peer)
                runOnUiThread {
                    dialog.dismiss()
                    openChat(key, peer)
                }
            } catch (e: Exception) {
                runOnUiThread {
                    dialog.dismiss()
                    failed("Couldn't connect: ${e.message}")
                }
            }
        }
    }

    /** What connecting to someone is likely doing `ms` in. */
    private fun connectStage(ms: Long, handle: Boolean): String = when {
        ms < 4_000 && !handle -> "Trying the addresses in the link\u2026"
        ms < 12_000 -> "Looking them up\u2026"
        ms < 45_000 -> "Waiting for them to answer. They need Threnody open, or opened in the last few minutes."
        else -> "Still trying, through relays if need be. This can take up to two minutes; " +
            "you can hide this and their chat opens when they answer."
    }

    private fun joinAccount(prefill: String?) {
        val field = input("threnody-link://…", prefill)
        if (prefill == null) fillFromClipboard(field, LinkKind.DEVICE_LINK)
        SecureBuilder(this)
            .setTitle("Join another device's account")
            .setMessage("This device becomes part of that account: your contacts see both as you. " +
                "Get the code from “Link a new device” on the other device. " +
                "Only use a code you made yourself: whoever made it gets this device's contacts and history.")
            .setView(padded(field))
            .setPositiveButton("Join") { _, _ ->
                val code = field.text.toString().trim()
                val n = node ?: return@setPositiveButton
                Threading.background {
                    try {
                        val account = n.linkWith(code)
                        runOnUiThread { Toast.makeText(this, "Joined account ${Threnody.short(account)}", Toast.LENGTH_LONG).show() }
                        refresh()
                    } catch (e: Exception) {
                        runOnUiThread { failed("Couldn't join: ${e.message}") }
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /**
     * `threnody://` invites and `threnody-dir://` directories, from a tapped
     * link. Device-link codes come only from an in-app scan or paste, so a
     * tapped `threnody-link://` code only says where to enter it.
     */
    private fun handleLink(intent: Intent?) {
        val uri = intent?.takeIf { it.action == Intent.ACTION_VIEW }?.dataString ?: return
        // Handle each link once, not again after rotation.
        intent.action = null
        val info = classifyLink(uri)
            ?: return Toast.makeText(this, "That isn't a Threnody link", Toast.LENGTH_LONG).show()
        when (info.kind) {
            LinkKind.INVITE -> addContact(info.link)
            LinkKind.DEVICE_LINK -> failed(
                "A link code can't be opened from a link. To join that account, open Settings, " +
                    "“Join another device's account”, and scan or paste the code from " +
                    "“Link a new device” on the other device."
            )
            LinkKind.DIRECTORY -> DirectoryUi.add(this, info.link)
        }
    }

    private fun failed(msg: String) {
        SecureBuilder(this).setMessage(msg).setPositiveButton("OK", null).show()
    }

    // Android 10–12; from 13 the search box takes Back itself.
    @Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
    override fun onBackPressed() {
        if (search.isOpen) search.close() else super.onBackPressed()
    }

    override fun onDestroy() {
        super.onDestroy()
    }

    companion object {
        /** Most messages a search lists. */
        private const val MAX_RESULTS = 200
        private const val UI_PREFS = "ui"
        private const val TAB = "list_tab"
        private const val FOLDER = "folder:"
        private const val ARCHIVED = "archived"
        /** Said with a copied link code offered: whoever made it gets this device's contacts and history. */
        private const val OWN_DEVICES_ONLY = "Only continue if you made this code on one of your own devices: " +
            "joining shares your contacts and history with that account."
    }
}