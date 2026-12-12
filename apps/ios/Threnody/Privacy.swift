import Foundation

/// Applies the privacy settings (`Prefs`) to nodes, as Android's
/// `Threnody.applyPrivacyTo` and Linux's `apply_privacy_to` do. Safe from
/// any thread: nodes are opened off the main thread, and the settings
/// must hold before they listen.
enum Privacy {
    /// Disappearing-timer choices, in seconds (nil = off).
    static let timers: [(String, UInt32?)] = [
        ("Off", nil), ("30 seconds", 30), ("5 minutes", 300), ("1 hour", 3600),
        ("1 day", 86_400), ("1 week", 604_800), ("4 weeks", 2_419_200),
    ]

    private static let lock = NSLock()
    private static var meteredNow = false

    /// On an expensive or Low Data Mode network: cover traffic slows down.
    static var metered: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return meteredNow
        }
        set {
            lock.lock()
            meteredNow = newValue
            lock.unlock()
        }
    }

    /// The cover-traffic interval the settings and network call for.
    static var coverMs: UInt32? { coverIntervalMs(on: Prefs.flag(Prefs.cover), metered: metered) }

    /// Whether the network's meteredness has been read once.
    private static var meteredKnown = false
    /// Each identity's meteredness as its cover rate follows it, while a
    /// change hasn't reached it yet; absent, it follows `metered`.
    private static var heldMetered: [ObjectIdentifier: Bool] = [:]
    /// Each identity's latest pending switch, by number.
    private static var switches: [ObjectIdentifier: Int] = [:]

    /// The cover interval for one identity's node (see `meteredChanged`).
    static func coverMs(for n: ThrenodyNode) -> UInt32? {
        lock.lock()
        let m = heldMetered[ObjectIdentifier(n)] ?? meteredNow
        lock.unlock()
        return coverIntervalMs(on: Prefs.flag(Prefs.cover), metered: m)
    }

    /// The network's meteredness was read. The first reading applies at
    /// once, to every identity; a later change reaches each identity's
    /// cover rate after a random 1 to 10 minutes of its own, so the main
    /// identity and anonymous ones don't change rate together (as on
    /// Android and Linux).
    static func meteredChanged(_ new: Bool, nodes: [ThrenodyNode]) {
        lock.lock()
        let first = !meteredKnown
        meteredKnown = true
        let was = meteredNow
        if was != new && !first {
            for n in nodes where heldMetered[ObjectIdentifier(n)] == nil {
                heldMetered[ObjectIdentifier(n)] = was
            }
        }
        meteredNow = new
        lock.unlock()
        for n in nodes { n.setCoverTraffic(intervalMs: coverMs(for: n)) }
        guard was != new && !first else { return }
        for n in nodes {
            let id = ObjectIdentifier(n)
            lock.lock()
            let gen = (switches[id] ?? 0) + 1
            switches[id] = gen
            lock.unlock()
            let delay = Double(Int.random(in: 60...600))
            DispatchQueue.global().asyncAfter(deadline: .now() + delay) {
                Privacy.lock.lock()
                // A later change has its own switch.
                let current = Privacy.switches[id] == gen && Privacy.meteredNow == new
                if current { Privacy.heldMetered[id] = new }
                Privacy.lock.unlock()
                if current { n.setCoverTraffic(intervalMs: Privacy.coverMs(for: n)) }
            }
        }
    }

    /// Applies every setting to `n`. Call it before `listen`, so a node
    /// never joins the DHT for a moment when the user turned that off.
    /// Anonymous identities never reach across the internet.
    static func apply(to n: ThrenodyNode, persona: Bool) {
        n.setUseVolunteers(on: Prefs.flag(Prefs.volunteers))
        n.setCoverTraffic(intervalMs: coverMs(for: n))
        n.setPaceMessages(on: Prefs.flag(Prefs.pace))
        n.setOnionFirst(on: Prefs.flag(Prefs.onion))
        n.setStripMetadata(on: Prefs.flag(Prefs.strip))
        n.setSendReadReceipts(on: Prefs.flag(Prefs.sendRead))
        n.setReachInternet(on: Prefs.flag(Prefs.reach) && !persona)
        n.setDefaultDisappearing(seconds: Prefs.number(Prefs.timer).map { UInt32(clamping: $0) })
    }

    /// Applies the settings to the main node and every anonymous identity's.
    @MainActor static func applyAll(_ store: NodeStore) {
        if let n = store.node { apply(to: n, persona: false) }
        for n in store.personaNodes { apply(to: n, persona: true) }
    }
}
