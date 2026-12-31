# Appendix N: Reaching Contacts Across the Internet

Status: **sections 1 to 5 are implemented** (QUIC, candidates, DHT rendezvous, hole punching, fast recovery) for 0.3.0. Router port mapping (section 0) is built (UPnP IGD, PCP, NAT-PMP). Meeting points (section 6) are implemented since 1.1.0. Field test, 2026-10-05: a Pixel 8a on AT&T LTE (carrier-grade NAT, Wi-Fi and Bluetooth off) and a laptop behind a home router found each other through the public DHT and connected directly over QUIC through both NATs, about two minutes after the phone left Wi-Fi.

## The problem

Two devices can only form a session if one of them accepts an incoming connection from the other. Today that rarely holds away from home:

- **Phones on mobile data** sit behind carrier-grade NAT and accept nothing from outside.
- **Home devices** sit behind a router, at a private address such as `192.168.x.y`.
- **Threnody has no server**, so there is no rendezvous point or relay in the middle.

So two contacts meet only on the same network (LAN discovery, Appendix E), over Bluetooth (K) or Wi-Fi Direct (L), or through a mutual contact who is reachable (relays, G; onion circuits, I; mailboxes, H). This appendix makes contacts reach each other directly across the internet, with no server of Threnody's own.

## Goals

- **Two NATed contacts connect directly:** for example, a phone on mobile data and a laptop at home, with nothing configured on either router.
- **No Threnody infrastructure.** No servers to run, trust or take down.
- **No new metadata for a passive observer.** Who talks to whom stays hidden from everyone but the two devices themselves.
- **Approved contacts only.** Nobody else can find or reach a device this way.
- **Graceful fallback.** When a direct path can't be made, relays, onion circuits and mailboxes through contacts still work as they do now.

## Non-goals

- **Getting through symmetric NAT on both ends.** When both devices' NATs assign a new outside port for every destination, port prediction is unreliable. That case needs a relay through a reachable contact, or a meeting point at a volunteer relay (section 6).
- **Reaching strangers through contact records.** The records here exist only for mutually approved contacts. First contact uses an invite or a handle, which meet in the DHT the same way but under a key of their own (Appendix S), or a QR code, Bluetooth or the LAN.

## Overview

0. **Asking the router first.** The node asks its router to forward its port (section 0). When that works, the forwarded address is a candidate contacts can dial without punching a hole.
1. **UDP transport.** Sessions also run over QUIC on the same port number as TCP (UDP 7450). NAT hole punching works with UDP. QUIC only carries bytes: the Threnody handshake (Appendix A) and ratchet (B) run inside one QUIC stream, unchanged.
2. **Learning your own addresses** (candidates): your public address and port as seen from outside, your LAN addresses, and global IPv6 addresses.
3. **Rendezvous through the public BitTorrent DHT** (Mainline, BEP 5 and BEP 44). Each node stores its current candidates for each mutually approved contact, encrypted under a key only the two of them share. The record is stored under a storage key that rotates.
4. **Hole punching.** Both sides send probes to each other's candidates, which opens a path through both NATs and firewalls. Then one side starts the QUIC connection.

## 0. Router port mapping

Most home routers let a device on the network request a port forward, using UPnP IGD, NAT-PMP or its successor PCP (RFC 6887).

- **Requesting the mapping.** A node asks its router to forward its TCP and UDP port (7450 by default) to itself, trying UPnP first, then PCP, then NAT-PMP, with a two-hour lease that renews on its own. It removes the mapping on shutdown and when internet reachability is turned off, and makes no request while it is off, so never for an anonymous identity. The apps apply the saved setting before the node starts listening, so a node with it off never joins the DHT, even for a moment. Only IPv4 is mapped; IPv6 needs no mapping. The CLI's `--no-portmap` leaves the router alone while everything else in this appendix stays on (DHT records, hole punching, the anchor): for a machine whose port forward, if any, its owner sets up by hand, such as a household's mailbox at home, which shouldn't open a public entrance on its own.
- **Learning the public address.** The router reports the public address in its answer, and it becomes a reflexive candidate (section 2). When the mapping is lost or changes, candidates are gathered again.
- **Passing it on.** Like any candidate, it goes to contacts in `Paths` during a session (section 5) and in DHT records (section 3), so a phone that left home Wi-Fi can dial it at once.
- **When the DHT is still needed:** when the mapping is refused, or the address changed and the contact hasn't seen the new one yet.

This covers the common case of a phone reaching a home computer cheaply, with nothing published anywhere. It doesn't help two phones on mobile data, whose carriers do the NAT and offer no mapping. That case is what sections 1 to 4 are for.

## 1. QUIC transport

- **The endpoint.** Each node runs one QUIC endpoint (the `quinn` crate) on one UDP socket, the same port number as its TCP listener. Every outgoing probe and connection comes from this socket, so the outside port a NAT assigns stays the same for all of them.
- **TLS is only a wrapper.** QUIC requires TLS, so each node uses a throwaway self-signed certificate, and certificates aren't checked. The Threnody handshake inside the stream authenticates both identities and pins fingerprints, exactly as over TCP, so QUIC's own encryption adds a layer without being relied on. ALPN is `threnody/1`.
- **One stream per session.** A session uses one bidirectional QUIC stream, handed to the existing `connect_stream` / `accept_stream`. Framing, padding and cover traffic (Appendix C) are unchanged.
- **Keeping the path open.** NAT mappings expire, often within 30 s for UDP, so idle sessions need keepalives. Cover traffic (one frame every 2 s, or 10 s on mobile data) already keeps the path open. With cover traffic off, an empty frame every 10 s does instead, and slower cover is helped by a QUIC keepalive every 25 s.
- **Dialing an address falls back to QUIC** when TCP fails, so an address that only answers on UDP still works. (An invite flag for "UDP too" isn't needed for that and isn't implemented.)
- **Dead TCP sessions are noticed within about a minute** (TCP keepalive every 10 s after 30 s idle, and a 60 s limit on unacknowledged writes). A phone that leaves Wi-Fi sends nothing, and until its old session ends the other side neither publishes for it correctly nor punches toward it.

## 2. Candidates

A node gathers its candidates as follows:

- **Reflexive (as seen from outside).**
  - Every session peer reports, inside the encrypted session, the address and port it sees us at: a new `Observed` message.
  - DHT nodes report the address they see a query come from (the `ip` field of BEP 42). The node pings a few DHT nodes *from its QUIC socket* (a few well-known ones plus some from its routing table), so the answer is the outside address and port of that very socket. No STUN server is needed. Libtorrent-based nodes answer with `ip`; some others don't. If none answers, the DHT client's own view of our IP, with our port, is used as a guess (many NATs keep the port).
  - A candidate that two independent observers agree on, or that a mutually approved contact reports, is trusted; the node waits for up to three DHT answers so two can outvote one. With none trusted, the addresses at an IP two observers (or the DHT client's own view) agree on are kept with whatever ports they came with: an address that changes for each destination marks this NAT as symmetric. So a single DHT node can't add an address of its choosing, and can't make the NAT look symmetric when two others agree.
- **Local:** the LAN (IPv4) address the system would send from, for two devices behind the same NAT that can't see each other's discovery beacons.
- **IPv6:** the global unicast address the system would send from, plus up to two global IPv6 addresses peers or DHT nodes report seeing us at (a temporary address can differ from the preferred one). A reported IPv6 address counts only if a mutually approved contact reports it, two DHT nodes agree on it, or it is in the /64 of one of our own addresses: as for IPv4, one DHT node can't add an address of its choosing. With IPv6 there's no NAT to cross, only a firewall, and probing usually opens it. Many mobile carriers are IPv6-first, so this alone covers a large share of mobile cases.

Only mutually approved contacts' `Observed` reports count: anyone else could steer our probes toward an address of its choosing.

A node offers at most 12 candidates (at most four reflexive ones from observers, besides any the router maps), ordered IPv6, then local, then reflexive (the order contacts probe and dial them in). Candidates are re-gathered whenever the network changes (the platform reports it: Android's network callback, GNetworkMonitor on Linux, NWPathMonitor on iOS) and every 10 minutes, or every 30 seconds while the outside address is still unknown.

The QUIC socket carries these pings and the probes as well as QUIC. A wrapper around the socket takes them out before the QUIC endpoint sees them: probes have the QUIC fixed bit clear (QUIC "bit greasing" is turned off, so no peer clears it), and DHT replies are bencoded dictionaries marked as replies.

## 3. Rendezvous in the Mainline DHT

The Mainline DHT is the public network BitTorrent clients use: millions of nodes, no operator. BEP 44 lets anyone store a small signed, mutable value (up to 1,000 bytes) under an Ed25519 public key plus an optional salt.

### Keys

These keys are derived from the pairwise discovery key `D(A,B)` that LAN discovery already keeps for each mutually approved contact (Appendix E). Both sides hold it, and revocation deletes it.

```
epoch      = unix_seconds / 3600
seed(X→Y)  = KDF(D, "rendezvous signing key" || id_X || epoch)  -- X's records for Y
signer     = Ed25519 key pair from seed(X→Y)
salt       = KDF(D, "rendezvous salt" || id_X || epoch)[0..16]
enc_key    = KDF(D, "rendezvous encryption" || id_X || epoch)
```

Both sides can derive both directions, so each reads the other's record without having published anything. The DHT key changes every hour. The values look random, and no Threnody identity appears anywhere. Records are fetched for the current hour and the previous one, and for each discovery key still kept (the current one and the two before it), as LAN discovery does.

### Record

```
value = nonce (24) || XChaCha20-Poly1305(enc_key, nonce, Candidates, aad = "threnody rendezvous v1")
Candidates = { 0: [* candidate], 1: issued_ms uint, 2: flags uint, ? 3: seeking_until_ms uint }
candidate  = [kind uint (1 reflexive, 2 local, 3 IPv6), addr bstr (4 or 16), port uint]
flags: 1 symmetric NAT suspected
```

Every record is padded to the same length (384 bytes before encryption, so every value is 424 bytes), so its size doesn't reveal how many candidates a node has. A record carries at most 12 candidates. Key `4` (meeting points) is described in section 6.

- **Publishing.**
  - For each mutually approved contact that isn't blocked, connected or not, a node publishes its record when its candidates change, and otherwise every 30 minutes, at a point in the 30 minutes chosen at random for each contact (the record moves to a new hour's key at that point too), so the records don't go out together. BEP 44 sequence numbers are seconds since the start of the hour before the key's (since 2026-01-01 for a recovery slot), not millisecond times. Right after an upgrade from a version that used millisecond times, DHT nodes refuse the smaller numbers until the hour's key changes (a recovery slot's until the old value expires, about two hours). Records stay current even during a session: a session can die unnoticed, and an old record sends the contact to an old address.
  - When it wants to reach a contact (a message is waiting, or the user opened the chat), it sets `seeking_until` to 20 minutes ahead and republishes at once; when it starts punching, to at least two minutes ahead. Twenty minutes outlasts the background poll, so a contact whose app is in the background still sees the request once.
  - *Seeking shows activity.* The republish and the faster polling are DHT traffic on the sender's network that follows a send to a contact with no session (or opening a chat), which cover traffic can't hide. With *Hide when I send* on (off by default) the republish waits a random time of up to 60 s instead of going at once, so it no longer dates the send to the second, but the faster polling for the next 20 minutes still shows that something was sent or a chat opened, within about a minute.
  - DHT write tokens are bound to the writer's IP address. After a network change the node leaves the DHT and joins again from the new address; otherwise its writes are silently refused for several minutes. It also rejoins after two publishing rounds in which every write failed.
- **Watching.** A node polls the records of contacts it has no session with.
  - It polls every 20 seconds while the app is open, and every 15 minutes in the background. Contacts it is seeking are polled every 15 seconds in between, and only they. The Linux app polls at the open rate while its window is shown, and while it is hidden on an unmetered network with power saver off (a desktop on mains power, where a contact's punch lasts only minutes). Hidden on a metered network or with power saver on, it drops to the background rate.
  - A record that is newer than the last one acted on starts hole punching (section 4). A record that can't be acted on yet (backing off, too many punches) stays "new". A record issued more than 45 minutes ago (one and a half republish periods) is taken for gone and ignored. While the node seeks the contact (a message waits, or its chat is open) and no punch toward it runs, its last addresses are punched again even when its record isn't new, so our probes are going out when it answers late from the background.
- **Cost.** One DHT read or write takes a few round trips and a few kilobytes. Polling ten contacts every 15 minutes is under 1 MB a day.

## 4. Hole punching

Once either side sees the other's fresh candidates:

1. **Both sides probe.** Each side sends a small UDP probe to every candidate of the other (at most 8), once a second, from its QUIC socket. Probes are a 16-byte nonce and a 16-byte tag keyed with `D` (as LAN beacons are), so only the intended contact recognises them. With a contact whose latest `Hello` had feature bit 32768, probes are *timed*: the tag also covers the 5-minute epoch, `unix_seconds / 300`, and the receiver accepts the current and adjacent epochs, so a probe captured on the way and replayed later is not recognised. Each side remembers the bit with the contact (it is needed when there is no session to ask in). The bit describes the contact's build, so it is kept when `D` is replaced or withdrawn and updated by each `Hello`; it is this device's knowledge and is not synced to the user's other devices. A contact with the bit gets timed probes only, and an untimed probe that matches it is ignored. A contact without the bit gets an untimed probe and a timed one, since it may have upgraded since its last `Hello` arrived. A timed probe from any mutually approved contact is recognised whatever the bit says, so two sides that disagree about each other's builds (a session that ended between the two `Hello`s, or right after an upgrade) still recognise each other. A contact that downgrades sends only untimed probes, which are ignored until a session brings its new `Hello`. A peer found only through a handle (Appendix S) gets an untimed probe and a timed one, as a contact without the bit does, and only its untimed probes are recognised. Sending a probe opens this side's NAT mapping and firewall for replies from that address. A probe that arrives tells the receiver a path that works: its source address goes first in the receiver's list.
2. **Overlapping in time.** Both sides must punch at once, but each only learns of the other through polling. So the side that starts (it found a new record, or it seeks the contact) marks its own record as seeking the contact and punches for two minutes. While it still seeks the contact after that, it keeps probing every 5 seconds without dialing, which keeps its NAT open toward the contact. The contact, seeing a record that seeks it, joins in for 60 seconds, even while backing off, and marks its own record as seeking in return, so a seeker that slowed down sees the answer at its next 15-second poll and punches at full rate again. A probe from the contact also makes a node join in.
3. **One side dials.** When a probe arrives, or after 3 seconds, the device with the smaller identity key dials every candidate at once over QUIC, retrying every 5 seconds; the first connection wins. As LAN discovery does, it pins the expected fingerprint.
4. **The handshake decides.** The Threnody handshake inside the QUIC stream authenticates both sides. A probe from anyone else can at most cause a connection attempt that then fails. Checking a probe costs a few hashes per contact key, and anyone can send them, so a node looks at no more than 16 probe-shaped datagrams a second from one source (an IPv4 address or an IPv6 /64) and drops the rest unread.
5. **Fallback.** If nothing connects, the existing paths are tried as today: relays and onion circuits through reachable contacts, and mailboxes for offline delivery. A node relays only between its own mutually approved contacts (Appendix G), so this works only through a contact both people already share. A message none of these can take is held (with the unacknowledged ones, so it survives a restart when small) and goes first in the next session with the contact, instead of failing. The node backs off before starting to punch that contact again: 2, 5, then 15 minutes. Seeking the contact (section 3) and a network change clear the backoff, and a contact's record that seeks us is answered even during it.

**Onion first.** With onion routing on (the default), a punch toward a mutually approved contact first tries to reach it through an onion circuit when one can be built. The same goes for the standby dials and the announcements after a move (section 5): the first standby dial to answer (two may run at once) gives the others their first hop, and sessions from the old network serve as one only once they have been heard from since the move. Probing and dialing as above happen only when no circuit can be built, or when building one fails (Appendix I, *Background reconnection*). A contact reached that way doesn't learn our address. The direct path a call asks for (`upgrade`), the reconnection of a contact in a call with us, and the always-on relay stay direct.

**Symmetric NAT.** With `flags & 1` set on exactly one side, the other side (which has a stable port) dials, and the symmetric side's probes open its own mapping toward that port. That usually works. When both sides are symmetric, the relay fallback applies, and a meeting point the contact's record names (section 6) is tried at once.

**Where this fails in practice.** Hole punching often fails behind symmetric NAT, which many VPNs use, especially when both people are on one. Meeting points (below) cover that case.

## 6. Meeting points

A device that a punch may not reach keeps a *meeting point*: an outgoing link to a volunteer relay (Appendix P) where circuits naming a secret cookie are spliced onto the link. It keeps one when its own NAT looks symmetric, when it is an anonymous identity (whose invites carry no address, Appendix M), or when the user asks for one (`Node::set_meeting_point`, for someone who knows they're behind a VPN: the *I'm behind a VPN* switch in the Android and Linux apps), and only with *Route through volunteer relays* on and a volunteer relay in its directories that it can pay. The symmetric-NAT reason needs internet reachability on; the other two don't. A device keeps one meeting point at a time.

- **Listening.** The device opens an anonymous link to a relay from its directories under a throwaway identity (as a client's first hop does), and sends `Listen { cookie }` (onion op 5, `{ 0: 5, 1: 0, 8: cookie bstr(16), ? 7: token }`), paying with a relay token bound to the cookie. The relay answers `Listening { cookie }` (op 6). It keeps at most 4,096 cookies, 64 from one network (a /24 or /56), one per link, and forgets a cookie when its link ends. A cookie belongs to the first link that registers it until that link ends: a `Listen` for a cookie another link holds is refused, so someone who read the cookie in a record or invite can't take the meeting point over (before 2.0.0 they could, with any token, cutting the device off until its refresh timed out and seeing who came to meet it). The relay checks all of this before the token, so a refused `Listen` spends nothing, and checks tokens on worker threads, a few at a time, within the budget it shares with paid CREATEs (Appendix P). A refused `Listen` gets no answer; the device tries another relay after 15 s. The device sends `Listen` again every minute (free for a cookie the relay already holds), which keeps the link, its NAT mapping and the relay's idle timer alive, and opens a new meeting point elsewhere when the link drops.
- **Publishing.** `Candidates` gets key `4`: up to two `[relay_fp bstr(20), addr bstr(4 or 16), port uint, cookie bstr(16)]`; with one present a record carries at most eight addresses, so it still fits. Older readers ignore the key. The meeting point goes into pairwise records, recovery slots, handle and invite records, and invite links (`&m=`, Appendix S).
- **Meeting.** A finder builds a circuit whose last relay is the meeting relay and EXTENDs with flag `4` and the cookie (Appendix P). The relay passes the CREATE down the registered link, and the device answers as any last hop does, so the finder checks its identity in `CREATED` as for every hop; then it BEGINs a session. A relay extends a hop to a meeting point whether or not the hop paid: it carries the circuit only to someone who asked to be met there. Since anyone holding a record or invite has the cookie, the relay passes on at most 30 such EXTENDs a minute toward one cookie from one carrier (the contact that carried the circuit to it, or a stranger's network, a /24 or /56). Every circuit spliced onto the link arrives at the device from the relay's identity, so all its finders share that link's 64 circuit slots: when they are full, a new CREATE takes the place of the oldest hop on the link that carries nothing yet, and a hop there that hasn't begun a session within 30 s (when its finder gives up) is torn down. Before 2.0.0 someone could hold all 64 slots with unpaid CREATEs, refreshed every two minutes, and so keep everyone else from meeting the device. When the finder holds tokens, the circuit's first relay is another volunteer (up to two such circuits are tried), so the meeting relay doesn't see the finder's address; with none, or when those fail, it goes straight to the meeting relay, which then sees it. A meeting relay that isn't in the finder's directories is dialed at the record's address, and the link's handshake checks it against the fingerprint. Each attempt gets 30 s.
- **When.** A contact whose record names a meeting point is met there when a punch fails, or at once when both sides' NATs look symmetric (the punch still runs). A handle or invite record's meeting point is tried alongside the knock, from a signed record only. An invite link's is tried first.
- **Who learns what.** The meeting relay sees the device's address and that something reached it, not who either side is (the link's identity is thrown away; the session inside the circuit is end to end). With a first relay, no relay sees both addresses. The cookie is all it takes to reach the device there, so it travels only in records and links meant for whoever may reach it, and anyone it reaches still meets the device's own accept policy and stranger limits (Appendix A).


## 5. Fast recovery

Sections 2 to 4 find a contact by polling the DHT; after a network change that took about 1m45s in the field. Fast recovery prepares everything during a live session, so a break is repaired in under a second. It is driven by the platform telling the node, the moment it happens, that the default network changed.

- **Paths.** On each direct session with a mutually approved contact, both sides send `Paths` (feature bit 64): their current candidates, their *standby* candidates (below), and their heartbeat. Both sides also export a per-session *recovery slot* key from the session (`"rendezvous recovery slot"`), naming one DHT record each side can write to if the session breaks.
- **Lease.** Every session sends a frame at least every heartbeat: the cover-traffic interval, or an empty frame every 10 s when cover traffic is off. The heartbeat is at most 2 minutes: slower cover traffic still sends a frame that often. Silence for two heartbeats plus two seconds ends the session. Silence means no bytes at all: the bytes of a large frame (a file) count as they arrive, so a frame may take longer than the lease, but a frame whose bytes stop coming partway still lets the lease run out. So do frames waiting to be read after a long write of our own. The lease is about 6 s on Wi-Fi and 22 s on mobile data, so both sides notice a loss within seconds of each other. A session inside a relay or onion circuit beats every 16 cover intervals instead (at least 10 s, at most 120 s), and says so in its `Paths`: each of its frames takes two cells, and the links under it carry one per interval, so beating faster would queue cells on them without end. Losing a link tears its circuits down at once anyway. When the cover-traffic interval changes mid-session (a network turning metered, say), each session sends `Paths` with the new heartbeat at once, outside the schedule, before it starts sending less often; the peer's lease follows the latest `Paths`. Only sessions that *fail* (errors, lease) start recovery; a session closed on purpose doesn't.
- **Following a slower contact.** `Paths` also carries the sender's own cover interval (key 3, `cover_ms`; absent with cover traffic off). On a direct link, a node sends cover at the slower of its own interval and the contact's, down to one frame per 30 s at most. Every frame wakes a sleeping phone, so a phone that slows its cover with the screen off saved little while its contacts went on sending every 2 s. The interval announced is always the sender's own, never one it follows, so the two sides can't hold each other at a slow rate. A node with *Hide when I send* on doesn't follow (its messages would wait longer for a tick), nor does an anonymous identity. The cost: an observer of the contact's side of the link sees the slower rate too, which the phone's side already showed. Versions before 2.1.1 ignore the key and keep their own rate.
- **Asleep.** A phone's timers stand still while it sleeps, so its own frames could come late enough to end the lease. A frame that wakes it makes it send a beat that is due by the clock, or nearly, at once.
- **Setup goes first.** `Hello`, `Approval` and `Paths` skip the cover-traffic schedule during a session's first 5 seconds (their timing is visible from the handshake anyway). Otherwise, at one frame per 10 s on mobile data, a session that died within half a minute never delivered its lease or paths.
- **Kept across restarts.** Recovery slots and contacts' paths are saved, so an app that was killed and restarted writes its new addresses to the slots its contacts are watching.
- **Standby path.** Only the Android app has one; the Linux and iOS apps report network changes (so the moving side still acts first, below) but keep no standby socket. The app keeps a second UDP socket bound to whichever network is up but isn't the default: mobile data while on Wi-Fi, or a Wi-Fi that has just connected while on mobile data (Android switches to it a moment later, once it has checked it). While on Wi-Fi, that is a socket bound to the mobile network (Rust makes it and hands its descriptor to Kotlin, which calls `Network.bindSocket`), opens a QUIC endpoint on it, and learns its outside address with a DHT ping. The standby addresses go to contacts in `Paths`. Both sides then keep a hole open between the contact's main socket and our standby socket:
  - our standby socket probes the contact's addresses every 45 s, adapting: shorter when a refresh finds the outside port changed (the mapping had expired), slowly longer while it holds, between 20 s and 5 minutes;
  - the contact's main socket probes our standby addresses every 20 s (home routers forget UDP mappings within a minute), or as rarely as our standby socket does when the contact is itself on mobile data, whose NAT keeps mappings longer.
  A standby path on mobile data is kept warm only while it matters, since the probes cost mobile radio time, and only on signals that don't depend on what the user does: the Wi-Fi signal is below -72 dBm, or a call runs on the main identity. A standby path on Wi-Fi is always warm. Contacts get the standby candidates in `Paths` whenever there is a standby, warm or not, and turning it warm or cold sends them nothing: no `Paths`, and the standby socket learns its outside address every 30 minutes on a timer of its own (and when it is made), so turning warm on finds nothing new to tell. A relearn that finds a changed address sends every mutual contact a new `Paths`, and each then runs a keepalive round toward it, at a time that follows the timer and the carrier, not the user. Only a mapping kept warm since the last look (warm then, and probed since) says how long mappings last: the keepalive gap adapts from those alone, so neither a cold spell nor the first look after one moves it. While warm, the standby socket's probes go only to the main addresses of contacts we have a live session with, on the usual keepalive timer, starting with one round as it turns warm. A call on the main identity keeps it warm, so those contacts can tell from those probes when a call runs; nobody else can. The cost of advertising the standby while cold: contacts' main sockets probe our standby addresses every 20 s either way, and the standby's address is learned every 5 minutes, each of which can wake the mobile radio; on a carrier that lets unsolicited IPv6 in, probes to an advertised standby IPv6 address reach the phone and wake it too. Before 2.0.2 the app also kept it warm while open or for ten minutes after a message, and contacts got `Paths` each time that changed, so every mutual contact could tell when the user opened the app or wrote to anyone. Without a warm hole, a quiet Wi-Fi drop is repaired through the probes and recovery slot (about 8–9 s, below). The standby socket waits up to 4 s for its outside address, since an idle mobile radio takes a second or more to wake.
- **Under a VPN.** With a VPN up (Threnody's own, for tunnels, or another app's), Android reports the VPN as the default network, and it stays the default while Wi-Fi and mobile data change beneath it. The app therefore follows the *physical* network: the default one, or under a VPN the one Android would pick (a validated Wi-Fi before mobile data). Before this, a move from Wi-Fi to LTE under the tunnels' VPN went unreported, so the phone advertised its home address for minutes, and the standby socket was bound to Wi-Fi itself. Whether the network is metered (for cover traffic) is read from the physical network too, since a VPN never says it is unmetered.
- **Old observations go.** On a network change the node forgets where session peers and DHT nodes saw it, so gathering never offers the old network's address again.
- **The moving side acts first.** When Android reports that the standby network became the default, the node dials every approved contact through its standby hole at once. If Wi-Fi is back, or there is no warm hole, it gathers its new addresses (DHT pings to cached nodes, no DNS: about 0.3–0.5 s), probes and dials the contact's known addresses, and writes its new addresses to each recovery slot (it rejoins the DHT from the new network first, starting from the nodes it knew).
- **The other side.** Its session fails (an error, or the lease). It probes the contact's standby and last known addresses, reads the contact's recovery slot every 1.5 s for a minute, and probes whatever appears there. It leaves dialing to the side that moved; it dials itself only after 15 s without hearing that side's probes. When neither side moved (a path between them died), the smaller key dials as soon as it hears the other.
- **Records stay findable.** A record is republished when the shared key changes (each session derives a new one, and the contact keeps only the last three), and a record written after our last failed attempt cuts the backoff short, unless two attempts in a row have failed. New addresses from a record join a punch already running, which then dials at once.
- **Bounded reads.** A DHT read takes the newest value that arrives within 3 s rather than waiting for the slowest node, and in the foreground contacts' records are read every 20 s (one read each; older keys and the previous hour only when that misses).
- **Duplicates.** If both sides dial at once, both keep the session dialed by the smaller key when two sessions start within 5 s of each other. Keeping the newest instead made each side keep a different one and lose the other, over and over. The side that drops its copy does so at once, and the other side may hold that copy as its only session for a moment, until the kept one reaches it. So a session that ends within 5 s of starting waits half a second for such a twin before it counts as a disconnection.

**Measured** (2026-10-05, Pixel 8a on AT&T, laptop behind two home NATs), from Android's network-change callback to a session back up:

| Case | Time |
|---|---|
| Wi-Fi off, standby hole warm, defaults | 0.5–1.0 s |
| Wi-Fi back on (standby on the new Wi-Fi, ready before Android switched) | 0.17–0.19 s |
| Standby hole gone stale (no refresh for 60–120 s) | about 8–9 s, via the probes and recovery slot |
| App killed and restarted on mobile data | 14 s from launch |
| Before fast recovery | about 1m45s |

Android itself reported the change about 2.5 s after Wi-Fi was turned off. AT&T kept idle UDP mappings for between 60 and 120 s; the home router forgot them in under 60 s. The home network turned out to be behind two NATs, so router port mapping (section 0) would need both routers to cooperate there.

An app starting after a long time away is found at the contact's next read of its record: within about 20 s while the contact's app is open, 15 minutes in the background.

**Still to do:**
- **Two phones.** Everything above was measured between a phone and a laptop; the lab equivalent is `scripts/nattest.sh` (sudo) and the remaining step is repeating it on-device.

## Privacy

| Who | Learns |
|---|---|
| A passive network observer | UDP traffic to some IP addresses. Not who the devices are. DHT messages are plaintext, though, and our records have a recognisable shape (fixed size, 16-byte salt), so an observer of the device's own traffic can tell it runs Threnody and, from the distinct keys written each hour, roughly how many mutually approved contacts it has. Records go out at a random time per contact rather than all at once, and their sequence numbers are small counters rather than timestamps, but the count still shows over half an hour. |
| DHT nodes | That this IP address stores and fetches small values under random-looking, hourly-changing keys. Not identities, contacts, or how many contacts (records are padded and keys don't link), as long as the node sees only some of the device's writes. A recovery slot (section 5) is the exception: its key is per session, not per hour, so the moves a device makes before the contact reconnects (within a day) are written under one key, and a node near it can tie those addresses together. The DHT nodes closest to one pair's key for the hour see one side write it and the other read it, so a node that happens to sit there, or someone running many nodes to be there, can tie the two IP addresses together as a pair (not who they are). |
| A contact | Our current public addresses. They learn this anyway once a direct session exists. A contact reached through an onion circuit learns no address, but our records still give them to it. |
| Anyone else | Nothing. Without `D(A,B)` they can neither find nor decrypt our records, nor recognise our probes. |

**Trade-offs, stated honestly:**
- **Any DHT participant sees our IP address.** That's inherent in using a public peer-to-peer network, and true of every direct peer-to-peer connection too.
- **A direct connection shows each device's IP address to the other.** So anonymous identities (Appendix M) never punch holes: internet reachability is always off for them, and contacts reach them through relays, onion circuits and their meeting point (section 6).
- **Rendezvous timing:** someone who could watch both devices' DHT traffic could correlate when they look each other up. Hourly key rotation and background polling at fixed intervals blur this but don't remove it.

## Security

- **Authentication is unchanged:** the Threnody handshake inside QUIC, with fingerprints pinned. A forged DHT record or probe can only cause a failed attempt.
- **Replayed probes.** An untimed probe carries no time, so an on-path observer that captured one could replay it from any address for as long as `D` lasts, and the contact, if it is there and not connected, would answer by probing (and perhaps dialing) that address: a way to confirm where it is. Timed probes limit that to about 10 minutes after the capture. A recognised probe makes a node join in even while it backs off from that contact, but it starts a punch toward that peer at most every 2 minutes (unless the node seeks it), and adds at most two new addresses to a punch already under way, so a replayed probe can't keep a node probing someone else's address.
- **Clocks.** Timed probes need the two clocks to agree, as LAN beacons do: a skew under 5 minutes always works, one over 10 minutes never does, and in between it depends on where each clock falls in its epoch. Contacts whose clocks are further apart don't recognise each other's timed probes. They lose the source-address hint and the probe that makes the other side join in, and connect only if the 3-second dial without a probe gets through, which a restrictive NAT can stop. A phone with a hand-set or drifting clock is the likely case. The handshake and sessions themselves don't depend on the clock.
- **Records are encrypted and authenticated** under keys only the two contacts hold. BEP 44 signatures (from keys derived per direction and per epoch) stop DHT nodes from altering them.
- **Revocation** deletes `D(A,B)`. From then on the node neither publishes records for that contact nor reads theirs.
- **Resource limits:** at most 32 probes in flight, punching at most 4 peers at once (at most 2 of them strangers met through a handle or invite, Appendix S), and backoff per contact. Datagrams on the QUIC socket that aren't QUIC (probes, DHT ping replies) wait in a queue of at most 256; a flood beyond that is dropped, as a full socket buffer would drop it. A DHT reply longer than 512 bytes is not taken for one: a ping's reply is under 200.
- **The QUIC endpoint** accepts connections only to run the Threnody handshake. `check_policy` applies as for TCP. A connection's QUIC handshake must finish within 8 s, and the stream must open within 8 s after that. At most 256 inbound connections are in progress at once (from the first packet until the Threnody handshake is done), 16 from one source (an IPv6 source by its /64); more are refused. A connection whose address isn't validated yet first gets a QUIC Retry (RFC 9000 §8.1), which costs the node no state, once 16 are in progress or whenever its source already holds a place. So a spoofed source can't hold memory with one packet, and Initials that claim someone else's address hold at most one of that address's places, never all 16: its owner answers the Retry and still gets in. Every QUIC client follows a Retry, older Threnody nodes included.

## Settings

The feature has a toggle: *Reach contacts over the internet* in the apps' settings (Android: *Settings*, *Connections*; Linux: *Preferences*; iOS: *Settings*), and `--no-rendezvous` in the CLI (`--no-portmap` turns off only the port mapping, section 0). It covers DHT rendezvous, hole punching, router port mapping, the standby path and fast recovery (section 5: no DHT pings from the standby socket, no dials through it), and the meeting places of handles and invite links (Appendix S). With it off, the node never joins the DHT, and invite links carry no key. QUIC itself stays on: it carries sessions to addresses the user dials. A meeting point (section 6) the user asked for, or an anonymous identity's, is kept with it off.

The CLI's `/status` and the Diagnostics screen of the Android and Linux apps show whether the node is in the DHT, its addresses, and whether its NAT looks symmetric. Events (`Addresses`, `Punching`, `PunchFailed`, and diagnostic `ReachNote`s for records published and found) go to the CLI output and the app's diagnostic log.

**Decided (2026-10-05): on by default.** It is what makes mobile data work, and the cost is stated above. The DHT shows your IP address to strangers on that network, but not who you talk to. Anyone who prefers can turn it off. Anonymous identities have it off, since a direct path shows their address to the peer.

## Later: relays take over most of this

Volunteer relays and directories now exist (Appendix P), and meeting points (section 6) let a device that needs one be reached at a relay. Other circuits through volunteers still end by dialing the destination's address. Once a volunteer relay network has critical mass, reachability can change further:

- **Relays become the default path.** Every device behind NAT keeps one outgoing connection to a relay, and contacts reach it there, as Tor onion services do. That also hides each side's IP address from the other, which a direct path can't. Meeting points do this already, but only for devices behind symmetric NAT, anonymous identities and users who ask.
- **Rendezvous remains, in a smaller role.** A contact still has to learn which relay to use, through a relay directory or, as a fallback, the DHT records described here.
- **Direct paths stay as an option** for bandwidth (photos and files), lower delay, and not depending on volunteers' capacity.

So DHT rendezvous is the bridge to a relay network, and afterwards a fallback. The same records already carry a relay to meet at (key `4`, section 6), so the same rendezvous serves both.

## Work plan

0. **Router port mapping:** done (`threnody-net` `portmap`): UPnP IGD, PCP and NAT-PMP, lease renewal, removal on shutdown; the mapped address is a candidate.
1. **QUIC transport:** done (`threnody-net` `quic`): the endpoint on the TCP port's number, dual-stack, dialing and accepting into the existing session code, keepalives, TCP-to-QUIC fallback. Tests over loopback.
2. **Observed addresses:** done: the `Observed` session message (feature bit 32), candidate gathering, DHT pings for the outside address, symmetric-NAT detection.
3. **DHT records:** done (`threnody-core` `rendezvous`, `threnody-net` `reach`): key derivation, record format, padding, publishing and polling with the `mainline` crate. Unit tests for keys and records; an end-to-end test against a local DHT testnet.
4. **Hole punching:** done: probes, the dialing rule, overlap through seeking records, timeouts and backoff. Not yet tested with network namespaces simulating NAT types; tested in the field instead (above).
5. **Wiring:** done: the app toggle, Diagnostics, foreground and network-change hooks, seeking when a chat opens or a message waits; the CLI flag and `/status`. Field test from a phone on mobile data to a laptop at home: passed.
6. **Meeting points:** done (`threnody-net` `meeting`, record key 4 in `threnody-core` `rendezvous`): `Listen`/`Listening`, cookies on the relay, meeting through a circuit. Tests: met through two relays, with no tokens, through an invite link, and nothing for a wrong cookie.

## Dependencies

- `quinn` (QUIC), with `rustls` on the `ring` backend. Its TLS key exchange is classical, which rustls warns about since 0.23.48. That is enough here: the certificate is never checked, and the Threnody handshake inside every connection is post-quantum (Appendix A).
- `rcgen`, for the throwaway certificate.
- `mainline`, for the DHT client and BEP 44 storage.
- `port-control-client`, for section 0 (UPnP IGD, PCP, NAT-PMP).

All are Rust, pure or with `ring`, and build for Android, iOS and Linux.
