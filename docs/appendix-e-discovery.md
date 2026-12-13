# Appendix E: Private LAN Discovery (v1)

Status: implemented in `threnody-core::discovery` (beacons) and `threnody-net::discovery` (UDP transport, automatic dialing). Fulfils spec §7.1 ("automatic discovery of nearby approved devices") and §10 ("automatic local mesh joining among already-approved devices").

## Keys

```
D(A,B) = channel.export("lan discovery key")      -- per session, symmetric
```

The discovery key is stored in each side's contact entry (Appendix C, contact key 8). It is replaced every time a mutually approved session starts, and deleted on revocation.

The previous two keys are kept as well (contact key 11) and are accepted when recognising beacons. When both sides dial at once, two sessions complete and each side may keep a different one as "latest". Without the older keys, the two sides would then stop recognising each other. Revocation deletes all of them. Blocking a contact is a revocation too, and so is one that arrives through contact sync from our other devices (Appendix J): either way the keys go.

Internet rendezvous (Appendix N) derives its DHT keys and hole-punching probes from `D` as well, so only mutually approved contacts find each other that way. Invite links and handles, which reach people who aren't contacts yet, use a meeting place of their own (Appendix S).

## Beacon

```
beacon = nonce (16, random) || port (u16 BE) || tag_1 || ... || tag_k
tag_i  = BLAKE3-keyed(D_i, label || sender_id || epoch (u64 LE) || nonce || port)[0..16]
epoch  = unix_seconds / 300
k      = number of approved peers rounded up to a multiple of 8 (max 64); spare slots random, order shuffled
label  = "threnody v1 2026-10-03 discovery beacon"
```

With more than 64 approved peers, each beacon carries tags for a fresh random 64 of them, so every peer is included over successive beacons. A beacon is at most 1042 bytes. Receivers ignore one whose tags aren't whole 16-byte slots, or number more than 64.

- **Sending.** A node sends a beacon every 10 s to UDP `239.255.84.86:7451`, but only when it has at least one approved peer with a discovery key.
- **Receiving.** A node checks each mutually approved contact's key against the current epoch and its two neighbours.
- **Dialing.** On a match, the node with the smaller identity key dials `(source IP, port)`, pinning the peer's fingerprint, unless it already has a session with the peer. It waits at least 30 s before redialing the same peer. With onion routing on, it first tries an onion circuit when one can be built (Appendix I, *Background reconnection*), so an observer on the network doesn't see the two talk. A LAN contact that is the only possible first hop is dialed directly, at once: it doesn't wait for a first hop the way reconnections over the internet do.

## Properties

- **Unlinkable to outsiders.** Each beacon is a fresh nonce followed by pseudorandom tags. Without a discovery key, two beacons from the same device can't be linked, and they don't reveal any identity. Nor does the listener a beacon points to: over Bluetooth (Appendix K, *Admission*) and on the LAN (*Admission on the listener* below) it answers only contacts that show who they are first, outside the exceptions listed there.
- **Recognisable only by approved peers.** Approval is mutual, and revocation deletes the key.
- **Contact count hidden.** The number of contacts is rounded up to a block of 8.
- **No self-matching.** Each tag binds the sender's identity, so a node doesn't mistake its own beacon for a peer's, even though `D` is symmetric.
- **Replays get no one in, but can show who is a contact.** Dialing pins the fingerprint, and the dialer checks it before showing its own identity in the handshake (Appendix A), so a replayed or forged beacon can at most cause a connection attempt that fails. That attempt still says something: someone who records a beacon and replays it elsewhere within its epochs (about 15 minutes) sees which nearby device dials back, and so learns that the device is a contact of the beacon's sender, and where it is. Its own listener doesn't then tell them who it is, outside the exceptions below. By the dialing rule that is the contacts with the smaller key; over Bluetooth, after 45 s, every one (Appendix K). Automatic dials to one peer at one address (a LAN beacon's source, a Bluetooth advertiser's address) are at least 30 s apart, and while they bring no session the gap doubles, up to 5 minutes, starting over once a session comes up; so a replayed beacon draws a few dials, not one every 30 s for as long as it plays. The back-off is kept per address, so dials to a replayer's address don't hold back a dial to the peer's own. A new address is never refused for want of room: the back-off of at most 8 addresses is kept per peer, and a new one makes room by forgetting the one with the most failed dials. What bounds the dials one peer's beacons can draw is a budget of 8 dials to that peer, at all its addresses together, within any 5 minutes. A beacon whose nonce was first heard at another address is a copy, and copies use at most 6 of the 8: so copies played from any number of addresses, in any order, leave dials for the peer's own beacon, which is dialed within one window (5 minutes). A replayer relaying the peer's beacons as they are sent, from addresses heard before the peer's own, makes its copies look like originals and the peer's own beacons look like copies, so it can hold the peer off for as long as it relays: nothing in a beacon tells the dialer who sent it from where. Only binding a beacon to its sender's own address (a new beacon format) would end that; until then this is a known limit. A dial the platform doesn't make after all (one to that peer and address already under way) leaves the back-off as it was. Before 2.0.2 the back-off was per peer, so a beacon replayed from elsewhere could take the peer's only dial for up to 5 minutes. Binding a beacon to where it was sent would take a new beacon format, and a relay in real time would still work; until then this is a known limit.
- **Leaks.** Beacons do reveal that some Threnody device is present, plus its listening port and a coarse contact count. Disable them with `--no-discover`.

## Admission on the listener

The node's ordinary listener (TCP and QUIC, one port) also takes invites, handles and contacts from the internet, so it can't ask everyone to be a contact. For connections from **local** addresses it does: private IPv4 (10/8, 172.16/12, 192.168/16), IPv4 link-local (169.254/16), IPv6 link-local (fe80::/10) and unique-local (fc00::/7) addresses, and any address inside one of the device's own interface prefixes, that is, on a network it is attached to, whatever its range (a global IPv6 or public IPv4 address on the same link included). Shared address space (100.64/10), loopback and other public addresses are answered as before. Before 2.0.2 only those ranges counted. The check is on the source address alone: someone on the same link who can also get packets with a public source outside those prefixes routed to the device (by impersonating its router) is answered as from the internet. From a local address the initiator's first frame must be an admission frame, as on Bluetooth (Appendix K) but bound to a time epoch instead of a beacon nonce, so that any dial to a contact's local address can carry one (after a beacon, a DHT record, a hole punch or a Wi-Fi Direct offer):

```text
admission = "thnadmt1" || tag
tag       = BLAKE3-keyed(D, "threnody v1 2026-12-12 lan admission" || responder_id || epoch (u64 LE) || BLAKE3(HS1))[0..16]
epoch     = unix_seconds / 300
```

The responder takes the current epoch and the one before, checks every mutually approved contact's keys, and requires the handshake's identity to be the contact the tag named. Otherwise it closes the connection without a word. A dialer sends one to a contact whose last `Hello` had `FEATURE_ADMIT` when the address it dials is local; to anyone else, and to public addresses, it dials as before. A replayed frame is good only with its HS1, whose reply only that HS1's maker can read. The responder also remembers the admission frames it has accepted for 11 minutes (at most 1024) and refuses one it has seen, so each admits one connection. Clocks more than about five minutes apart make admission fail; the dialer then gets no answer.

A local connection without one is still answered, as before, while the node is **discoverable** (`Node::set_discoverable`, FFI `set_discoverable`), while a link code for a new device of its own is out (Appendix J; on the TCP and QUIC listener only, never on radio links), or while a mutually approved contact isn't known to send admission frames (an older version, as on Bluetooth). The apps make the node discoverable while they show its invite (QR code and link, and NFC serving it on Android), so people on the same network can still use one: Android from "Your invite" opening until it closes (two more minutes after a phone tapped it), the Linux app while its invite dialog is open, iOS while Add contact shows the invite; at most 15 minutes each time. Android's Bluetooth diagnostics, the Linux app's Preferences → Nearby and the CLI's `/ble discoverable` also turn it on for five minutes. An anonymous link (Appendix P) from a local address is answered only while discoverable or volunteering as a relay. Whoever connects while the node is discoverable learns who it is.

## Not yet done

- IPv6 link-local multicast.
- Wi-Fi Aware advertising with the same tag scheme. Bluetooth LE uses it already (Appendix K).
- Rotating the TCP port so the port in the beacon isn't a stable fingerprint.
