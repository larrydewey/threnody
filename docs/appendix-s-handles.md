# Appendix S: Handles

## The problem

Adding someone needs an invite: a link or QR code passed from one person to the other. That works when both are in the same room, or already talk somewhere else. It doesn't work when someone reads your name on a business card, a profile or a mailing list. Phone numbers and usernames solve this in other messengers, but a directory of who is on the network is exactly what Threnody avoids.

## Goals

- Something short a person can say aloud or type: `larry-7K3M-QX9P`.
- No directory, server or registration. Nothing to enumerate: only someone who has the handle can find its owner.
- No one can take or imitate someone else's handle.
- Off unless the user makes one, and easy to change or drop.

## Non-goals

- Finding people by name alone. A name without its code finds nothing.
- Hiding the owner from people who have the handle. A handle is an invitation: whoever has it can write to the owner (as a message request, Section 6.1) and learn its IP address, as with an invite link.

## Format

```
handle = name "-" code[0..4] "-" code[4..8]
name   = 1-24 of a-z 0-9 _ .  (lower-cased; not starting or ending with .)
code   = Crockford Base32 of the first 40 bits of
         Argon2id(password = id || version_le64,
                  salt = "threnody handle v1" || name,
                  m = 64 MiB, t = 3, p = 1, 32 bytes)
```

`id` is the owner's 32-byte identity key and `version` a counter the owner raises to get a new code. Parsing ignores case, spaces, a leading `@` and the dash inside the code, and folds the usual Crockford confusables (O→0, I/L→1). Names have no dashes, so the code is whatever follows the first one.

The code binds the handle to its owner's key. Making up a key whose code matches someone else's handle takes about 2^40 Argon2id runs: about 7,000 CPU-years at these parameters, which rented hardware does for something like $100,000 to $1,000,000, and the attacker may try every `version` for free. That is out of reach of most, but not of a well-funded attacker after one particular handle. A finder checks the code against the key in the record before connecting, and the session's handshake then proves the key. Safety numbers (Section 5) remain the way to be sure.

## Records in the DHT

Handles use the Mainline DHT as rendezvous does (Appendix N, section 3), with keys derived from the handle instead of a pairwise discovery key:

```
base       = KDF("… handle", handle string, normalized)
epoch      = unix_seconds / 3600
record:     seed, salt, enc_key = KDF("… handle signing key" | "… salt" | "… encryption", base, epoch)
knock slot: seed, salt, enc_key = KDF(…, base, epoch, "knock", slot)      slot in 0..4
probe key  = KDF("… handle probe key", base)
value      = nonce (24) || XChaCha20-Poly1305(enc_key, nonce, pad(payload, 448), aad)
Record     = { 0: id bstr(32), 1: version uint, 2: Candidates bstr, ? 3: 1, ? 4: sig bstr(64) }   aad "threnody handle record v1"
sig        = Ed25519(owner, "threnody v1 2026-11-17 handle record signature" || dht_pub || salt || id || version_be64 || sealed_flag || len_be32(Candidates) || Candidates)
Knock      = { 2: eph bstr(32), 3: sealed bstr }                               aad "threnody handle knock v1"
sealed     = XChaCha20-Poly1305(k, nonce 0, { 0: id bstr(32), 1: Candidates bstr }, aad "threnody handle knock v1")
k          = KDF("… handle knock seal", X25519(eph, owner), eph, owner)
old Knock  = { 0: id bstr(32), 1: Candidates bstr }
```

`Candidates` is Appendix N's record body. Every value is 488 bytes, whatever it holds.

**Knocks are sealed to the owner.** Everyone holding the handle has the knock slots' keys, and a knock says who is looking for the owner and where they are (their identity key and every address, LAN and public). So a finder seals its knock to the owner: `owner` is the owner's Ed25519 identity key as an X25519 key (the birational map), `eph` a fresh X25519 key. Only the owner opens it; others holding the handle see that a slot was written, not by whom. The owner's record says it opens sealed knocks with key `3`. A finder writes the old, readable knock only to a record without it that the owner signed (an owner on a version that signed records before sealing knocks); every other knock is sealed, since anyone holding the handle can write an unsigned record. Owners still read old knocks. Older finders ignore key `3`. X25519 is classical: an ML-KEM ciphertext doesn't fit BEP 44's 1,000 bytes beside the knock.

- **Publishing.** The owner publishes its record when its addresses change, when the epoch changes, and otherwise every 30 minutes.
- **Signed records.** From 1.1.0 the owner signs its record with its identity key, bound to the DHT key (`dht_pub`, which names the place and the hour) and salt the record is stored under. Everyone holding the handle or link can write a record there, and the code check only binds the `id` in it: before signatures, someone could re-seal the owner's real `id` with addresses of their own, and every finder sent its first packets, and so its address, there. A finder now takes the signed record of the two hours before an unsigned one, and treats an unsigned record (an older owner's, or a forgery) as giving no addresses: it knocks and waits for the owner to probe it.
- **Finding.** A finder reads the record for the current and previous epoch and checks the code. It tries a hidden path first for up to 12 s (an onion circuit, or volunteer relays told only a public address from a signed record), then dials the signed record's addresses for up to five seconds. Public IPv6 addresses and mapped ports usually answer. If the record is signed and names meeting points (Appendix N, section 6), the finder tries them too, alongside the punch below.
- **Knocking.** While those dials run, the finder writes a knock, with its own addresses, to a random slot; if the dials fail it punches toward the owner (Appendix N, section 4) for two minutes. Knocking only after the dials failed added their five seconds to every meeting behind NAT. While punching it reads the record again every 10 s, and aims at the owner's new addresses if a newer record for the same owner names them (a signed one, if the first was signed).
- **Answering.** The owner polls the four knock slots of the current and previous epoch at the rendezvous rates (every 20 s while the app is open, every 15 minutes in the background). For ten minutes after the owner shows an invite, sets a handle or adds a tapped contact, it polls every 3 s instead, in the background too: sharing a link usually means switching to another app, which used to drop polling to the background rate just when the finder knocked. It punches toward each fresh knock (under five minutes old) it hasn't acted on.
- **Strangers get a share.** Anyone with the handle can knock, with any identity key and any addresses. So people met through a handle or invite get at most two of the four punch slots (Appendix N, section 4), leaving the rest for contacts, and a knock that can't be acted on yet stays new for the next poll. A stranger is probed only at public addresses, never a LAN, loopback or broadcast one, and dialed only at an address its probes came from: whoever wrote a knock or record may not be the one it names. Probe keys kept for strangers make room by dropping the oldest one not being punched, so knocks can't wipe out a meeting under way. A knock naming one of the owner's mutually approved contacts or its own devices is ignored (they reach the owner through the records they share), a punch started by a knock always keeps to these stranger rules, and a handle's probe key never makes a probe count as a contact's. Before 2.0.0 a knock naming a contact, whose public key is easy to learn, got the contact's treatment: probes at any address it listed, LAN included, one of the contacts' punch slots, and probes made with the handle's public key taken as the contact's.
- **Probes.** Both sides key their probes with the handle's probe key, in place of the discovery key two contacts share.

The session that results is an ordinary session with a stranger: its messages are a message request until the owner accepts.

## Invite links

An invite link made on mobile data used to carry an address nobody could dial: the phone's address behind carrier-grade NAT, or none at all on an IPv6-only network. Invites now meet the same way handles do, with a random key instead of a handle:

```
link  = "threnody://" fingerprint [ "@" addr *( "," addr ) ] [ "?" param *( "&" param ) ]
param = "r=" key / "m=" meet         -- written r first; a link without a key starts "?m="
meet  = Crockford Base32 of relay fingerprint (20) || cookie (16), "@", addr   -- a meeting point (Appendix N, section 6)
addr  = host ":" port                -- IPv6 in brackets: [2001:db8::1]:7450
key   = Crockford Base32 of 16 random bytes (26 symbols)
base  = KDF("… invite", key)         -- then records, knock slots and probe key as above
```

A link needs at least one address, a key or a meeting point; a finder reads at most four addresses. A finder tries, in order: the link's meeting point, if it has one, through an onion circuit that ends at that volunteer relay (this hides the finder's address and crosses any NAT; for a link with nothing else, a failure here ends the attempt); an onion circuit through approved contacts or volunteer relays when one can be had (Appendices I and P), as for any dial, for at most 12 s, with volunteers asked only for a public address in the link; then every address in the link and, 1.5 s after the first dial, the meeting place the key names, together; and last, relay circuits through approved contacts (Appendix G), which work only through a contact both people already share.

- **Addresses.** A link carries up to four: global IPv6 addresses first (no NAT to cross, often reachable directly), then the address the app suggests, then local and public IPv4 ones. The finder dials them all, 300 ms apart and each for at most 6 s, over TCP and, half a second later, QUIC, since mobile IPv6 firewalls often drop TCP silently. A dead address no longer holds up the rest.
- **The key.** Each device makes one the first time it shows an invite and keeps it (state `invite-key`). From then on it publishes its record under the key and answers knocks there, as for a handle. When none of the addresses answers, the finder reads the record, checks that it names the fingerprint in the link (that check replaces a handle's code), dials, then knocks and punches. Relays come last, as before.
- **Off with reachability.** Without internet reachability a link the apps make has no key and only its addresses work. The CLI's `threnody invite <addr>[,<addr>…]` always adds the key; a `run` started after that keeps the record under it, unless started with `--no-rendezvous`.
- **Anonymous identities.** From 1.1.0 an anonymous identity's link carries neither addresses nor a key: only its fingerprint and its meeting point (`threnody://<fingerprint>?m=…`), so it can't show where the device is (Appendix M). It has a meeting point only when the node can use volunteer relays, so with no relay directory the apps show no link and say why; the Android and iOS apps wait up to 15 s for the first one to open.
- **Versions.** Both sides need 0.17.1 or later: older versions can't read a link with several addresses or a key, and never publish under one.
- **Limits.** The meeting place ends in a hole punch (Appendix N, section 4), which often fails behind symmetric NAT, as many VPNs are, especially when both people use one. Relays need a contact the two already share, so a brand-new contact with both sides behind VPNs may not connect.
- **Cost.** One more record to keep, and knock slots to read at the handle rates. Last hour's slots are read only in the first five minutes of an hour, when a knock there can still be fresh; this halves the reads for handles too.
- **By tap.** Apps can hand an invite over NFC instead of showing a QR code: the phone that taps gets the link and gives back only its fingerprint, and the one showing its invite takes that device as a contact when it connects. See [Appendix T](appendix-t-nfc.md).
- **Privacy.** Whoever has one of your invite links can find your current address for as long as the key lasts, as a handle allows. `reset_invites` (FFI) / `Node::reset_invite_key` makes a new key; older links then keep only their addresses. The Android app offers it under Settings → Invites → Reset invite links, the Linux app under Preferences → Invite links, and the iOS app under Settings → Network and beside its invite in Add contact. Links without `?r=` and links with one address still parse.

## Changing or removing a handle

Raising `version` gives a new code. Removing the handle, or changing it, stops publishing; the old record expires from the DHT within about two hours and is ignored after its epoch passes. People who already added you keep you as a contact.

## Privacy

| Who | Learns |
|---|---|
| Someone with the handle | The owner's identity key and current addresses, and that the owner is online when the record is fresh. They can write a message request. They see that knock slots are written, but not who knocks or from where. |
| DHT nodes | Small values under random-looking keys that change every hour. Not the handle, the name or the identity. |
| Anyone else | Nothing: the keys come from the whole handle, including its 40-bit code. |

**Trade-offs, stated honestly:**
- **A handle is as public as you make it.** Posting it publicly is posting an invite: anyone can send message requests and see your IP address. Change the code if it gets abused.
- **Anyone with the handle can overwrite its DHT records**, since the DHT keys come from the handle. They can stop people from finding you, and since anyone with the handle can compute every future hour's keys, for as long as they keep at it, until you take a new code. They can't pretend to be you or learn who looks you up: a forged record fails the code check, carries no valid signature (so finders neither probe nor dial its addresses), or fails the handshake, and finders seal their knocks to the identity the record names whatever an unsigned record says.
- **Owners that don't seal can't be found by knocking.** A finder leaves the old, readable knock only when the owner's own signed record asks for it; a record without a valid signature can't, so overwriting the owner's record doesn't make knocks readable. Owners from before record signatures, which neither sign nor seal, can't open the sealed knocks, so new finders can't reach them through a handle or an invite's meeting place; the addresses in an invite link still work.
- **Background delay.** A finder reaches an owner behind NAT only while the owner polls: within about 3 s for ten minutes after the owner showed its invite, within about 20 s if its app is open, otherwise when the knock is seen within the finder's two minutes of punching. Owners reachable directly (IPv6, mapped port) answer at once.

## Implementation

`threnody-core::handle` (format, code, records, knocks), `threnody-core::invite` (invite links and keys), `threnody-net::handle` (publishing, polling knocks, `Node::set_handle`, `Node::find_handle`, `Node::invite_link`, `Node::reach_invite`), the FFI's `set_handle`, `own_handle`, `find_handle` (not `handle`, which UniFFI's Swift objects already use), `invite_link` and `reset_invites`, and `connect`, which takes handles and invite links too. `Node::expect_contact` (FFI `expect_contact`) takes the device that tapped ours as a contact when it connects (Appendix T). The CLI publishes one with `/handle <name>`; `/connect` takes handles. The Android, Linux and iOS apps have "Your handle" and "Reset invite links" in their settings, and their "Add a contact" boxes take handles. `proofs/meeting.spthy` proves that a finder reaches only the device a link or handle names, even when records at its meeting place are forged.
