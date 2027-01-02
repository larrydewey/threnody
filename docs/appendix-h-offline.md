# Appendix H: Offline Delivery (v1)

Status: specified here, modelled in [`proofs/sealed.spthy`](../proofs/README.md), implemented in `threnody-core::prekey` and `threnody-net::mailbox`.

The interactive handshake (Appendix A) needs both ends online at the same moment. Offline delivery adds two pieces so a message can reach a peer that is currently away:

- **Sealed messages**, which can be decrypted without any interaction, using prekeys the recipient handed out earlier.
- **Mailboxes**, which are approved neighbours that hold sealed messages until the recipient shows up.

## Prekeys

Each device keeps:

- **A signed prekey (SPK).** An X-Wing key pair with id `spk_id`, rotated every 7 days. Bundles advertise it as valid (`expiry_ms`) for 21 days from its creation, and a retired SPK is kept until that expiry, so messages still in flight can be read. Up to two retired SPKs can be live at once.
- **One-time prekeys (OPKs).** X-Wing key pairs, each with an id. Each is reserved for one contact, and its secret is deleted on first use.

```
sig_spk = Sign(id_B, L("prekey") || L(id_B) || L(u32 spk_id) || L(spk_pub) || L(u64 expiry_ms))
sig_opk = Sign(id_B, L("one-time prekey") || L(id_B) || L(u32 opk_id) || L(opk_pub))
Bundle  = { 0: id_B, 1: spk_id, 2: spk_pub, 3: expiry_ms, 4: sig_spk, 5: [ { 0: opk_id, 1: opk_pub, 2: sig_opk } * ] }
```

- **Distribution.** There is no directory. Once a session is mutually approved, each side sends the other a fresh bundle (`AppMessage::Prekeys`, kind 8) carrying the current SPK and 5 new OPKs reserved for that peer, along with the shared bundles of its sibling devices (Appendix J, *Offline keys across an account*) and its deposit key (*Deposit keys* below). A session on a link sends them at its start. A session inside a relay or onion circuit doesn't send them at its start, and doesn't send them at all if a link session handed them to the peer within the last 7 days; otherwise it sends them a random 1 to 10 minutes in (Appendix C, *Padding*). A bundle is kept only from a mutually approved peer, and goes when the peer is forgotten or we withdraw our approval; expired bundles, and any expiring further out than a signed prekey's lifetime plus a day, are dropped.
- **Storage on the receiving side.** The receiver verifies every signature against the identity it authenticated in the session, then stores the bundle in its encrypted state. A new bundle replaces the old one.
- **Clean-up.** A device keeps the OPK secrets of a bundle until the bundle's `expiry_ms`, even after newer bundles replace it at the peer: a message the peer sealed to the old bundle may still be waiting at a mailbox. To bound storage, it keeps the OPK secrets of at most the last eight bundles it sent a peer and deletes older ones early. A message sealed to a deleted OPK can't be opened, so a peer whose sessions with us flap more than seven times while a message waits can still lose it.

## Sealed message

The sender A seals to recipient B as follows. It takes an unused OPK if one is left, and otherwise uses the SPK alone.

```
(ct_s, ss_s) = Encap(spk_pub)
(ct_o, ss_o) = Encap(opk_pub)                         -- if an OPK is used; else ct_o = ss_o = ""
h      = KDF("sealed transcript", id_B, spk_id, ct_s, opk_id?, ct_o)
k      = KDF("sealed key", ss_s, ss_o, h)
sig_A  = Sign(id_A, L("sealed sender") || L(h) || L(id_A) || L(id_B) || L(BLAKE3(body)))
Sealed = { 0: spk_id, 1: ct_s, ? 2: opk_id, ? 3: ct_o, 4: AEAD(k, nonce 0, ad = h, { 0: id_A, 1: sig_A, 2: body }) }
```

`body` is a padded `AppMessage` (Appendix C), and each sealed message uses fresh encapsulations. On receipt, B:

1. **Finds the keys.** Looks up the SPK (current or retired, unexpired) and the OPK, if one was used. If anything is missing, it rejects the message.
2. **Derives and decrypts.** Decapsulates, derives `k` and decrypts.
3. **Checks the sender.** Verifies `sig_A` against the claimed `id_A`, which must be a contact that B hasn't blocked and that isn't a device its account removed (it may still hold B's prekeys). Failures are dropped silently.
4. **Consumes the OPK.** Deletes the OPK secret, if one was used.
5. **Rejects replays.** Rejects the message if `h` has been seen before. Seen transcript hashes are kept for as long as their SPK can still be used.

### Properties (proved in `proofs/sealed.spthy`)

- **Confidentiality.** The body stays secret unless the recipient's SPK secret is revealed and, when an OPK was used, its OPK secret too. Breaking both KEMs also breaks it.
- **Forward secrecy.** For OPK messages it starts when the OPK is deleted. For SPK-only messages it starts when the SPK is retired.
- **Sender authentication.** B accepts a message as coming from A only if A sealed exactly that body to B, unless A's identity key was revealed. A leaked recipient key does not let anyone forge messages *to* B (resistance to key-compromise impersonation).
- **Bound to its recipient.** The signature covers `id_B` and the ciphertexts, so a sealed message can't be replayed to someone else.
- **No replay with an OPK.** A message sealed to an OPK is accepted at most once (injective agreement).

The signature means sealed messages are not deniable, the same as the interactive handshake.

## Mailboxes

Mailbox traffic is carried as `AppMessage::Mailbox` (kind 9):

```
Mailbox = { 0: op, ? 1: to (32), ? 2: sealed, ? 3: status, ? 4: ref (uint) }
op: 1 deposit, 2 deliver, 3 receipt (status 0 declined, 1 held, 2 delivered now),
    4 deposit key (2: key, below), 5 grant (asked: 3: flags; answered: ? 2: MailboxHint),
    6 ring and 7 ring answer (Appendix R, *Rings*), 8 mailbox hint (? 2: MailboxHint)
```

A direct deposit carries a `ref`, a random 64-bit number, and the receipt for it repeats it, so no receipt is taken for another deposit's. Being random, refs say nothing about how many other messages the sender placed in between. Mailboxes that predate `ref` ignore it and answer without one; their receipts are matched to that sender's deposits with them, for the same recipient, in order. A receipt that names a `ref` the sender no longer waits for is ignored.

- **Depositing.** If A has no session with B, A leaves the sealed message with every live, mutually approved neighbour except B. By default A deposits anonymously, as described below, and skips mailboxes that no circuit can reach. If no circuit can reach any mailbox, A sends `deposit { to: id_B, sealed }` directly.
- **Texts that waited.** A text written when no mailbox was live waits in A's queue for a session with B. When a direct session with a mutually approved neighbour comes up meanwhile, A seals the text and leaves it with that neighbour too, as above, once (and only within the run it was written in). The plain copy still waits for B; B keeps whichever copy comes first (*When every mailbox declines* below), so it shows once. A text that mailboxes were asked for and declined, or whose deposit timed out, is not offered to a mailbox again. Before this, a phone that wrote while its session with the household mailbox was still coming up (just woken, say) kept the text until it and the sleeping recipient happened to be online at once.
- **Holding.** A neighbour R accepts a direct deposit only if R is mutually approved with both A and B. It accepts an anonymous deposit only if R is mutually approved with B.
- **Storage limits.** R holds the sealed message in its encrypted state, capped at 100 messages and 16 MiB per recipient, for up to 14 days. A sweep every minute drops messages held longer, whether or not B ever returns, and everything held for B goes as soon as R deletes or blocks B or B's account removes it.
- **Delivering.** If R has a live session with B, it delivers immediately. Otherwise it delivers the next time B connects, if B is still mutually approved, then deletes its copy. A copy too large for the acknowledgement state (over 64 KiB, Appendix C) is deleted only once B acknowledges it, so a restart of R in between doesn't lose it; R sends it again after a restart. If B gave R a wake-up endpoint, R wakes B when it starts holding the message (Appendix R).
- **Deposit receipts.** Every deposit is answered with a deposit receipt, so the sender knows whether each mailbox holds the message, delivered it immediately, or declined it. These report only what the mailbox did; whether the recipient got or read the message comes in end-to-end receipts (*Receipts* below).
- **When every mailbox declines.** For a text, a file offer (Appendix U) or a group message, A keeps the sealed message's plain copy until it hears back. If every mailbox it asked declines, or a direct deposit has no receipt after 2 minutes, A sends the message over a session with B if one has come up meanwhile, and otherwise keeps it for the next one, as if it had never been sealed (Appendix C, *Acknowledgements*). A mailbox that holds or delivers it ends the wait. A deposit that timed out is taken out of A's queue to that mailbox, so it isn't sent again when the mailbox returns. The messages still waiting are kept in A's encrypted state. If A restarts before hearing back, each one waits for B the same way, and its queued deposits are withdrawn. A mailbox may still have taken a copy whose receipt was lost, so B can get a text twice, once from A and once sealed. B keeps the first copy and drops any later text from the same sender device with the same message id.
- **Duplicates.** B ignores duplicates by `h`, so depositing with several neighbours is safe.
- **Changes.** A `Delete`, `Edit`, `React`, `Pin`, `List` or `Theme` (Appendix W) for a device without a session is held for its next session and also sealed for its mailboxes when A holds a bundle for it. B applies one opened from a mailbox as if it had come over a session, and drops a mailbox copy of a `Delete`, `Edit`, `React` or `Pin` it has already taken (Appendix C, *Deleting and editing messages*).
- **Offered files.** A file too large for one message is never sealed, only its offer (Appendix U): the name, size, root and key, at most 96 KiB. B records it as one that came over a session would be, and owes A a *delivered* receipt for it as for a text. The pieces come only from A, over a session, once they meet: B looks for A as soon as it wants the file.

### Anonymous deposits

A mailbox that takes a direct deposit learns that A wrote to B. To hide A, the deposit travels over an onion circuit (Appendix I) whose last hop is the mailbox M:

1. A picks a path `R1, R2, M`. R1 is a live, mutually approved neighbour, R2 is another mutually approved contact, and neither is M or B.
2. A builds the circuit and sends `DEPOSIT` to M: `to (32) ‖ total_len (u32 BE) ‖ first bytes`. The rest of the sealed message follows in `DATA` cells.
3. Once `total_len` bytes have arrived, M holds or delivers the message exactly as it would a direct deposit. It answers `DEPOSITED` with the status byte, then tears the circuit down. The status is never "delivered now": M doesn't know who is asking, and that would tell them B is online. A message passed straight on is reported as held.

M only sees R2, so it learns that someone sent something to B, but not who.

**Deposit keys.** Each mailbox keeps one random 32-byte deposit key, gives it to every mutually approved contact at the start of each session (`mailbox` op 4, `{ 0: 4, 2: key }`; older nodes ignore it) and replaces it, handing the new one to those still approved, whenever a contact stops being mutually approved. A deposit whose circuit didn't reach M through a mutually approved contact's session (it came over an anonymous link through a volunteer relay, Appendix P, or over a session a stranger opened under M's accept policy), where a new identity costs nothing, carries a 16-byte tag after `total_len`: `KDF("threnody v1 2026-11-17 onion deposit tag", deposit_key ‖ df ‖ to)`, with `df` the forward digest key of M's hop, which only the circuit's builder and M hold. M checks the tag before anything else and declines a deposit without a valid one, whoever it is for. Before 1.1.0 anyone could open an anonymous link and ask, by the answer (declined or held), whether someone was M's contact, and fill that contact's places with junk. Before 2.0.0 the tag was asked for only over anonymous links, so a stranger with an ordinary session (allowed by the default accept policy) could still do both by building a one-hop circuit to M; untagged deposits are now accepted only on circuits a mutually approved neighbour carries, which is how every honest sender already sent them. All of M's contacts share the key, so the tag says that one of them built the circuit, not which. A sender without M's key yet skips routes that reach M over an anonymous link (a circuit through M's contacts needs no tag: its last relay is accountable to M). M declines a `DEPOSIT` if the circuit already carries a stream or another deposit, if `to` isn't M's mutually approved contact, if `total_len` exceeds 16 MiB, or if the neighbour carrying the circuit has already passed 30 anonymous deposits in the current minute. That neighbour is the only party M can hold responsible. When that neighbour is not a mutual contact (over an anonymous link, Appendix P, or a stranger's session), where a new identity costs nothing, the neighbour's network (a /24 or a /56) counts instead. M holds deposits still arriving in memory, and counts the bytes that have actually arrived, not the `total_len` a head claims. Deposits over circuits from M's mutually approved contacts, and deposits over all other circuits, each have room for 64 MiB, and within each, one carrier (a contact, or a stranger's network) has room for 16 MiB. A deposit whose next bytes don't fit is declined and dropped, and so is one that isn't complete 120 s after the circuit's `CREATE` (Appendix I). Strangers who fill their room with bytes they really send can still make M decline other strangers' deposits for a while, and those senders then fall back to direct deposit; deposits from contacts' circuits are not affected.

Anonymous deposits are on by default. With onion routing turned off (`--no-onion` or the app's toggle), deposits are direct. If every circuit to a mailbox fails, A deposits with that mailbox directly rather than lose the message. With only one mailbox and no other contacts there is no path, so the deposit is direct. Either way, with onion routing on, the app is told (`Event::Fallback`, Appendix I *Fallback*) and shows a quiet notice in the chat.

### Mailbox hints

A contact who isn't mutually approved with any of B's mailboxes can't leave anything for B: a sender only asks its own live, mutually approved neighbours, and a mailbox takes a deposit only for its own mutually approved contacts, from them or over a circuit tagged with its deposit key, which only they hold. In a household whose phones sleep and give their push endpoint only to the household's mailbox M (Appendix R, *A household's own push server*), a contact C outside the household could then only wait until B next connected. A *mailbox hint* lets B tell C "leave messages for me at M", with these properties:

1. **M learns nothing new.** Not who C is, not C's address, not that C writes to B: what an anonymous deposit already tells it (someone left something for B, when, roughly how large).
2. **M isn't opened to spam.** A stranger can't use M at all; a holder of B's hint can only leave messages for B (and ring B, if B lets M ring it), into part of B's places, within a daily budget, and B can end every hint at once.
3. **C learns as little as possible about the household.** M's identity key and its meeting point at a volunteer relay, never M's address or its other contacts.
4. **Nothing changes for anyone who doesn't use it.** Hints are off by default; the rule that a direct deposit needs both people's approval stays as it is.

**Grant keys.** A mutually approved contact B asks M for a grant key (`mailbox` op 5, `{ 0: 5, 3: flags }`, flag 1 asking for a new one). M keeps, for each contact that asks, a random 32-byte key for that contact alone, and answers `{ 0: 5, 2: MailboxHint, 5: older }`, the hint ready to pass on, or `{ 0: 5, 5: older }` while it has no meeting point to offer (a mailbox keeps one only when it can use volunteer relays: `run --meeting-point` with a subscribed directory). `older` (a bool) says whether a key M gave B before still works: true after a renewal for age (below), false when the key in the hint is the only one, as after a replacement on request. Mailboxes built before it leave key 5 out; an ask never carries it. A grant key goes when B stops being mutually approved; if B comes back, it gets a new one.

```
MailboxHint = { 0: mailbox identity key (32), 1: [ MeetingPoint ], 2: grant key (32), 3: epoch (uint), 4: expires_ms (uint) }
MeetingPoint = [ relay fingerprint (20), address (4 or 16), port (uint), cookie (16) ]   ; as in Appendix N records
```

At least one meeting point and at most two; the epoch counts M's replacements of B's key (it stops at its largest value); a hint lasts at most 14 days, the longest a mailbox holds anything. M enforces that, not only the holder: a grant key works at M for 14 days from when M made it, and the hint's `expires_ms` is that moment. Once a key is 7 days old, M makes a new one at B's next ask (or at once, while B is connected), and the old one still works until its 14 days are up, so hints already handed out run their course. A key M kept before keys had an age counts as run out, and is replaced at B's next ask.

**Handing them out.** B chooses who gets hints: nobody (the default), chosen contacts, or every mutually approved contact; anonymous identities never send one. B sends its hint (`mailbox` op 8, `{ 0: 8, 2: MailboxHint }`) inside the ratchet at the start of each session with each chosen contact whose `Hello` has bit 16777216, and to those connected whenever it changes. A contact keeps the newest hint per contact, only from a mutually approved one, only naming a mailbox other than itself and the sender, and forgets it at its expiry, when the sender stops being mutually approved, or on `{ 0: 8 }`, which B sends to each contact it sent a hint to and no longer chose: at the start of the contact's next session, or at once if it is connected. It travels as `Tracked` (Appendix C, *Acknowledgements*), so a session that drops before it arrives doesn't lose it: it goes again at each session until the contact acknowledges it, like a text, and B takes the contact off its list when it first sends it. A contact whose `Hello` lacks acknowledgements (bit 1) gets it once, plain. If B hands the contact a hint again before it acknowledges the `{ 0: 8 }`, B stops sending the `{ 0: 8 }`, even from a session's queue, so it can't arrive after the new hint. Other messages held for the contact never push it out. B keeps who it sent hints to, and sends no `{ 0: 8 }` to a contact that never had one: that would tell it B uses hints and left it out.

**Depositing with a hint.** When C has no session with B, C asks its mailboxes as before. Only if none of them can take it (none is live, or none is reached through a circuit when only a circuit will do) does C use the mailbox B's hint names, so M sees no more than the deposits that would otherwise wait: it builds an onion circuit to one of M's meeting points (Appendix N, *Meeting points*: through a volunteer relay it pays first when it can, else straight to the meeting relay), and sends `DEPOSIT` as for any anonymous deposit, with the deposit tag made from the grant key instead of M's deposit key. With onion routing on, a receipt (*Receipts* below) may go this way too; it never goes directly.

**At the mailbox.** M checks every tagged deposit against both its deposit key and, for the recipient named, that recipient's grant key, always working out both so the time taken doesn't say whether the recipient has a grant. A deposit tagged with the grant key is taken only for that recipient (for anyone else it is declined, as an untagged one is), at most 50 in any 24 hours per recipient (counted when a deposit starts, not when one is declined, and kept with M's state, so a restart doesn't refill it), and only into half of the recipient's places (50 messages and 8 MiB of the 100 and 16 MiB), so a leaked key can never fill the places M's own contacts' deposits use. M wakes the recipient as for any deposit. Which deposits came under a grant is kept with what M holds.

**Revoking.** B can have M replace its grant key at any time (flag 1), which ends every hint B handed out; M also declines the deposits under the old key still arriving, and then answers with the new hint, which B sends to the contacts still chosen. B does this whenever someone who may have a hint no longer gets one: the audience shrinks, the mailbox changes, hints are turned off, or a contact that got a hint is blocked, removed or no longer mutually approved. One key per recipient means M can't tell its holders apart, so revocation is all or nothing. If M is connected, it takes effect at once; if not, B asks at their next session, and the old key works until then. B keeps the ask, and the key it is to end, with its state until M answers with a different key and `older` false: an answer that crossed the ask (one M sent when its meeting point changed, say) still carries the old key, ends nothing, and is not handed out. Nor does a new key with `older` true: M renewed the key for its age before it read the ask, and the old key still works, so B goes on waiting (and asks again at the next session if this one ends first). An answer without key 5, from a mailbox built before it, is taken at its new key, as before; such a mailbox could renew for age just before it reads the ask and leave the old key working until its 14 days are up. Hints came out with key 5, so only pre-release builds lack it. B also keeps which contacts it sent a hint to. State saved before it kept that list (pre-release builds too) doesn't say who got one; then forgetting any contact that the audience covers ends the key, until B next has it replaced. M saves the new key before answering; if it can't, it doesn't answer, so B asks again, and a restart of M can't bring the old key back.

**What a hint reveals.**

| Who | Learns |
|---|---|
| The mailbox M | From a deposit under a grant: that someone B chose left something for B, when, and roughly how large, as from any anonymous deposit; the circuit's last relay (the meeting relay), not C. Grant tags are bound to the circuit, so two deposits can't be linked by their tags. That B asked for a grant (B is its contact anyway). |
| The contact C | M's identity key and its meeting point (a volunteer relay's address and a cookie), never M's address or who else uses M. |
| The meeting relay | M's address (it already has it, as M's meeting point), that a circuit reached M; not who built it (its first hop is a volunteer when C has one) nor for whom. |
| Anyone without the hint | Nothing: a deposit without a valid tag is declined whoever it names. |

A misbehaving C can wake B no more often than any deposit can (Appendix R: M paces wake-ups at 20 an hour, together with everything else). If B lets M ring it, C can also ring B through M, within the budget all holders of B's grant key share (Appendix R, *Rings*). B sees who sent each message it opens (the sealed sender is inside), so B knows whom to drop, and blocking C revokes.

Mailboxes see that B received something, when, and roughly how large. A mailbox taking a direct deposit also sees that A sent it. They never see the contents or the sender's signature. A malicious mailbox can drop or delay messages, but cannot alter or forge them.

### Receipts

A text that arrives sealed came while its sender couldn't reach us, and the sender is likely still away when we open it. So delivery and read receipts (`Receipt`, Appendix C, *Typing and read receipts*) can travel the same way:

- **What.** When B opens a sealed text or file offer from a contact it accepted, it owes the sending device a *delivered* receipt for the text's id. When B's app displays a message (however it came) and read receipts are on, B owes the sending device a *read* receipt. Read implies delivered. Nothing is ever owed for a contact B hasn't accepted or has blocked.
- **Where.** A receipt goes to the device that sent the message. If B has a session with it, the receipt goes at once, tracked. Otherwise it waits in B's encrypted state (`receipts-out`, Appendix C, *Local storage*), per device, and goes at the start of the next session with that device. If none comes first, it is sealed for that device and deposited with B's mailboxes like any sealed message, but with onion routing on only anonymously: a receipt goes without the user doing anything, so it never falls back to a direct deposit that would tell a mailbox whom B writes to. While no onion circuit reaches a mailbox it keeps waiting, and a mailbox whose circuits all fail counts as declining. If every mailbox asked declines it (one that doesn't hold for that device, or whose 100 places for it are full), or a direct deposit has no receipt after 2 minutes, it waits for the next session with that device, as a declined text does. Everything waiting for one device goes as one sealed message, with at most 512 ids per list (more go as several).
- **When.** A sealed receipt waits a random time from 30 seconds to 5 minutes after the first receipt for that device is queued, and receipts queued meanwhile join it. At most one sealed receipt goes to a device every 15 minutes. Receipts not sent within 14 days, the longest a mailbox holds anything, are dropped.
- **To whom.** A `Receipt` is never sent to a device whose latest `Hello` lacks bit 131072, live or sealed. B decides whether to seal one by the bits the device sent in its latest session, which B keeps with the contact. One left tracked from an earlier session is not sent when the device's new `Hello` lacks the bit: its reads go as `Read` if the device takes that, and the rest are dropped. A device with bit 512 but not 131072 gets the reads that waited as `Read` at its next session, and the delivered ones are dropped. No sealed receipt is attempted while no mailbox is reachable (with onion routing on, through a circuit), so B doesn't spend one of the sender's one-time prekeys for nothing.
- **Once.** B records on the incoming entry that it reported the message read (history key 14, a flag that keeps no time), so a restart or a second display doesn't report it again. Sealed copies from several mailboxes are opened once (by `h`), so one text earns one delivered receipt. Marking delivered and read at the sender is idempotent, so a receipt that comes twice, or from two of B's devices, changes nothing the second time.
- **The switch.** With read receipts off, nothing displayed is reported, and turning them off drops every read still waiting, so nothing leaves after the user says no, even through a mailbox hours later. A receipt already sent over a session that ended before it was acknowledged would go again in the next one; its reads go then only as deliveries. The switch is kept with the waiting receipts, so it holds from the moment the node starts. Delivered receipts can't be turned off, just as acknowledgements can't.
- **Older messages.** Reads of messages that arrived before this version first ran are reported live only, never queued or sealed, so upgrading doesn't seal receipts for the whole backlog.
- **Revocation.** A receipt waiting for a device whose contact is then blocked or removed, or which its account removes, is dropped.

From a sealed receipt itself a mailbox learns no more than from a sealed message: it is an `AppMessage` sealed and padded exactly as a text is, and it spends a one-time prekey when one is left, as a text does, so neither its form nor its size class tells it apart. A mailbox does see one more thing: deposits for A that follow its deliveries to B. A mailbox that serves both could link them as correspondents by timing. The random delay and batching blur this, and anonymous deposits (the only kind for a receipt while onion routing is on) hide who deposited, but a mailbox that sees many such pairs can still infer the link statistically. This is the same link a real reply would leak, with less precise timing. Each sealed receipt also takes a place in the mailbox's 100 held messages for A and may wake A's device (Appendix R); the 15-minute gap bounds both.

## Not yet done

- Prekey bundles fetched through relays from contacts that have not handed one out yet.
- Hints for one contact at a time (a grant key per contact, revocable alone) or unlinkable single-use tokens, blind-signed by the mailbox as relay tokens are (Appendix P): see [`design/mailbox-introductions.md`](design/mailbox-introductions.md).
- A mailbox hint naming a mailbox reached through the household's gateway rather than a meeting point ([`design/mailbox-port.md`](design/mailbox-port.md)).
