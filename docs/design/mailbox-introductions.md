# Design note: "leave messages for me at this mailbox"

Status: built (2026-12-31), as specified in [Appendix H](../appendix-h-offline.md), *Mailbox hints*. What follows is the design as proposed; *As built* says where the build differs.

## As built

- **Grant keys are random per recipient**, not derived from the mailbox's deposit key. The deposit key is replaced whenever any contact stops being mutually approved, which would have ended every grant of every recipient each time.
- **The tag is the deposit tag's formula with the grant key in place of the deposit key**, `KDF("threnody v1 2026-11-17 onion deposit tag", gk ‖ df ‖ to)`, so the wire is unchanged: the mailbox checks each tagged deposit against both keys, always computing both. That holds for deposits; a ring's tag uses the ring label instead (`KDF("threnody v1 2026-12-31 onion ring tag", key ‖ df ‖ to)`, Appendix R), so a deposit tag can't be used as a ring tag. The epoch travels in the hint only, to order hints. The mailbox keeps one key per recipient, made at most 14 days ago, and accepts it, and the key it replaced for its age (not on request) until that one is 14 days old.
- **Op 5 asks with flags** (`{ 0: 5, 3: flags }`, 1 = replace the key) and is answered with the hint ready-made (`{ 0: 5, 2: MailboxHint }`), or with nothing while the mailbox has no meeting point. The recipient checks that the hint names that mailbox and passes it on unchanged.
- **Granted deposits take at most half of the recipient's places** (50 messages, 8 MiB), as well as the budget of 50 a day, so a leaked key never fills the places kept for the mailbox's own contacts.
- **How to reach the mailbox** is its meeting points only; an invite meeting key isn't offered. A mailbox keeps a meeting point with `run --meeting-point` and a subscribed directory.
- **Each device is its own recipient**: L's other devices ask for their own grants.
- **Sealed receipts** may go through a hinted mailbox too (never directly).
- **Bit 16777216** in `Hello` says a node understands ops 5 and 8; hints go only to contacts that set it.

## The problem

A household runs its own mailbox M at home, approved by everyone in it ([Appendix R](../appendix-r-push.md), *A household's own push server*). A phone L in the household sleeps and gives its push endpoint only to M. A contact C outside the household writes to L while L sleeps. Today C can't use M:

- **C doesn't know M.** A sender only considers its own live, mutually approved neighbours as mailboxes (Appendix H, *Depositing*). C and M have never met.
- **M wouldn't take it.** M takes a direct deposit only from a contact it is mutually approved with, for a contact it is mutually approved with. It takes an anonymous deposit for L, but only over a circuit that one of M's own mutually approved contacts carried, or with a tag made from M's deposit key, which only M's mutually approved contacts hold (Appendix H, *Deposit keys*).

So C's text waits in C's queue, and C can't wake L (C never got the endpoint). It arrives when C and L are next online at once, or through a mailbox C and L happen to share.

The goal is a way for L to tell chosen contacts "leave messages for me at M" such that:

1. **M learns nothing new.** Not who C is, not C's address, not that C writes to L: no more than an anonymous deposit tells it today ("someone left something for L, at this time, about this large").
2. **M isn't opened to spam.** A stranger can't use M at all, a contact can only leave messages for L, and what one can leave is bounded and revocable.
3. **C learns as little as possible about the household.** Not its address, not its other members.
4. **Nothing changes for anyone who doesn't use it.** The rule that a direct deposit needs both people's approval stays as it is.

## Proposal: recipient-scoped deposit grants

The existing tagged anonymous deposit does almost all of this. Its tag proves "one of M's contacts built this circuit" without saying which. The change is to let L hand on a narrower key that proves only "someone L chose may leave messages for L".

### Keys

- M already keeps one random 32-byte deposit key `dk_M`.
- For each mutually approved contact L that asks, M derives a **grant key** `gk_{M,L,e} = KDF("threnody v1 deposit grant", dk_M ‖ id_L ‖ u32 e)`, where `e` is a per-recipient epoch M keeps (starting at 0), and gives it to L inside their session (a new `mailbox` op, say 5: `{ 0: 5, 2: gk, 4: e }`).
- A deposit carries, after `total_len`, the epoch and a tag `KDF("threnody v1 granted deposit tag", gk_{M,L,e} ‖ df ‖ to)`, with `df` the forward digest key of M's hop, as today. M recomputes `gk` from `to` and `e` and checks the tag before anything else.

A grant tag is only good for deposits addressed to L, so a contact holding it can't use M for anyone else, and can't learn by trial whether someone else is M's contact (a deposit for anyone but L fails the tag check exactly as a deposit for a stranger does).

### Telling the contact

L sends chosen contacts a **mailbox hint** inside the ratchet (a new `AppMessage`, behind a new `Hello` bit):

```
MailboxHint = { 0: mailbox identity key (32), 1: how to reach it, 2: grant key (32), 3: epoch, 4: expires_ms }
```

- **How to reach it** is a meeting point at a volunteer relay (Appendix N, section 6) or an invite meeting key, never M's address, so C never learns the household's IP address.
- **Who gets it.** Off by default. L's setting chooses: nobody, chosen contacts, or every mutually approved contact. A persona never sends one.
- **Expiry.** The hint lives at most 14 days (the longest a mailbox holds anything) and L resends it each session, as it does its push endpoint today.

C keeps it with the contact. When C has no session with L and no shared mailbox takes the message, C deposits at M: it builds an onion circuit whose last hop is M (through its own contacts or volunteer relays, entering M over an anonymous link), and sends the granted tag.

### What M learns

Exactly what an anonymous deposit tells it today: that someone L chose left something for L, when, and roughly how large. It sees the circuit's last relay, not C. Grant tags are fresh per circuit (they depend on `df`), so two deposits can't be linked by their tags.

### Spam and revocation

- **Bounded by M.** Granted deposits count against at most half of L's existing places (50 of the 100 messages, 8 of the 16 MiB, 14 days; see *As built*) and against M's per-carrier limits for anonymous links. M adds a per-recipient budget for granted deposits (say 50 a day), so a leaked grant fills at most that, never L's places from M's own contacts.
- **Revocable by L.** L asks M to bump its epoch (`{ 0: 5, 4: e + 1 }` with a "rotate" flag), which kills every outstanding grant for L at once, and resends new hints to the contacts still chosen. That's all-or-nothing per recipient, which is the price of M not being able to tell contacts apart.
- **Contained.** A misbehaving C can't wake L more often than M's pacing allows (Appendix R: 20 an hour, shared with everything else), and L sees in each opened message who sent it (the sealed sender is inside), so L knows whom to drop.

## Alternatives considered

| Option | M learns | Revocation | Cost |
|---|---|---|---|
| **One grant key per recipient** (proposed) | Nothing new | All of L's grants at once | Small: the existing tag, a new derivation, one op, one message kind |
| **One grant key per contact**, with the contact's index sent in clear | That "contact #i of L" deposited, how often: the number of L's outside correspondents and each one's volume, under pseudonyms | Per contact | Small |
| **Unlinkable single-use tokens**, blind-signed by M for L and handed on in batches (the machinery of Appendix P's relay tokens) | Nothing new, and each deposit is paid for | By not refilling a contact; outstanding tokens expire with their epoch | Larger: token issuance at M, a spent-token list, refills over sessions |
| **M approves C** (today's rule) | Who C is, and that C writes to L whenever C deposits directly | Per contact, by M's operator | None, but it hands the household's mailbox a list of outsiders and needs the operator to act |

The per-recipient grant is the smallest change that meets goals 1 to 4. Tokens are the better long-run answer for someone with many outside correspondents, and can follow without changing the hint.

## Waking, as distinct from depositing

The household's single push server may get a narrow ingest that senders on the internet reach through the household's gateway. That would let a contact outside the household *wake* L directly, if L handed it a public endpoint for the same registration (Appendix R, *Not yet done*: one endpoint per kind of waker). It doesn't replace a grant: a woken L still needs someone holding the message to connect to, and C is often asleep itself by then. It also shows the household's gateway each such contact's address, which a deposit through a circuit doesn't. The two fit together: a hint carries the grant for depositing, and, if the household offers it, the public endpoint for waking, so C can deposit at M and M wakes L as usual.

## Open questions for later

- Reaching M without a port: the hint's meeting point assumes M keeps one at a volunteer relay (see [`mailbox-port.md`](mailbox-port.md)). A household with no volunteer relays can't offer hints.
- Proofs: the deposit tag isn't in the Tamarin models today. A grant changes its key derivation, not its structure; modelling both would be the time to add it.
- Whether L's other devices share one grant (they are mailboxes for each other and share an account, Appendix J).
