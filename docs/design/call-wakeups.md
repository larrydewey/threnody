# Design note: waking a sleeping phone for a call

Status: built (2026-12-31), as specified in [Appendix R](../appendix-r-push.md), *Rings*. What follows is the design as proposed; *As built* says where the build differs.

## As built

- **The device opts in.** Its push registration carries `ring: true` (key 6), set by *Let calls wake this phone*; off by default. A mailbox declines rings for a device that didn't allow them.
- **Ops 6 and 7**: the request `{ 0: 6, 1: to, 4: ref }` and the answer `{ 0: 7, 1: to, 3: status, 4: ref }`, statuses 0 rang, 1 connected already, 2 budget spent, 3 no endpoint, 4 declined. `Hello` bit 8388608 says a mailbox takes them.
- **Over a circuit where one reaches the mailbox.** A caller asks each of its mailbox neighbours over an onion circuit through its contacts when one exists and it holds that mailbox's deposit key (a `RING` cell, Appendix I, always tagged), so the mailbox learns only that one of its contacts is calling; over its own session otherwise, which in a small household is usual. A contact outside the household rings through the mailbox its hint names, tagged with the grant key.
- **No "connected already" over a circuit**: reported as rang, as a deposit over a circuit never says "delivered now". Callers over circuits share one budget per kind (the mailbox's contacts; holders of the grant key).
- **The second ask goes 25 s after the first**, not 20 s, so it isn't refused by the 20-second gap per caller.
- **A ring leaves a planned wake-up planned**: it goes, after the usual 60-second gap from the ring.

## The problem

A call needs a live session with the callee (Appendix Q). The caller looks for one for up to 45 seconds (`reach_for_call`: the DHT, its last address, relay circuits), then gives up with "couldn't connect". A phone in push mode (Appendix R) has no node running while it sleeps, so none of that finds it:

- **Nobody wakes it for a call.** Only a party holding a message wakes a device. A call offer is never held or sealed (it can't wait), so nothing is held and nothing wakes it.
- **A wake-up would come too late anyway.** Wake-ups wait a random 2 to 20 seconds, and at least 60 seconds after the last one to the same device (Appendix R, *Pacing*), on purpose, so that their timing says little about the messages behind them. A ring can't wait that long, and one that waited 60 seconds would miss the call: an unanswered call ends after 60 s.
- **With endpoints for chosen mailboxes only** (Appendix R, *Only to chosen mailboxes*), the caller doesn't even hold the callee's endpoint. In a household, only the mailbox M at home does.

## Proposal: ring through the callee's own mailbox

The callee's mailbox, which holds the endpoint and the device's wake-up budget, wakes the device at once when a caller asks it to.

### Flow

1. A calls L. `reach_for_call` finds no session with any of L's devices.
2. A sends M a **ring request**: `mailbox` op 6, `{ 0: 6, 1: id_L, 4: ref }`, with no payload (the reference pairs it with the answer). Over A's own session with M when A and M are mutually approved (a household member), or over an onion circuit whose last hop is M with a granted tag ([`mailbox-introductions.md`](mailbox-introductions.md)) for a contact outside the household. A sends it once at the start of the reach, and once more 25 s later (`RING_AGAIN`) if nothing has connected.
3. M checks it exactly as it would a deposit for L: A mutually approved with both, or a valid grant for L; L has given M an endpoint; Then it checks and charges the **ring budget** below. If L is connected now, M wakes nothing, but answers as if it had (as built: telling A that L is connected would let any contact of M ask whether L is online).
4. M sends one wake-up to L at once: no jitter, not held back by the 60-second gap, but counted in the 20-an-hour cap. Its body, size and headers are those of every wake-up.
5. L wakes and runs its usual wake-up sync: it dials every mutually approved contact, A among them. A is online, still reaching. The moment their session comes up, A's offer goes to it (Appendix Q already sends an offer to any device of the callee's whose session comes up while the call rings), and L rings.
6. M answers the request with a status, so A's app can say "waking their phone" or "couldn't reach them" honestly. As built: `rang`, `budget spent` or `declined` (no endpoint folds into declined; `connected already` is never sent).

Expected time to ring, from the request: the push server forwarding a wake-up (about a second at home), the app starting its node (one to three seconds), the dial to A (under a second on a direct path, a few through a relay). Well inside both the 45-second reach and the 60-second ring.

A caller that holds the endpoint itself (the callee gives it to every contact, as upstream Threnody does by default) can do steps 3 and 4 on its own, with the same budget, without M.

### Ring budget

Kept by whoever sends the wake-up (M, or a caller holding the endpoint), per device:

- at most one ring a caller every 20 seconds, and 6 a caller every 10 minutes;
- at most 20 rings an hour for one device, all callers together, inside the existing cap of 20 wake-ups an hour (cover included), so the battery bound a misbehaving contact can force stays what it is today;
- a ring for a device connected at the time is never sent.

M can't check that a call is really ringing, so a contact could use rings to wake L more promptly than messages would. The budget bounds that to the same 20 wake-ups an hour.

## What it reveals

A ring is a wake-up whose timing is deliberately not blurred. Stated plainly:

| Who | Learns from a ring |
|---|---|
| The mailbox M | That A wants to call L, and when, for a ring over A's own session (in the household case, M is the household's own box, which already sees the household's direct deposits). For a ring over a circuit with a grant: that someone L chose is calling L, not who. |
| The push server | A wake-up with no jitter, followed within seconds by the phone coming online. Over many rings it can tell rings from message wake-ups by their timing and by the long session after them. It still learns no identity and no content. With the household's own push server, that is the household itself. |
| A network observer near L | A wake-up, then a session carrying a call. A call's media shows that a call is going on anyway (Appendix Q, *Pacing*); what the ring adds is that the call started with a prompt wake-up rather than over a session that was already up. |
| A | That L's phone was asleep and was woken, from the time it took to answer. Today a call to a sleeping phone fails, which tells A that L was unreachable. |
| Other contacts | Nothing. |

Cover wake-ups can't hide rings without costing the battery a prompt cover wake-up every so often; this note proposes none, and says so instead.

## What else would change

- **Appendix Q**: *Offer* to a device with no session; the caller's "reaching" state covers the ring; group calls ring each sleeping member through its own mailbox.
- **Appendix H**: the ring op, its answers, its budget.
- **Appendix R**: rings as the one kind of wake-up without jitter or gap, and the table above.
- **A new `Hello` bit** so a caller only sends ring requests to mailboxes that understand them. An older mailbox ignores an unknown op; the caller then falls back to today's behaviour.
- **Apps**: "Waking their phone…" while reaching, and the honest failure messages above.

## Alternatives considered

- **A sealed "call notice" deposited with an urgent flag**, which M forwards and which wakes L at once. It tells L who is calling before the session is up (L could show "A is calling…" while connecting) but costs a one-time prekey per call, and M can't tell it from a message, so it would have to exempt every urgent deposit from the jitter: worse for message timing. The empty ring request keeps message wake-ups as they are.
- **Callers send rings straight to the push server.** Needs the endpoint at every contact, which the household mode deliberately avoids, and shows the push server every caller's address.
- **Keep the phone connected while a call is likely** (the user's own schedule). Costs the battery push mode exists to save.
