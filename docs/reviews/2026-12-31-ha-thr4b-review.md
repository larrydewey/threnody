# Review: work/ha-thr4b (household push, rings, mailbox hints)

Date: 2026-12-31. Reviewed head `dd66c4e` against base `master` (`347548a`).
Scope: the push allowlist, chosen-mailbox push mode, re-offering waiting
texts, `--no-portmap`, grant keys and mailbox hints (ops 5 and 8), rings
(ops 6 and 7, RING/RANG cells, PushReg key 6), the Android setup texts,
and the docs (Appendices C, H, I, Q, R, N and `relay-node.md`).

This was a read-only review. Test results are at the end.

Severity: **H** breaks a stated security or privacy property. **M** reveals
more than the docs say, or a user-facing text is untrue in a way that
matters. **L** is a smaller gap or a hardening step.

## High

### H-1. Removing or blocking a contact who holds a hint does not end its grant key

`crates/threnody-net/src/grant.rs:338` (`forget_grants`).

When a phone stops approving or blocks a contact, `forget_grants` drops
only the phone's own tables. It never asks the hint mailbox to rotate the
grant key: it does not add the mailbox to `rotate_at` or set `withdrawn`.
Rotation runs only when `set_mailbox_hints` changes the settings
(`grant.rs:524-532`). Blocking rotates the deposit key, but not grant keys.

Failure scenario: a phone gives hints to *every approved contact*, or to a
chosen list that includes C. The person then blocks C. C still holds a
working grant key at the mailbox, with no end date (see M-6). C can keep
the phone's 50 granted places full every day, and can ring the phone if
rings are on. This contradicts Appendix H ("whenever someone who may have
a hint no longer gets one ...") and the doc comment at `grant.rs:485-488`.

Fix: in `forget_grants`, when a hint mailbox is set and the audience gave
the peer a hint (`s.audience.gets(peer)`, or a record that it got one),
add the mailbox to `rotate_at`, set `withdrawn`, persist, and send the
rotate ask if the mailbox is connected. Add a test: block a hint holder,
then check that its old tag is declined.

## Medium

### M-1. Any contact of a mailbox can ask, as often as it likes, whether another contact is online

`crates/threnody-net/src/grant.rs:445` (`on_ring`) and
`crates/threnody-net/src/push.rs:784-806` (`ring_now`).

A ring over a session (op 6) is taken from any mutually approved contact
of the mailbox, for any `to`. The caller does not have to be a contact of
the callee. `ring_now` answers `Connected` before it checks or charges any
budget. So the answer costs nothing and can be repeated. Other answers leak
too: `NoEndpoint`, `Budget` and `Rang` each show that `to` is a contact of
the mailbox, and `Declined` versus `NoEndpoint` shows whether `to` gave an
endpoint.

Failure scenario: one member of a household polls the household mailbox
with op 6 for another member's key every few seconds. Each `Connected`
reply shows that the other phone is online. When the other phone is
asleep, the poller also wakes it, inside the per-caller budget. Appendix R's
table says other contacts learn "Nothing". It also does not say that the
caller need not be the callee's contact.

Fix: take a session ring only when the mailbox knows the caller may call
`to`. One way is to require a tag made with `to`'s grant key or the deposit
key, as over a circuit. Another is for the device to list who may ring it.
Charge the per-caller budget before any answer. Never return `Connected` to
the caller; report it as `Rang`, as over a circuit. Collapse
`NoEndpoint`/`Declined` into one answer. Update Appendix R's table.

### M-2. Over a circuit, "never says connected" can be got around once the budget is spent

`crates/threnody-net/src/onion.rs:1143` and `push.rs:806`.

Over a circuit, `Connected` is reported as `Rang`. But `ring_now` returns
`Connected` before it checks the budget, and charges nothing for it. A
caller over a circuit first spends the shared budget (six rings in ten
minutes for `ANON_CONTACT_CALLER` or `GRANTED_CALLER`). After that, every
ring answers `Budget` while the device sleeps and `Rang` while it is online.

Failure scenario: someone who holds the mailbox's deposit key, or the
callee's grant key, spends the budget and then polls. Each reply tells
them whether the callee is connected to the mailbox. That is the very
thing Appendix R says a circuit ring never reveals.

Fix: check and charge the budget before the connected check, so a
connected device costs the same and gives the same answer. Or answer
`Budget` for a connected device whenever the budget is spent.

### M-3. Choosing a mailbox under "Who can wake this phone" does not stop other contacts waking the phone

`apps/android/.../Push.kt:125` (`setMailboxes`), `MainActivity.kt:1743`
(toast), `WakeSetup.kt:36` (`hintWhat`), `docs/appendix-r-push.md:83`,
`relay-node.md`.

`set_push_recipients` sends the withdrawal only to contacts connected at
that moment. Everyone else learns it at their next session. Until then
they keep the same URL, for up to `MAX_KEEP_MS` (30 days). The app does
not register a new UnifiedPush endpoint when the choice narrows, so the
URL is not rotated until the 30-day rotation.

Failure scenario: a phone in the default mode, with a public endpoint,
chooses the household mailbox. A contact that was offline comes back. It
can still wake the phone, or ring it if rings were on. That shows the push
server the contact's address. A contact that ignores the withdrawal can do
this until the 30-day rotation. Meanwhile the toast says "Only the chosen
mailboxes can wake this phone". Appendix R says contacts left out "can't
wake the device".

Fix: when the choice narrows and contacts outside the new set may hold the
endpoint, unregister and register again to get a fresh endpoint. If that
is not done, change the texts to say it takes effect as each contact next
connects, and within 30 days at most.

### M-4. RING_TRADE says "at most 20 times an hour", which is false in the default mode

`apps/android/.../Push.kt:73`.

The pace (`Pace`, `push.rs:65`) is kept by each node that holds the
endpoint. In the default mode every mutually approved contact holds it, so
N contacts can each wake the phone 20 times an hour. Appendix R says this
correctly ("kept by whoever sends the wake-up"). The text is true only
when one chosen mailbox holds the endpoint.

Fix: "at most 20 times an hour by each contact that holds the wake-up
address (only your mailbox, if you chose one)".

### M-5. A pending key rotation can be lost

`crates/threnody-net/src/grant.rs:657` (`on_grant`).

`rotate_at.remove(&k)` runs on any op-5 answer from the mailbox. That
includes the answer sent by `grants_meeting_changed`, which carries the old
key and can pass the rotate ask in flight. If the session then drops before
the mailbox handles the ask, the phone has saved "rotated", but the old key
still works. The phone then hands out hints that carry the old key. A
revocation is silently lost.

Fix: record the epoch when asking, and clear `rotate_at` only when a hint
with a newer epoch arrives.

### M-6. The 14-day hint lifetime is enforced only by the hint's holder

`crates/threnody-net/src/grant.rs:151` (`Given`), `grant.rs:417`.

`Given` has no expiry. `tag_matches` accepts the key until the next
rotation. `expires_ms` is checked only by the contact that holds the hint.
A contact that ignores it keeps access forever if nothing changes.
Appendix H says "a hint lasts at most 14 days".

Fix: rotate keys at the mailbox after `MAX_HINT_MS`, keeping the old key
only for a short overlap. Or state in Appendix H that only rotation ends
access.

### M-7. HINT_TRADE says the key "works only for messages to you", but it also rings

`apps/android/.../Push.kt:83`.

`onion_ring_asked` accepts the grant key for RING cells (`GRANTED_CALLER`).
So a contact given a hint can also wake the phone at once for a call when
rings are on. Appendix R says so; the text the person reads does not.

Fix: add "and, if calls may wake this phone, to wake it for a call".

## Low

### L-1. Turning rings off reaches only the holders connected now

`crates/threnody-net/src/push.rs` (`set_push_ring`).

A holder that is offline keeps `ring: true` until its next session, so it
can still ring once more. A dishonest holder can always send an undelayed
wake-up anyway, because the phone cannot tell a ring from any other
wake-up. Appendix R and the Settings text do not say this.

Fix: say "takes effect as each contact next connects". Or rotate the
endpoint when rings are turned off.

### L-2. One caller can spend the device's whole wake-up budget

`crates/threnody-net/src/push.rs:58-63`, `onion.rs:1137-1141`.

Six rings per caller every ten minutes adds up to 36 an hour. That is more
than the device cap of 20. A single caller can therefore use up every
wake-up for the hour, so messages and other callers can no longer wake the
phone. Callers over circuits share one budget per kind, so one deposit-key
holder can also block every other hidden caller. The per-caller history is
kept in memory only, so it resets when the mailbox restarts. The line in
Appendix R, "what a misbehaving contact can do to the battery stays what
it was", holds only for well-behaved senders: pacing is enforced by the
sender.

Fix: cap rings per caller per hour well below 20 (say 8), and keep some of
the hourly cap for message wake-ups. Reword the Appendix R line.

### L-3. The daily cap for granted deposits is kept in memory and charged too early

`crates/threnody-net/src/grant.rs:162` and `onion.rs:1006`.

`budget` resets when the mailbox restarts, so "50 a day" really means "50
a run". The window starts at the first deposit, so close to 100 deposits
can land within minutes on either side of a window reset. The budget is
also charged before the free-hop, room and rate checks, so declined or
unfinished deposits use it up. Storage stays bounded by the saved place
cap.

Fix: charge only once the deposit has started. Save the budget, or
document that it resets on restart.

### L-4. Contacts who never had a hint or the endpoint still get a withdrawal at every session

`crates/threnody-net/src/grant.rs:529` and `push.rs:657`.

Both `withdrawn` flags stay set once set. With hints, `{0: 8}` goes to
every contact left out, at every session. That includes contacts that
never had a hint and contacts added later. The same holds for `PushReg(None)`
in chosen-mailbox mode. This tells each such contact that the phone uses
hints or push and left them out. Appendix H says the withdrawal goes only
to those "it no longer chose".

Fix: keep a set of who actually received the hint or endpoint, and send
the withdrawal only to them. Clear the set once each has been told.

### L-5. HINT_TRADE's "share no mailbox with you" is not what the code does

`crates/threnody-net/src/mailbox.rs:852-858`.

The hint is used whenever the hinted mailbox is not among the live
mailboxes. That happens even when another shared mailbox also took the
deposit. So the hinted mailbox sees more deposits than the text implies.

Fix: skip the hint when a shared mailbox took the deposit. Or change the
text.

### L-6. A hostname in the allowlist may resolve anywhere

`crates/threnody-net/src/push.rs` (`Admitted`) and
`crates/threnody-core/src/push.rs` (`AllowedPush::parse`).

For an admitted host, `Admitted` takes every address the name resolves to.
That includes link-local addresses and addresses on other machines. An
`http://` entry for a `*.localhost` name counts as loopback, but on a
system whose resolver does not answer `*.localhost` itself, the name goes
to DNS. The wake-ups would then travel unencrypted to whatever DNS answers.
A contact cannot change the entry, so this needs control of the name's DNS
(rebinding by whoever runs that zone or resolver).

Fix: for `http://` entries, accept only IP loopback literals or the exact
name `localhost`, and connect only to loopback addresses. For `https://`
names, consider limiting resolved addresses to private and loopback ranges,
and refuse link-local addresses. Recommend IP literals in `relay-node.md`.

### L-7. A household phone can sleep when nothing can wake it

`apps/android/.../Push.kt:104` (`active`).

`active()` knows only whether the phone's own node refused the endpoint.
If the chosen mailbox refuses it (no matching `--push-allow`, or a typo),
the refusal shows only as a note on the mailbox. The phone shows push as
working, sleeps, and messages wait until it is opened.

Fix: have the mailbox acknowledge or refuse the endpoint, or show that no
wake-up has been confirmed yet. At least document it in `relay-node.md`.

### L-8. Revocation is not quite "at once"

`crates/threnody-net/src/grant.rs:12` (module doc), `onion.rs:1027`.

While the mailbox is offline, the old key works until their next session.
Appendix H says so; the module doc says "at once". A deposit that started
under the old key still completes after rotation. If saving the state
fails, the error is only printed (`node.rs:850-855`), and after a restart
the mailbox loads the old key again.

Fix: correct the module doc. Drop pending granted deposits on rotation.
Treat a failed save of grant state as an error.

### L-9. Mutation tests cover only the hint parser

`crates/threnody-core/src/robustness.rs:579-604`.

`MailboxHint::decode` is covered. `MailboxMsg::decode` ops 5 to 8
(`mailbox.rs:237-256`), the RING and RANG cell bodies, and the new key 2
in `MailboxStore::decode` have only round-trip tests. I found no panics,
unbounded allocations or unchecked slices in them. Adding them to the
mutation tests is cheap.

### L-10. The household setup asks about hints only once

`apps/android/.../WakeSetup.kt:79` (`HINTS_ASKED`).

If the person later moves push from one mailbox to another, hints keep
naming the old mailbox, and nothing asks again.

Fix: ask again when the push mailbox changes, or move hints with it.

## Nits

- `mailbox.rs:729-732`: the comment says "the oldest wishes are simply
  forgotten", but the code clears the whole set.
- `push.rs:282`: our own endpoint is loaded with `loopback = true` outside
  tests. Contacts refuse it anyway, but `s.loopback` would be the honest
  value.
- `AllowedPush::admits` rejects `%2f`, `%5c` and `%2e`, but not `%25`
  (double encoding) or `;` path parameters. The origin check is what
  protects here, as the doc comment says. Consider refusing `%25` too.
- Appendix R line 213 says *Who can wake this phone* is "shown while push
  is on". It is always shown, and the `relay-node.md` steps need it before
  push is on.
- The *Let calls wake this phone* switch stays drawn as off after "Turn on"
  in `askRing`, because nothing refreshes it after the dialog.
- The "Only the chosen mailboxes can wake this phone" toast also appears
  while push is off.
- The UnifiedPush setting's description says "no permanent notification"
  while the endpoint was refused and the app stays connected.
- `docs/design/call-wakeups.md:29` shows op 6 as `{0:6, 1:id}`, asked again
  after 20 s. The code has key 4 (`ref`), and `RING_AGAIN` is 25 s.
- `docs/design/mailbox-introductions.md:64` says granted deposits count
  against the full 100 messages and 16 MiB. As built it is half; line 10
  of the same file is right. Its *As built* section says grant tags reuse
  the deposit-tag label. That is true for deposits, but rings use
  `ONION_RING_TAG`.
- `grant.rs:390`: the epoch uses `wrapping_add`. Harmless in practice.

## Checked and holds

- **Allowlist.** Scheme, host, port and user info must match exactly. The
  URL parser normalizes `..`, other IPv4 spellings and IPv6 brackets before
  the compare. `[::ffff:127.0.0.1]` and other loopback forms are not the
  entry's host, so they fall back to the public-host rule. Encoded `/`,
  `\` and `.` are refused under a path prefix. Redirects are off in both
  clients. `Admitted` gives private addresses only to the admitted host,
  and other names still resolve to public addresses only. The URL is
  checked again against the list at send time, and changing the list drops
  endpoints it no longer admits. Plain `http://` is taken only on loopback.
  Unspecified, multicast and broadcast entries are refused.
- **Chosen mode.** Web Push keys are required. A private endpoint can never
  go to every contact: `set_push_recipients(None)` is refused while the
  endpoint is not public. Non-chosen contacts get no endpoint in new
  sessions.
- **Re-offering texts.** A text is remembered only when no mailbox was
  asked for it (`history.rs:1550-1552`). It is removed from the set before
  it is offered, so it is offered once. It is never added back after a
  decline or a timeout. The set is kept in memory and bounded. This
  matches Appendix H.
- **Grant keys.** Each key is random per (mailbox, recipient). The tag
  covers the key, the hop's digest key and the recipient, so it cannot be
  used for another recipient, another circuit, or as a ring tag. Both tags
  are always computed and compared in constant time. "No grant" and "bad
  tag" give the same answer, of the same size. The places cap (50
  messages, 8 MiB) and the daily cap (50) stop at exactly 50 and are per
  recipient, shared by all outside contacts.
- **Rings.** Off by default in Rust and on Android. The setup choice is
  applied and saved. Holders ring only when the stored `ring` is true.
  Rings count in the hourly cap and respect back-off.
- **`--no-portmap`** turns off only port mapping. DHT records and hole
  punching stay on, as `relay-node.md` and Appendix N say. `--push-allow`
  is parsed strictly and replaces the list at every start.
- **Constants and wire formats** match the docs: 20 an hour, 60 s gap, 2 to
  20 s jitter, rings 20 s apart and 6 in 10 minutes, ops 4 to 8, RING=9
  and RANG=10 with `to || tag(16)`, status codes 0 to 4, feature bits
  8388608 and 16777216, and PushReg key 6 left out when false.

## Tests

- `cargo test -p threnody-core -p threnody-net`: 819 passed, 0 failed.
- `cargo clippy -p threnody-core -p threnody-net --all-targets`: no code
  lints. There are only manifest warnings about unused dependencies
  (`rand`, `getrandom`, `openmls_basic_credential`, `shake`).
- `threnody-ffi`, `threnody-cli` and the workspace as a whole did not build
  in the review container. The Bluetooth stack needs the system D-Bus
  development library, which the container lacks. So their tests did not
  run.
- The Kotlin unit tests (`WakeSetupTest`) did not run, because no Android
  SDK was available. The texts were checked by reading them.
- None of the tests cover H-1 (a blocked hint holder), M-1 and M-2 (ring
  answers as a presence signal), or M-5 (a rotation crossing a hint
  update).
