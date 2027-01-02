# Verification 2: the ha-thr4b round 2 fixes

Date: 2027-01-02. This checks `claude/fix-ha-thr4b` at `02a6596`. It
covers the "Round 2" section of
`docs/reviews/2026-12-31-ha-thr4b-fixes.md`, measured against findings
N-1 to N-6 in `docs/reviews/2026-12-31-ha-thr4b-fixes-verify.md` (on
`claude/verify-ha-thr4b-fixes`). It also covers the owner's new
taken/refused answer to `Push` registrations (commits `86425cc` and
`c165ef2`). I read the fix notes, but every verdict below comes from
the code and from tests run here.

## How this was checked

- `cargo test -p threnody-core -p threnody-net --locked --no-fail-fast`
  on the branch: all pass. The 11 `wireguard.rs` tests passed too. This
  container has IPv6.
- `cargo clippy -p threnody-core -p threnody-net --all-targets --locked
  -- -D warnings`: clean.
- **Kotlin.** There is no Android SDK here. `WakeSetupTest` was run
  outside Gradle, as in the last check. A script copied the `WakeSetup`
  object and every `const val` text in `Push.kt` unchanged. They were
  compiled with the Kotlin 2.0.21 compiler that Gradle ships and run
  under JUnit 4.13.2. Result: 17 of 17 pass. `MainActivity.kt`,
  `Threnody.kt` and the rest of `Push.kt` were read, not compiled.
- **Revert checks.** I undid each fix in place, ran its tests, then put
  the fix back:

| Fix undone | Test that fails |
|---|---|
| N-1: the phone ignores `older` in `on_grant` | `an_age_renewal_does_not_end_a_rotation` |
| N-1: the mailbox always sends `older = false` | `the_mailbox_says_whether_an_older_key_still_works` |
| N-2: `track_withdrawal` no longer tracks | `a_withdrawal_goes_again_until_acknowledged`, `a_hint_withdrawal_goes_again_until_acknowledged` |
| N-2: `send_push` (contacts connected now) no longer tracks | **none** (the whole `threnody-net` suite passes) |
| N-3: `told_unknown` never set on load | `hints_from_before_told_was_kept_still_end_on_block` |
| N-3: `forget_grants` ignores `told_unknown` | same test |
| N-4: fixed window instead of rolling hour in `Pace` | `the_hourly_caps_hold_over_any_hour` |
| N-4, N-6: old `RING_TRADE` and `HINT_TRADE` (from `e85f152`) | `theRingTextSaysWhoCanAskInBothModes`, `theHintTextSaysWhenTheHintIsUsed` |
| N-5: `renews` ignores `hasAddress` | `aNewAddressOnlyWhenOneIsInUse` |
| Answer: kept whatever endpoint it names | `answers_count_only_for_the_endpoint_we_have_now` |
| Answer: no holder check in `on_push_answer` only | **none** (`push_answers` filters the same way) |
| Answer: no holder check in either place | `answers_count_only_for_the_endpoint_we_have_now` |
| Answer: sent to devices without bit 33554432 | `a_device_without_the_bit_gets_no_answer` |
| App: `nothingCanWake` true when any mailbox refused | `wakeUpsAreConfirmedByTheMailboxAnswer`, `thePhoneStaysConnectedOnlyWhenNothingCanWakeIt` |
| App: answers from contacts not chosen count | `wakeUpsAreConfirmedByTheMailboxAnswer` |

## Verdicts

| Finding | Verdict |
|---|---|
| N-1 An age renewal can end a pending rotation | **Truly fixed** |
| N-2 A withdrawal is sent once and lost if the session drops | **Mostly fixed.** Two small gaps remain (N3-1, N3-2) |
| N-3 Hints from before `told` don't rotate on block | **Truly fixed** |
| N-4 RING_TRADE names one mailbox; fixed window | **Truly fixed.** Two wording nits remain (N3-4) |
| N-5 The narrowing toast can claim an address that wasn't registered | **Truly fixed.** One nit remains (N3-5) |
| N-6 HINT_TRADE says "share no mailbox" | **Truly fixed** |
| Taken/refused answer | **Works as stated.** Old peers and forgery are handled. Two nits (N3-3, N3-6) |

### N-1. Truly fixed

The mailbox now sends `older` (key 5) in every `Grant`. It is
`given.live(now)[1].is_some()`: true only while the key it replaced for
age still works (`grant.rs:724`). A replacement on request never keeps
`prev` (`on_grant_ask`, `grant.rs:662`). The phone ends a rotation only
on a new key with `older != Some(true)` (`grant.rs:999`).

Why this can't lose a rotation: `older = false` means the mailbox now
accepts only the key in that answer. So any other key, the stale one
included, is already dead. It doesn't matter which ask caused the answer.
I checked the cases:

- Renewal before the ask: `older = true`, so the phone keeps waiting.
  Then the replacement comes with `older = false`, and the wait ends.
- The session drops in between: `rotate_at` is saved, and the next
  session asks with `rotate` again (`grant.rs:926`).
- Two renewals for age: `prev` holds only the latest replaced key, so
  the first is dropped. `older` is still true, and the phone waits.
- The stale key has run out and the answer is a plain renewal answer
  with `older = false`: the stale key is dead anyway.
- No meeting point (`hint` is `None`): the wait doesn't end. Later,
  `grants_meeting_changed` sends the key with the correct `older`.

Old phones skip key 5: `read_map` skips unknown keys. A mailbox without
key 5 is taken as before. Hints are not on `master`, so only
pre-release builds lack it.

"Delayed": the rotation still waits for the phone's next session with
its mailbox if they aren't connected when the person blocks. That is
inherent, and Appendix H says so. I found no other delay.

### N-2. Mostly fixed

Withdrawals (an empty `PushReg`, or `Hint { hint: None }`) now go as
`Tracked` at session setup (`push_setup_for`, `mailbox_setup_for`) and
to connected contacts (`send_push`). Hint withdrawals sent live already
went through `Node::send`, and `Mailbox` is `trackable`. The delivery
queue is saved to disk on every change (`node.rs:878`), so a withdrawal
also survives a restart. Resends go first in a new session
(`node.rs:2383`). A peer without acknowledgements gets it once, plain
(`ready`, `node.rs:3647`).

What remains:

- The live path (`send_push`) has no test. Undoing it fails nothing. The
  notes say this.
- A stale withdrawal is never cancelled by a newer registration. It
  relies on arriving first. See N3-1.
- A withdrawal shares the queue places of texts and can be pushed out.
  See N3-2.

### N-3. Truly fixed

State without key 9, with a mailbox and an audience other than Nobody,
sets `told_unknown` (`grant.rs:436`). It is saved as key 12. While it is
set, forgetting any contact the audience covers asks for a new key
(`grant.rs:536`). `rotate()` clears it, and `rotate_at` is saved, so a
lost ask is asked again. The new build always writes key 9, so the flag
can't appear by mistake later.

### N-4. Truly fixed (two wording nits)

- `Pace` now keeps the times of the last hour's wake-ups, at most 20
  (`push.rs:115-129`). Both caps count over a rolling hour.
- `RING_TRADE` now matches the code. In the default mode every approved
  contact holds the address, and `on_ring` and `onion_ring_asked` let
  that holder ring for its own contacts, or over a circuit for someone
  with its contacts' deposit key or a grant key. With a chosen mailbox,
  only the mailbox holds the new address (Android renews the address
  when the choice narrows). Hint holders ring through the hint's mailbox
  (the `grant` branch of `onion_ring_asked`). "If it keeps the rules"
  is now there.
- Nits: see N3-4 (the count restarts with the holder, and "that
  mailbox" when several can be chosen).

### N-5. Truly fixed (one nit)

`WakeSetup.renews` needs narrowing, push on and an address in use.
`Push.setMailboxes` calls `renew` only when `renews` is true and returns
that, and the toast is built from it (`MainActivity.kt:1743`). With no
address, the toast says nothing about a new one. The nit is N3-5.

### N-6. Truly fixed

`HINT_TRADE` says "when they can't reach you or any mailbox they share
with you". `Node::deposit` (`mailbox.rs:866-876`) uses the hint when
no shared mailbox can take it: none is live, or none can be reached by
a circuit when only a circuit will do. The FFI and library docs use the
same words.

### The taken/refused answer

- **Old peers.** A holder answers only devices whose `Hello` has bit
  33554432 (`answer_push`, `push.rs:1121`). The check uses the current
  session's `Hello`: answers go from `on_push` inside a session, and
  allowlist drops are sent only to connected sessions. An older device
  would read an answer as a withdrawal (`PushReg::decode` gives
  `PushReg(None)`). The test shows that, and the revert check shows the
  bit is needed. Older holders never answer, and a new phone then shows
  "not confirmed yet" and does not stay awake for it.
- **Forgery.** An answer counts only if (1) it comes over an
  authenticated session from a mutually approved contact, (2) it names
  `endpoint_id` of the current URL, which only holders know, and (3) the
  sender is one the endpoint goes to (`gets(only, from)`), checked both
  when stored (`on_push_answer`) and when listed (`push_answers`). The
  app also counts only chosen mailboxes (`WakeSetup.confirmation`). So
  a contact that isn't a chosen mailbox can't make the phone think it
  is confirmed, or make it stay connected. A left-out contact on a
  desktop node may still know the URL (desktop nodes don't renew), but
  check (3) drops its answer. A chosen mailbox can lie about itself.
  That is within the trust already given to it.
- **"Not confirmed yet".** `Confirm.WAITING` holds until a counted
  holder says taken. A new endpoint starts empty: the node clears
  `answers` when the URL changes (`push.rs:696`), and the app clears its
  copy in `renew`, `onGone` and `onEndpoint` when the URL differs. The
  texts in `confirmationText` match each state.
- **"Stays connected if all refused".** `Push.active` is false only when
  every chosen mailbox refused (`nothingCanWake`). Then `noteAnswers`
  starts the foreground service, `sleepIfIdle` refuses to sleep, and
  `MainActivity` starts the service at launch. The answers are kept in
  prefs, so this holds across restarts. In the default mode (every
  contact) the state can never be FAILS. This is on purpose: an older
  contact may take the address without saying so. A mailbox that never
  answers leaves the phone in WAITING, and it sleeps. That matches the
  text. When a mailbox later says taken, `active` turns true and the
  next `sleepIfIdle` lets the phone sleep.
- **Operator changes.** `set_push_allowlist` is called only at startup
  (`chat.rs:244`). So a newly allowed server is seen on the phone's next
  session after the mailbox restarts. The phone sends its registration
  again then and gets "taken". The FAILS text ("stays connected until
  then") is right.

## New findings

### N3-1. A stale withdrawal can land after a newer registration

Low. `crates/threnody-net/src/push.rs:995` (`push_message_for`),
`crates/threnody-net/src/grant.rs:952` (`hint_message_for`), and the
session loop in `crates/threnody-net/src/node.rs:2383` and `:2826-2836`.

A tracked withdrawal stays in the delivery queue until the contact
acknowledges it. Nothing removes it when the contact is given the
endpoint (or a hint) again. The fix relies on order: resends are put in
the session's outbox before the loop starts, and setup messages are
added to `pending` once the peer's `Hello` is read. But the loop moves
outbox items into `pending` one per `select!` turn, and `select!` picks
a ready branch at random. If the peer's `Hello` is read before every
queued item has left the outbox (a fast link, many messages queued for
that contact), the new registration can go before the old withdrawal.

Failure scenario: C is connected. The person turns push off, and C gets
a tracked withdrawal. The session drops before C's acknowledgement comes
back. The person turns push on again. At the next session, with many
texts waiting for C, C's `Hello` arrives early. The new `PushReg` goes
out, then the old withdrawal. C forgets the new endpoint and can't wake
the phone until the session after that. Hints work the same way
(on, off, on).

Fix: when `push_message_for` returns a registration for C, or
`hint_message_for` returns a hint for C, forget any unacknowledged
withdrawal of the same kind for C in `Delivery`. Or move all outbox
items into `pending` (`try_recv` until empty) before adding setup
messages.

### N3-2. A withdrawal can be pushed out of the delivery queue

Low. `crates/threnody-net/src/delivery.rs:258` (`track`) with
`needs` (`delivery.rs:57`).

`Push` and `Mailbox` need no feature bit, so a withdrawal is not a
"change". It shares the 256 places of texts for that contact, and the
32 MiB byte cap drops the oldest entries first. The contact left
`given` or `told` when the withdrawal was first sent, so once it is
pushed out, the contact is never told again. That is the N-2 problem
back.

Failure scenario: a desktop node leaves C out of its push recipients
while C is away. Over the next weeks more than 256 texts, or large
inline files, are queued for C. The withdrawal is dropped. When C comes
back it keeps the endpoint until it expires (30 days). Android is safe,
because narrowing renews the endpoint.

Fix: give withdrawals places of their own, or never drop them (they are
tiny). Or keep C in `given` / `told` until the acknowledgement comes.

### N3-3. The holder check on receipt has no test of its own

Nit. `crates/threnody-net/src/push.rs:1142` (`on_push_answer`).

`on_push_answer` drops answers from contacts the endpoint doesn't go
to, and `push_answers` filters them again. Removing either check alone
fails no test. Only removing both fails
`answers_count_only_for_the_endpoint_we_have_now`. Nothing is exposed
today, but one of the two could be lost in a later change.

Fix: in that test, assert `node.push().answers` has no entry for
`other` after its answer.

### N3-4. RING_TRADE: the count restarts with the holder, and "that mailbox"

Nit. `apps/android/app/src/main/java/org/threnody/app/Push.kt:80-92`.

- "counted over any hour": the counts (`PushState.pace`) are kept in
  memory and start again when the holder restarts. Appendix R says so
  (`appendix-r-push.md:137`). The app text does not.
- "If you chose a mailbox ... only that mailbox holds the address", but
  the person can choose several ("Only the $n mailboxes you chose").

Fix: "... counted over any hour while it keeps running" and "only the
mailboxes you chose hold the address".

### N3-5. The narrowing toast still says "the old one stops working" if unregistering failed

Nit. `apps/android/app/src/main/java/org/threnody/app/Push.kt:384-392`
(`renew`) and `Push.kt:206-209`.

`renew` catches a failure of `UnifiedPush.unregister` or `register` and
only logs it. `setMailboxes` still returns `renewed = true`, so the
toast says the old address stops working. It may still work at the push
server. Left-out contacts were sent a tracked withdrawal, so those that
keep the rules stop using it.

Fix: have `renew` return whether both calls succeeded, and report
`renews && ok`.

### N3-6. `is_withdrawal` reads a holder's answer as a withdrawal

Nit. `crates/threnody-net/src/grant.rs:460`.

`PushReg::decode` turns a `PushAnswer` into `PushReg(None)`, so
`is_withdrawal(AppMessage::Push(answer))` is true. No path sends an
answer through `send_push` or `track_withdrawal` today (`answer_push`
uses `Node::send`, and `Push` is not `trackable`). If one ever does,
answers would be tracked and resent for ever to peers that never
acknowledge them, and there is no test to catch it.

Fix: in `is_withdrawal`, return false when `PushAnswer::decode(b)` gives
`Ok(Some(_))`.

## Still open from earlier rounds

- L-8: no test for a mailbox that can't save a new key. The notes say
  this.
- Neither the `renew` calls (`UnifiedPush.unregister` and `register`)
  nor the stay-connected path have been run on a device.
