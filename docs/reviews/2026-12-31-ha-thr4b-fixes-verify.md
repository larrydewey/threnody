# Verification: the ha-thr4b fix round

Date: 2026-12-31. Checked `claude/fix-ha-thr4b` at `e85f152` against the
review `docs/reviews/2026-12-31-ha-thr4b-review.md` (on
`claude/review-ha-thr4b`). The fix notes
(`docs/reviews/2026-12-31-ha-thr4b-fixes.md`) were read, but every verdict
below comes from the code and from tests run here.

## How this was checked

- `cargo test -p threnody-core -p threnody-net` on the fix branch: all
  pass.
- **Revert checks.** Each fix below was undone in place (or the old `src/`
  put back) and its test run again:
  - The old `crates/threnody-net/src` from `dd66c4e`, with the new
    `tests/grants.rs`: `blocking_a_hint_holder_ends_the_key_it_holds`
    (H-1), `a_ring_does_not_say_whether_the_phone_is_online` (M-1, M-2)
    and `the_hint_is_used_only_when_no_shared_mailbox_takes_it` (L-5)
    fail. The other three pass.
  - H-1 only (`forget_grants` no longer rotates):
    `forgetting_a_hint_holder_ends_its_key` fails.
  - M-1/M-2 only (`ring_now` answers `Connected` and `NoEndpoint` as
    before): `every_refusal_looks_alike` and
    `a_ring_does_not_say_whether_the_phone_is_online` fail.
  - M-5 only (`on_grant` clears `rotate_at` on any answer):
    `an_answer_crossing_a_rotation_does_not_end_it` fails.
  - M-6 only (keys never age at the mailbox): `grant_keys_run_out` and
    `a_grant_key_runs_out_at_the_mailbox` fail.
  - M-4, M-7 (old `Push.kt` texts): `theRingTextSaysWhoKeepsTheCap` and
    `theHintTextSaysTheKeyAlsoRingsAndRunsOut` fail.
- **Kotlin.** No Android SDK here. `WakeSetupTest` was run outside Gradle:
  the `WakeSetup` object and the `Push` text constants were copied
  unchanged by a script, compiled with the Kotlin compiler Gradle ships,
  and run under JUnit 4.13.2. 11 of 11 pass. `MainActivity.kt` and
  `Push.setMailboxes` were read, not compiled or run.
- The Low findings were checked by reading. Only L-5 was revert-checked
  (above).

## Verdicts

| Finding | Verdict | Test fails without the fix? |
|---|---|---|
| H-1 Blocking a hint holder doesn't end its key | **Fixed**, with two gaps: a rare race (N-1) and old saved state (N-3) | Yes, both tests |
| M-1 Rings show whether a contact is online | **Partly fixed.** The online signal is gone and every refusal is `Declined`. Any contact of the mailbox can still ring any device that allows rings; this is now said in Appendix R and the app, not restricted | Yes, both tests |
| M-2 Circuit rings show "connected" once the budget is spent | **Fixed** (same change in `ring_now`). No test drives the circuit path itself | Yes (`ring_now` tests) |
| M-3 Choosing a mailbox doesn't stop other contacts waking the phone | **Fixed** in the app: narrowing the choice registers a new endpoint. This relies on the distributor handing out a new endpoint after unregister, which is how UnifiedPush works. Not run on a device. See N-5 | Partly: the tests cover `narrows` and the toast text. Removing the `renew` call in `Push.setMailboxes` fails no test |
| M-4 RING_TRADE "20 times an hour" | **Fixed.** True in both modes, for holders that keep the rules. See N-4 for a new claim in the same text | Yes |
| M-5 A pending rotation can be lost | **Partly fixed.** An answer carrying the old key no longer ends it. An age renewal carrying a *new* key still does, and leaves the old key alive (N-1) | Yes |
| M-6 The 14-day lifetime is enforced only by holders | **Fixed.** The mailbox ends a key 14 days after making it | Yes, both tests |
| M-7 HINT_TRADE hides that the key also rings | **Fixed** | Yes |
| L-1 Turning rings off reaches only connected holders | Fixed (texts and docs) | Kotlin text test checks `RING_OFF`; not reverted |
| L-2 One caller can spend the whole hour | Fixed: 8 rings per caller an hour, 12 rings per device an hour | Not reverted |
| L-3 Daily granted budget in memory, charged early | Fixed: rolling day, saved, charged on start | Not reverted |
| L-4 Withdrawals to contacts that never had it | Fixed. A withdrawal is now sent once only (N-2) | Not reverted |
| L-5 Hint used beside a shared mailbox | Fixed | Yes |
| L-6 Allowlist names may resolve anywhere | Fixed | Not reverted |
| L-7 A phone can sleep when nothing can wake it | **Not fixed** (documented only). The owner chose to add a mailbox answer; that work is on `claude/fix-ha-thr4b` after this check | n/a |
| L-8 Revocation not quite "at once" | Fixed. After a failed save the new key is used in memory but not handed out; the phone keeps asking, so this heals at its next session | No test for the failed save |
| L-9 Mutation tests | Fixed (coverage added) | n/a |
| L-10 Hints asked once only | Fixed | Kotlin test; not reverted |
| Nits | All fixed as listed. The ring-switch redraw was not checked on a device | n/a |

### The three things asked about

- **RING_TRADE and HINT_TRADE.** HINT_TRADE now tells the truth: the key
  also rings, the mailbox stops taking it after 14 days, and blocking or
  removing ends it once the phone reaches the mailbox (but see N-1).
  RING_TRADE is true about the caps and about turning it off. Its new
  sentence about who can ask for a ring is too narrow in the default mode
  (N-4).
- **Removing or blocking ends the grant key.** Yes, at once if the phone
  is connected to its mailbox, else at their next session. The block,
  remove, unapprove and remote-unapprove paths all reach
  `forget_grants`. A rotation on request drops the older key too, and the
  deposits still arriving under it. The gaps are N-1 and N-3.
- **Only the chosen mailbox can wake the phone.** Yes, once the new
  endpoint is in place. Rust gives the endpoint only to chosen mailboxes.
  The app registers a new endpoint whenever the choice leaves out someone
  who may hold the old one. Contacts of the mailbox (and hint holders) can
  still ask *the mailbox* to ring the phone; the mailbox is still the one
  that wakes it.

## New findings

### N-1. An age renewal can end a pending rotation, and the old key then lives up to 7 more days

Low. `crates/threnody-net/src/grant.rs:930` (`on_grant`) with
`grant.rs:601` (`on_grant_ask`) and `grant.rs:648` (`grants_upkeep`).

The phone ends a pending rotation when the mailbox answers with any key
other than the stale one. But the mailbox also sends a new key on its own
when the current key is 7 days old (`grants_upkeep`, every 15 s). A
renewal keeps the old key working as `prev` until it is 14 days old.

Failure scenario: L's key K1 is nearly 7 days old. L blocks C, who holds
K1, and sends the rotate ask. Before M handles the ask, M's upkeep renews
K1 to K2 and sends it. L sees K2, which is not K1, and records the
rotation as done. The session then drops before M handles the ask (the
M-5 case). At the next session L asks without `rotate`. M keeps K1 as
`prev`, so C can deposit and ring with K1 for up to 7 more days. A
scratch test confirmed this: after the renewal, `rotate_at` is empty and
`grant_keys` still returns K1.

Fix: let the mailbox say which kind of answer it is. For example, add a
key to the `Grant` answer meaning "this replaced the old key on request".
Old mailboxes leave it out, so the phone can keep today's rule for them.
Or, simpler: when the phone gets a new key while a rotation is pending,
end the wait only if the answer came after the phone's ask was sent in
the same session, and otherwise ask with `rotate` once more. An extra
rotation costs only a new hint.

### N-2. A withdrawal is now sent once, and is lost if the session drops

Low. `crates/threnody-net/src/push.rs:953` (`push_message_for`) and
`grant.rs:891` (`hint_message_for`).

To fix L-4, the phone now removes a contact from `given` (push) or `told`
(hints) when the withdrawal is put in the session's send queue
(`node.rs:2824`). If the session ends before the message goes out, the
contact is never told again.

Failure scenario: a desktop or CLI node calls `set_push_recipients` to
leave contact C out. C connects briefly and the session drops during
setup. C keeps the endpoint until it expires (30 days) and can still wake
the device. On Android this does no harm, because narrowing the choice
or turning push off ends the old endpoint. For hints it does no harm
either, because the key is rotated. Before the fix, the withdrawal was
sent again at every session.

Fix: remove the contact from the set only once the contact has received
the message (for example, when the ratchet acknowledges it). Or keep it
for a few sessions. Or say in Appendix R that a device that does not
renew its endpoint can't count on the withdrawal.

### N-3. Hints handed out before `told` existed don't trigger a rotation on block

Low. `crates/threnody-net/src/grant.rs:373` (`GrantState::decode`, key 9).

Grant state saved before this fix has no key 9, so `told` loads empty. A
contact that got a hint before the upgrade and has not connected since is
not in `told`. Blocking it then rotates nothing. This affects only
devices already running `work/ha-thr4b` builds.

Failure scenario: a phone running the earlier build gave C a hint. After
the upgrade, C stays offline, and the person blocks C. No rotation is
asked, and C's key keeps working until it runs out. On a mailbox that
also upgraded this is at most 14 days, since old keys load with no age
and count as run out.

Fix: when key 9 is missing and hints were on (a mailbox and an audience
other than Nobody), set a flag like push's `given_unknown`: forgetting
any contact the audience covered then rotates the key.

### N-4. RING_TRADE names one mailbox, but in the default mode every contact is one

Low (user-facing text). `apps/android/app/src/main/java/org/threnody/app/Push.kt:77`.

The new sentence says: "Any contact of that mailbox can ask it to wake
this phone for a call, not only your own contacts." In the default mode
(no mailbox chosen), every mutually approved contact holds the wake-up
address and answers op 6 rings. So any contact of *any of your contacts*
can ask for a ring, and so can anyone holding one of their deposit keys
(over a circuit). The text reads as if only one mailbox's contacts can.

The caps sentence is also exact only for holders that keep the rules, and
the hourly window is fixed, not rolling. So up to twice the cap can land
close together across the edge of a window. Appendix R says the first
part; the app text does not.

Fix: "Anyone who is a contact of a device that holds this phone's wake-up
address can ask it to wake this phone for a call: only your mailbox's
contacts if you chose one, otherwise your contacts' contacts." Add "if
they keep the rules" to the caps, or move the window to a rolling hour.

### N-5. The narrowing toast can claim a new address that wasn't registered

Nit. `apps/android/app/src/main/java/org/threnody/app/MainActivity.kt:1740`.

`renewed` checks `Push.enabled` and `WakeSetup.narrows`, but not that an
endpoint existed. `Push.setMailboxes` renews only when `URL` is set. With
push on but no endpoint yet (still registering, or after `onGone`), the
toast says "It gets a new wake-up address, and the old one stops working"
although nothing was renewed. No contact held an old one, so nothing is
exposed; the text is just wrong. Also, no test covers the `renew` call
itself (see M-3 above).

Fix: have `Push.setMailboxes` return whether it renewed, and build the
toast from that. Move the decision "narrows, enabled and has an endpoint"
into `WakeSetup` so a unit test covers it.

### N-6. HINT_TRADE says "share no mailbox", but the code says "no shared mailbox is live"

Nit. `Push.kt:84` and `crates/threnody-net/src/mailbox.rs:848-862`.

After L-5, a contact uses the hint when no shared mailbox is live (or none
can be reached through a circuit when only a circuit will do). A contact
that shares a mailbox which is offline right now still uses the hint. The
text says the hint is used only when they "share no mailbox with you".

Fix: "when they can't reach you or any mailbox you share".
