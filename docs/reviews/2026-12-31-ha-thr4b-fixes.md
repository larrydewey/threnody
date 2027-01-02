# Fixes: work/ha-thr4b review

Date: 2026-12-31. Branch `claude/fix-ha-thr4b`, from `work/ha-thr4b`
(`dd66c4e`). The review is `docs/reviews/2026-12-31-ha-thr4b-review.md`
on branch `claude/review-ha-thr4b`.

Each finding was checked against the code first. Every fix has a test,
except where the fix is only to a document. Each test was run against the
old code and failed there, and passes now:

- The tests in `crates/threnody-net/tests/grants.rs` use only the public
  API. They were run with the old `src/` and the new tests: all three new
  ones failed.
- The unit tests need the new code to build. For each, the one fix it
  covers was reverted in place and the test run again: all twelve failed.
- The Kotlin tests check texts and decisions that did not exist or said
  something else before.

No test or mutation test was weakened or deleted. One test was changed:
`rings_skip_jitter_and_gap_but_count_in_the_cap` (`push.rs`) asserted that
20 rings fit in an hour. Rings now take at most 12 (L-2), so it now asserts
that, then that messages still get the other 8, and that a full hour of
messages leaves no room for rings. It checks more than before. The literal
`Given { .. }` in `state_round_trips_and_drops_expired_hints` gained the two
new fields.

Upstream defaults are unchanged: always-on, with rings and hints off until
the person chooses at setup.

## High

### H-1. Removing or blocking a contact who holds a hint does not end its grant key

- **Verdict:** confirmed. `forget_grants` dropped only local tables.
- **Fix:** the phone now keeps who it sent a hint to (`told`, saved).
  `forget_grants` (used on block, removal and loss of mutual approval)
  checks whether the contact was sent a hint. If so it asks the mailbox
  for a new key (at once if connected, else at the next session), marks hints
  withdrawn, and stops handing out the old key. The contacts still
  chosen get the new hint. `grant.rs`.
- **Tests:** `blocking_a_hint_holder_ends_the_key_it_holds`
  (`tests/grants.rs`): C, offline, keeps its hint while L blocks it; C's
  deposit with the old key is then declined at the mailbox (it was held
  before). `forgetting_a_hint_holder_ends_its_key` (`grant.rs`): the
  ask, the stale key and the new hint for the others; a contact that never
  had a hint changes nothing.

## Medium

### M-1. Any contact of a mailbox can ask, as often as it likes, whether another contact is online

- **Verdict:** confirmed. `ring_now` returned `Connected` before any
  budget, at no cost. `NoEndpoint` and `Declined` also differed.
- **Fix:** `ring_now` charges the caller's budget and the device's ring
  budget first, whether or not the device is connected. A connected device
  is not woken, but the answer is `Rang`, as for a sleeping one. No
  endpoint, rings off and not a contact all answer `Declined`. `Connected`
  and `NoEndpoint` stay in the enum so answers from older mailboxes still
  decode. The mailbox can't tell whether the caller is the callee's
  contact (over a session, or a circuit tagged with its deposit key), so
  that is now stated, not hidden: Appendix R's text and table say any
  contact of the mailbox may ring a device that allows rings, and learns
  whether it allows them (rang or budget, against declined), never whether
  it is online. The Android ring text says so too.
- **Tests:** `a_ring_does_not_say_whether_the_phone_is_online`
  (`tests/grants.rs`): while L is connected to M, A's ring gets `Rang`,
  then at once `Budget`, and no wake-up is sent. Before: `Connected`
  twice. `every_refusal_looks_alike` (`push.rs`): no endpoint, rings off
  and a stranger all give `Declined`.

### M-2. Over a circuit, "never says connected" can be got around once the budget is spent

- **Verdict:** confirmed. Same cause as M-1.
- **Fix:** the M-1 fix in `ring_now`, which both paths use. A connected
  device now costs the same and gets the same answer once the budget is
  spent (`Budget`). The circuit path also folds `NoEndpoint` into
  `Declined`, as a guard.
- **Test:** `a_ring_does_not_say_whether_the_phone_is_online` covers
  `ring_now`, which the circuit path calls. Appendix I's `RANG` row says
  which statuses are sent.

### M-3. Choosing a mailbox under "Who can wake this phone" does not stop other contacts waking the phone

- **Verdict:** confirmed. Only connected contacts heard the withdrawal,
  and the endpoint was not renewed.
- **Fix:** when the choice narrows (`WakeSetup.narrows`: from every
  contact to chosen mailboxes, or a chosen mailbox dropped), and push is
  on, `Push.setMailboxes` registers a new endpoint with the distributor,
  which drops the old one. The new one goes only to the chosen mailboxes.
  The toast now comes from `WakeSetup.mailboxesSaved`: it says a new
  wake-up address is set up, and while push is off it says the choice
  takes effect once push is on. Rust's `set_push_recipients` doc,
  Appendix R (*Only to chosen mailboxes*, *Rotation*, *Android*) and
  `relay-node.md` step 4 say the same, and that a device that doesn't
  renew must not claim contacts left out can't wake it.
- **Tests:** `aNarrowerChoiceRenewsTheAddress` and
  `theWakeChoiceToastTellsTheTruth` (`WakeSetupTest.kt`).

### M-4. RING_TRADE says "at most 20 times an hour", which is false in the default mode

- **Verdict:** confirmed. The cap is kept by each holder of the endpoint.
- **Fix:** the text now says each contact that holds the wake-up address
  (only your mailbox, if you chose one) wakes it for calls at most 12
  times an hour, and at most 20 times an hour for everything. That keeps
  the promise true in both modes. `relay-node.md` step 5 says who keeps
  the count.
- **Test:** `theRingTextSaysWhoKeepsTheCap` (`WakeSetupTest.kt`).

### M-5. A pending key rotation can be lost

- **Verdict:** confirmed. `on_grant` cleared `rotate_at` on any answer.
- **Fix:** when a rotation is asked, the phone saves the key it is to end
  (`stale`), and stops handing out hints. An answer still carrying that
  key, or no hint at all, leaves the rotation pending and is not used.
  Only an answer with a different key ends it. The review suggested the
  epoch; the key is used instead, because a mailbox that lost its state
  would restart epochs at 0, and a new random key always differs.
- **Test:** `an_answer_crossing_a_rotation_does_not_end_it` (`grant.rs`):
  the old key again, then no hint, keep it pending (and survive a
  restart); a new key ends it.

### M-6. The 14-day hint lifetime is enforced only by the hint's holder

- **Verdict:** confirmed. `Given` had no age.
- **Fix:** the mailbox now keeps when it made each key (`since_ms`). A key
  works at the mailbox for 14 days from then, whatever its holders do, and
  the hint's `expires_ms` is that moment. Once a key is 7 days old, the
  mailbox makes a new one at the recipient's next ask, or at once if it is
  connected (checked every 15 s with the push upkeep). The old key still
  works until its own 14 days are up, so hints already handed out run
  their course; a key replaced on request ends at once, as before. Keys
  saved before this have no age and count as run out, so they are
  replaced at the next ask. The tag check tries both keys, always. Appendix
  H and `design/mailbox-introductions.md` say this.
- **Tests:** `a_grant_key_runs_out_at_the_mailbox` (`onion.rs`): after
  half its life a new key comes and the old one still works; past its
  life each key is declined. `grant_keys_run_out` and
  `the_new_state_round_trips` (`grant.rs`).

### M-7. HINT_TRADE says the key "works only for messages to you", but it also rings

- **Verdict:** confirmed.
- **Fix:** the text now says the key works for messages and, if calls may
  wake this phone, to wake it for a call. It also says the mailbox stops
  taking it after 14 days at most (M-6), and that blocking or removing
  someone ends every hint, as soon as the phone next reaches the mailbox
  (H-1). Appendix H says hint holders can ring.
- **Test:** `theHintTextSaysTheKeyAlsoRingsAndRunsOut`
  (`WakeSetupTest.kt`).

## Low

### L-1. Turning rings off reaches only the holders connected now

- **Verdict:** confirmed (and inherent: a ring looks like any wake-up).
- **Fix:** texts. `RING_TRADE` says turning it off reaches each holder
  when it next connects. Turning the switch off shows `WakeSetup.RING_OFF`.
  Appendix R (*Turning rings off*) and `set_push_ring`'s doc say a holder
  that ignores it can still wake the device, and only a new endpoint ends
  that.
- **Test:** `theRingTextSaysWhoKeepsTheCap` checks both texts.

### L-2. One caller can spend the device's whole wake-up budget

- **Verdict:** confirmed.
- **Fix:** a caller may ring a device at most 8 times an hour
  (`RINGS_PER_CALLER_HOUR`), besides 6 in 10 minutes; and rings together
  take at most 12 of the 20 hourly wake-ups (`MAX_RINGS_PER_HOUR`), so
  messages keep 8. Appendix R now says the budgets are in memory, that
  callers over circuits share one budget per kind (so one can use it up
  for the others), and that the battery bound holds only for senders that
  keep the rules.
- **Tests:** `one_caller_cannot_spend_the_whole_hour` (`push.rs`): eight
  rings spread over the hour stop a ninth, though ten minutes would allow
  it; another caller still may. `rings_skip_jitter_and_gap_but_count_in_the_cap`
  (strengthened, see above).

### L-3. The daily cap for granted deposits is kept in memory and charged too early

- **Verdict:** confirmed.
- **Fix:** the budget is now the start times of the last 24 hours (a
  rolling day, not a window that resets), saved with the grant state. It
  is checked with the other conditions and charged only when the deposit
  starts. `onion.rs`, `grant.rs`. Appendix H updated.
- **Test:** `only_started_granted_deposits_count` (`onion.rs`): a second
  deposit on a busy hop is declined and costs nothing; the count survives
  a save and load.

### L-4. Contacts who never had a hint or the endpoint still get a withdrawal at every session

- **Verdict:** confirmed for both.
- **Fix:** hints: the withdrawal goes only to contacts in `told`, once.
  Push: the node keeps who it gave the endpoint to (`given`, saved), and
  sends `PushReg(None)` only to them, once. A push state saved before this
  with an endpoint withdrawn doesn't say who had it, so then every contact
  left out still hears (`given_unknown`), as before. Appendix H, Appendix R
  and Appendix C's `PushReg` note say so.
- **Tests:** `only_those_told_hear_a_withdrawal` (`grant.rs`),
  `a_withdrawal_goes_only_to_those_that_had_it` and
  `who_had_our_endpoint_is_kept` (`push.rs`).

### L-5. HINT_TRADE's "share no mailbox with you" is not what the code does

- **Verdict:** confirmed.
- **Fix:** the code now matches the text: a contact uses the hint only when
  no shared mailbox can take the message (none is live, or, when only a
  circuit will do, none is reached through one). `mailbox.rs`. Appendix H
  and `relay-node.md` updated.
- **Test:** `the_hint_is_used_only_when_no_shared_mailbox_takes_it`
  (`tests/grants.rs`): with a shared mailbox X live, only X is asked and
  the hinted mailbox holds nothing. Before: both were asked.

### L-6. A hostname in the allowlist may resolve anywhere

- **Verdict:** confirmed.
- **Fix:** a plain `http://` entry must be a loopback IP or exactly
  `localhost` (`*.localhost` is refused), and the mailbox then connects
  only to loopback addresses. For an `https://` entry's name, it connects
  to any address but link-local, unspecified or multicast ones (IPv4 in
  IPv6 included). Limiting `https://` names to private ranges was not
  done: a household may run its push server at a public address.
  `relay-node.md` and Appendix R recommend IP literals.
- **Tests:** `allowlist_entries_are_checked` (`threnody-core`, two new
  refused entries), `the_admitted_host_is_never_reached_at_a_link_local_address`
  (`push.rs`).

### L-7. A household phone can sleep when nothing can wake it

- **Verdict:** confirmed.
- **Fix:** documented, with a recommendation for the owner. A real fix
  needs a new message (the mailbox confirming or refusing an endpoint),
  which changes the wire. `relay-node.md` step 4 now tells the operator
  how to check each phone in the mailbox's log. Appendix R's *Not yet
  done* describes the fix and recommends it.
- **Test:** none; documents only.
- **Owner decision:** add a mailbox answer to `Push` (taken or refused)
  and show "not confirmed yet" in the app until it comes. Recommended.

### L-8. Revocation is not quite "at once"

- **Verdict:** confirmed on all three points.
- **Fix:** the module doc now says "at once if M is connected, else at its
  next session". A rotation on request now declines granted deposits
  under the old key still arriving (`drop_granted_deposits`). The mailbox
  saves a new key before handing it out; if the save fails, it says so in
  a note and doesn't answer, so the recipient asks again and a restart
  can't bring the old key back. Appendix H updated.
- **Test:** `a_rotation_drops_granted_deposits_under_way` (`onion.rs`).
  The failed-save path has no test: it needs a disk that refuses writes.

### L-9. Mutation tests cover only the hint parser

- **Verdict:** confirmed (coverage, not a bug).
- **Fix:** `grant_and_ring_messages_survive_mutated_input` (`mailbox.rs`)
  mutates ops 5 to 8, the `RING` and `RANG` cell bodies, and a stored
  mailbox with granted places (key 2): no panic, and whatever decodes
  encodes and decodes the same. The cell bodies are now parsed by
  `ring_body` and `rang_body` in `onion.rs`, so the test runs the real
  parsers.
- **Test:** the test above. It found nothing. "Fails before" does not
  apply: it adds coverage.

### L-10. The household setup asks about hints only once

- **Verdict:** confirmed.
- **Fix:** the app records which mailbox the hint question was answered
  for, and asks again when the phone is woken through another one
  (`WakeSetup.hintsAskedFor`). An answer from before this counts for the
  mailbox hints already name.
- **Test:** `hintsAreAskedAgainForAnotherMailbox` (`WakeSetupTest.kt`).

## Nits

| Nit | Verdict | Fix | Test |
|---|---|---|---|
| `mailbox.rs` comment: "oldest wishes are forgotten" | confirmed | The comment says the whole set is cleared. | none (comment) |
| `push.rs:282`: own endpoint loaded with `loopback = true` | confirmed | Uses `s.loopback`, false outside tests. | `our_loopback_endpoint_is_not_restored_outside_tests` |
| `admits` takes `%25` and `;` | confirmed | Both refused under a path prefix. | `the_allowlist_admits_its_own_service_and_nothing_else` (three new refused URLs) |
| Appendix R: *Who can wake this phone* "shown while push is on" | confirmed | It says the row is always shown, and why. | none (document) |
| The ring switch stays drawn off after "Turn on" | plausible (the page also redraws when it gets focus back; not checked on a device) | `askRing` redraws the page after turning rings on. | none (UI; no device here) |
| "Only the chosen mailboxes…" toast while push is off | confirmed | `WakeSetup.mailboxesSaved` says it takes effect once push is on. | `theWakeChoiceToastTellsTheTruth` |
| UnifiedPush row says "no permanent notification" while refused | confirmed | Says it is on but stays connected, with its notification, until an address is in use. | none (UI text bound to `Push.active`) |
| `call-wakeups.md`: op 6 without `4: ref`, 20 s | confirmed | `{ 0: 6, 1: id_L, 4: ref }`, 25 s (`RING_AGAIN`), and the statuses as built. | none (document) |
| `mailbox-introductions.md`: full places; ring tag label | confirmed | Half the places; rings use the ring label; the second key. | none (document) |
| `grant.rs`: epoch `wrapping_add` | confirmed, harmless | `saturating_add`; Appendix H says it stops at its largest value. | none |

Also fixed while here: Appendix C's `PushReg` lacked key 6 (`ring`).

## Checks

Run in a Linux container, with the CI's system packages and clang 21
installed, as `scripts/pre-push` and `.github/workflows/ci.yml` define
them, with `THRENODY_SKIP_ANDROID=1` (no Android NDK here):

- `cargo fmt --all --check`: clean.
- `cargo clippy --workspace --all-targets --all-features --locked`, the
  default-features clippy of `threnody-cli` and `threnody-ffi`, and
  `threnody-desktop` without calls: no warnings (`-D warnings`).
- `cargo test --workspace --all-features --locked --no-fail-fast`: all
  pass except the 11 tests in `threnody-net/tests/wireguard.rs`. They fail
  at `free_udp_port` binding `[::]:0` ("Address family not supported by
  protocol"): the container has no IPv6. The failure comes before any code
  under test runs, so it is the container, not this branch; such
  containers are known to fail these tests on `master` too (not re-run
  on `master` here). `pre-push` stops there, so the remaining
  steps were run by hand:
- `cargo test -p threnody-ffi --locked --no-fail-fast`: pass.
- `crates/threnody-ffi/bindings.sh` (Python bindings test): pass.
- `cargo build -p threnody-cli -p threnody-ffi --locked` and
  `cargo build -p threnody-cli --no-default-features --locked`: build.
- `cargo audit`: no vulnerabilities; 11 allowed warnings (unmaintained or
  yanked crates), unchanged by this branch (`Cargo.lock` is untouched).
- Kotlin unit tests: Gradle could not fetch its dependencies (Maven
  Central answered 429, too many requests). So `WakeSetupTest` was run
  outside Gradle instead: the `WakeSetup` object and the `Push` texts,
  copied unchanged by a script, compiled with the Kotlin compiler Gradle
  ships, under JUnit 4.13.2. All 11 tests pass; with the old `Push` texts
  the two text tests fail. `MainActivity.kt` and the rest of the app were
  not compiled here; CI's Android job builds them.

## Follow-up: L-7, the mailbox's answer

The owner chose the fix L-7 recommended. A holder of a push endpoint now
answers each registration: taken or refused (Appendix R, *The holder's
answer*).

- **Wire.** A new `Hello` bit, 33554432 (`FEATURE_PUSH_ANSWER`). The
  answer travels in `AppMessage::Push` as `PushAnswer = { 7: status,
  8: endpoint id }`. Keys 7 and 8 never appear in a `PushReg`. An older
  device would read the answer as an empty `PushReg` (a withdrawal of the
  holder's own endpoint), so a holder answers only devices with the bit.
  Older holders never answer. Appendices C, I and R and `relay-node.md`
  say this.
- **Which endpoint.** The id is the first 16 bytes of
  `KDF("threnody v1 2026-12-31 push endpoint id", url)`. A device keeps an
  answer only for its current endpoint, and only from a holder it gives
  the endpoint to. A new endpoint starts with no answers.
- **Allowlist changes.** When the operator's allowlist drops an endpoint,
  the holder sends `refused` at once to each such device connected then.
- **Android.** *Who can wake this phone* shows *Not confirmed yet* until
  an answer comes, then whether wake-ups will work. If every chosen
  mailbox refused, nothing can wake the phone, so the app stays
  connected. A mailbox that never answers (an older version) doesn't keep
  the app awake. Upstream defaults are unchanged.
- **Tests.** `answers_round_trip_and_are_told_apart_from_registrations`
  (`threnody-core`), the push mutation test (answers added),
  `answers_count_only_for_the_endpoint_we_have_now` (`push.rs`),
  `the_mailbox_says_whether_it_took_the_endpoint` and
  `a_device_without_the_bit_gets_no_answer` (`tests/push.rs`), and three
  Kotlin tests in `WakeSetupTest`.

## Round 2

Date: 2026-12-31. Fixes for the new findings in the verification
(`docs/reviews/2026-12-31-ha-thr4b-fixes-verify.md`, on
`claude/verify-ha-thr4b-fixes`), and for what it marked partly fixed.
Each finding was first confirmed against the code. Each test below was
run with the fix undone in place: it fails then, and passes with the fix.

### N-1. An age renewal could end a pending rotation

- **Verdict:** confirmed. `on_grant` ended the wait on any key other than
  the stale one. `grants_upkeep` sends a renewed key on its own, and a
  renewal keeps the old key working as `prev`.
- **Fix:** the mailbox now says, in its `Grant` answer, whether a key it
  gave before still works (key 5, `older`: true after a renewal for age,
  false when the new key is the only one). The phone ends the wait only
  on a new key with `older` false. On a new key with `older` true it
  keeps waiting and hands nothing out; if the session ends first, it asks
  again at the next one. An answer without key 5 (a mailbox built before
  it) is taken as before. Hints ship with key 5, so only pre-release
  builds lack it. Old phones skip the unknown key. Appendix H says this.
- **Tests:** `an_age_renewal_does_not_end_a_rotation` (fails when the
  phone ignores `older`) and
  `the_mailbox_says_whether_an_older_key_still_works` (`grant.rs`). The
  round-trip and mutation tests in `mailbox.rs` now include answers with
  key 5.

### N-2. A withdrawal was sent once, and lost if the session dropped

- **Verdict:** confirmed for both push and hints. At a session's start
  the withdrawal went into the queue untracked, and the contact left the
  list at once.
- **Fix:** a withdrawal (an empty `PushReg`, or `{ 0: 8 }`) now travels
  as `Tracked`, wherever it is sent. The delivery state keeps it and
  sends it again at each session until the contact acknowledges it, as
  for a text. The contact still leaves the list when it is first sent,
  so it isn't queued twice. A contact without acknowledgements (`Hello`
  bit 1) gets it once, plain, as before. Registrations and hints are not
  tracked: they go again at every session anyway. Appendices C, H and R
  say this.
- **Tests:** `a_withdrawal_goes_again_until_acknowledged` (`push.rs`) and
  `a_hint_withdrawal_goes_again_until_acknowledged` (`grant.rs`). Both
  fail when withdrawals are not tracked.
- **Not covered by a test:** the sends to contacts connected at the
  moment of the change (`set_push_target`, `set_push_recipients`,
  `set_push_ring`). They go through the same check (`send_push`), which
  needs a live session to test. Hint withdrawals sent that way already
  went through `Node::send`, which tracks every mailbox message.

### N-3. Hints given before `told` was kept didn't rotate on block

- **Verdict:** confirmed. State without key 9 loaded an empty `told`.
- **Fix:** such state, with a mailbox and an audience other than
  Nobody, sets `told_unknown` (saved as key 12). While it is set,
  forgetting any contact that the audience covers asks for a new key.
  Any replacement on request clears it, since every old hint ends then.
  Only pre-release builds saved state like this.
- **Test:** `hints_from_before_told_was_kept_still_end_on_block`
  (`grant.rs`).

### N-4. RING_TRADE named one mailbox; the hourly window was fixed

- **Verdict:** confirmed. In the default mode every mutually approved
  contact holds the endpoint and rings for its own contacts (`on_ring`),
  and over a circuit for anyone with its deposit key
  (`onion_ring_asked`). The wake-up caps used a fixed window, so up to
  twice a cap could land close together across its edge.
- **Fix:** the caps now count over a rolling hour (`Pace` keeps the times
  of the last hour's wake-ups, at most 20). `RING_TRADE` now says who can
  ask in both modes: with a chosen mailbox, its contacts; without, the
  contacts of any of your contacts; and contacts you gave a hint, through
  that mailbox. It says the caps hold "if it keeps the rules" and are
  "counted over any hour". Appendices Q and R and `relay-node.md` say the
  same.
- **Tests:** `the_hourly_caps_hold_over_any_hour` (`push.rs`; fails with
  the fixed window) and `theRingTextSaysWhoCanAskInBothModes`
  (`WakeSetupTest.kt`; fails with the old text). The existing text test
  `theRingTextSaysWhoKeepsTheCap` is unchanged and still passes.

### N-5. The narrowing toast could claim a new address that wasn't registered

- **Verdict:** confirmed. The toast checked `Push.enabled` and
  `narrows`, not that an endpoint existed; `setMailboxes` renewed only
  with one.
- **Fix:** the decision is now `WakeSetup.renews(before, after, pushOn,
  hasAddress)`. `Push.setMailboxes` uses it, returns whether it renewed,
  and the toast is built from that. This also answers the verification's
  note on M-3: the rule for calling `renew` now has a unit test.
- **Test:** `aNewAddressOnlyWhenOneIsInUse` (`WakeSetupTest.kt`; fails
  when `renews` ignores `hasAddress`). The `renew` call itself
  (`UnifiedPush.unregister` and `register`) still needs a device.

### N-6. HINT_TRADE said "share no mailbox"

- **Verdict:** confirmed. `Node::deposit` (`mailbox.rs`) uses the hint whenever no
  shared mailbox can take the message: none is live, or none is reached
  through a circuit when only a circuit will do.
- **Fix:** "when they can't reach you or any mailbox they share with
  you". The same words in the `set_mailbox_hints` docs (library and FFI)
  and in `relay-node.md`.
- **Test:** `theHintTextSaysWhenTheHintIsUsed` (`WakeSetupTest.kt`).

### Partly fixed in the verification

- **M-1** (any contact of a holder can ring): this is how rings work, not
  a bug to restrict. It is now stated exactly, in both modes (N-4).
- **M-3** (no test covered `renew`): the decision now has one (N-5).
- **M-5** (a pending rotation can be lost): the rest is N-1, now fixed.
- **L-7** (the mailbox's answer): done in the follow-up above. Its tests
  still pass (`the_mailbox_says_whether_it_took_the_endpoint`,
  `a_device_without_the_bit_gets_no_answer`,
  `answers_count_only_for_the_endpoint_we_have_now`, and the Kotlin
  confirmation tests).
- **L-8** (no test for a failed save): still none. It needs a disk that
  refuses writes.

No test or mutation test was weakened or removed. Three existing tests
gained a third argument for `on_grant` (`None`, the old behaviour they
test). Upstream defaults are unchanged: always-on, rings and hints chosen
at setup. Appendix I needed no change (the `RING` cell is unchanged).

### A new advisory: zbus

`cargo audit` found RUSTSEC-2026-0752 (zbus, a deadlock can stop a D-Bus
service answering), published on 2026-12-31. It affects `master` too
(zbus 5.19.0). `Cargo.lock` now takes zbus and zbus_macros 5.19.3, the
fixed release, as the last round did for the earlier zbus advisories.
Only `threnody-cli` and `threnody-desktop` use it; their tests and
clippy pass with it.

### Round 2 checks

Run in a Linux container with the CI's system packages and clang 21, as
`scripts/pre-push` and `.github/workflows/ci.yml` define them, with
`THRENODY_SKIP_ANDROID=1` (no Android SDK or NDK here):

- `cargo fmt --all --check`: clean.
- `cargo clippy --workspace --all-targets --all-features --locked`, the
  default-features clippy of `threnody-cli` and `threnody-ffi`,
  `threnody-desktop` without calls, and CI's `threnody-ffi` and
  `threnody-desktop` without default features: no warnings
  (`-D warnings`). Run again after the zbus update.
- `cargo test --workspace --all-features --locked --no-fail-fast`: all
  pass except the 11 tests in `threnody-net/tests/wireguard.rs`, which
  fail binding `[::]:0` ("Address family not supported by protocol"):
  the container has no IPv6, as on `master`. After the zbus update,
  `threnody-cli` and `threnody-desktop` were tested again: pass.
- `cargo test -p threnody-ffi --locked --no-fail-fast`: pass.
- `crates/threnody-ffi/bindings.sh`: pass.
- `cargo build -p threnody-cli -p threnody-ffi --locked` and
  `cargo build -p threnody-cli --no-default-features --locked`: build.
- `cargo audit`: no vulnerabilities after the zbus update; 11 allowed
  warnings (unmaintained or yanked crates), as before.
- Kotlin unit tests: no Android SDK here, so Gradle can't run them. As
  in the verification, `WakeSetupTest` was run outside Gradle: the
  `WakeSetup` object and the `Push` text constants, copied unchanged by a
  script, compiled with the Kotlin compiler Gradle ships, under JUnit
  4.13.2. All 17 tests pass. `MainActivity.kt` and `Push.setMailboxes`
  were not compiled here; CI's Android job builds them.

## Round 3

This round fixes the new items in the second verification,
`docs/reviews/2027-01-02-ha-thr4b-fixes-verify2.md` (on
`claude/verify-ha-thr4b-fixes-2`): N3-1 to N3-6. That verification found
every earlier finding fixed. Each fix below has a test that fails with
the fix undone and passes with it. The "Revert check" line says what was
undone and what failed.

### N3-1. A stale withdrawal could land after a newer registration

- **Verdict:** confirmed. A tracked withdrawal stayed queued until
  acknowledged. Nothing removed it when the contact was given the
  endpoint (or a hint) again, and the session loop does not keep resends
  strictly ahead of setup messages.
- **Fix:** two parts, so order no longer matters.
  1. When `push_message_for` returns a registration for a contact, it
     drops any push withdrawal still waiting for that contact
     (`Delivery::drop_withdrawals`). `hint_message_for` does the same for
     hint withdrawals when it returns a hint. Both the session setup and
     the live path go through these two functions.
  2. `ready` (in `node.rs`) drops a tracked withdrawal that the delivery
     queue no longer holds (`Delivery::holds`). So a copy already put in
     this session's outbox does not go either.
- **Tests:** `a_newer_registration_cancels_a_waiting_withdrawal`
  (`push.rs`), `a_newer_hint_cancels_a_waiting_withdrawal` (`grant.rs`),
  `a_replaced_withdrawal_does_not_go` (`node.rs`).
- **Revert check:** without the drop in `push_message_for`, the first
  fails. Without the drop in `hint_message_for`, the second fails.
  Without the check in `ready`, the third fails.

### N3-2. A withdrawal could be pushed out of the delivery queue

- **Verdict:** confirmed. Withdrawals shared the 256 places of texts and
  the 32 MiB cap, and the contact had already left `given` or `told`.
- **Fix:** `Delivery::track` never drops a withdrawal, by count or by
  bytes. To keep this bounded, a newer withdrawal replaces an equal
  older one for the same peer. So at most one push withdrawal and one
  hint withdrawal wait per peer (both are a few bytes). Texts are still
  dropped oldest first, as before.
- **Test:** `a_withdrawal_is_never_pushed_out` (`delivery.rs`).
- **Revert check:** the test fails if the count cap may drop a
  withdrawal, if the byte cap may drop one, or if a newer copy does not
  replace the older one.

### N3-3. The holder check on receipt had no test of its own

- **Fix:** `answers_count_only_for_the_endpoint_we_have_now` now also
  asserts that `node.push().answers` holds nothing for the left-out
  contact after its answer.
- **Revert check:** removing only the `gets` check in `on_push_answer`
  now fails that test.

### N3-4. RING_TRADE: the count restarts, and "that mailbox"

- **Fix:** the text now says "only the mailboxes you chose hold the
  address", "Any contact of a chosen mailbox can ask it", "(only the
  mailboxes you chose, if you chose any)", and "counted over any hour
  while it keeps running (a restart starts its count again)".
  `relay-node.md` says the same about the mailbox's count. Appendix R
  already said it (*The budget*).
- **Tests:** new `theRingTextSaysTheCountStartsAgainOnRestart`. Three
  assertions in `theRingTextSaysWhoKeepsTheCap` and
  `theRingTextSaysWhoCanAskInBothModes` named the old wording, which was
  the bug. Each now asserts the new wording, and a new `assertFalse`
  checks that the old wording is gone. No assertion was dropped.
- **Revert check:** with the old `RING_TRADE`, those three tests fail.

### N3-5. The narrowing toast said "the old one stops working" when unregistering failed

- **Verdict:** confirmed. `renew` only logged a failure.
- **Fix:** `renew` returns false if `UnifiedPush.unregister` or
  `register` throws. `setMailboxes` reports `renewed` only when it worked,
  and a new `renewFailed` when it was needed and failed. The toast for
  that case says: the chosen mailboxes get the address now, a new one
  couldn't be made, so the old one may still work; contacts left out are
  told to forget it (those away when they next connect), and one that
  keeps the rules stops using it within 30 days at most. It no longer
  says that only the chosen mailboxes can wake the phone. Appendix R and
  `relay-node.md` say the app reports this.
- **Test:** `theToastSaysWhenTheOldAddressMayStillWork`
  (`WakeSetupTest.kt`).
- **Revert check:** against the old `WakeSetup.kt` the test does not
  compile (no way to report the failure). The `renew` calls themselves
  still need a device to run.

### N3-6. `is_withdrawal` read a holder's answer as a withdrawal

- **Fix:** `is_withdrawal` returns false when `PushAnswer::decode` gives
  an answer.
- **Test:** `an_answer_is_not_a_withdrawal` (`grant.rs`). It also checks
  that an answer still decodes as an empty `PushReg`, so the test stays
  meaningful, and that a real withdrawal is still one.
- **Revert check:** without the answer check, the test fails.

### Docs

- Appendix C (*Acknowledgements*): withdrawals are never pushed out, at
  most one of each kind waits, and a newer registration or hint drops it.
- Appendix H (*Handing them out*) and Appendix R (*Who gets it*): a
  withdrawal stops when the contact is given a hint or endpoint again,
  and other messages never push it out.
- Appendix R (the 30-day renewal) and `relay-node.md`: if renewing fails,
  the old address may still work, and the app says so.
- Appendix Q needed no change.

No test was weakened or removed. Upstream defaults are unchanged.

### Round 3 checks

I ran these in a Linux container with CI's system packages and clang 21.
I followed `scripts/pre-push` and `.github/workflows/ci.yml`, with
`THRENODY_SKIP_ANDROID=1`, because there is no Android SDK or NDK here:

- `cargo fmt --all --check`: clean.
- All four clippy runs in `scripts/pre-push`, plus CI's run of
  `threnody-ffi` and `threnody-desktop` without default features: no
  warnings (`-D warnings`).
- `cargo test --workspace --all-features --locked --no-fail-fast`: all
  pass except the 11 tests in `threnody-net/tests/wireguard.rs`. They
  fail binding `[::]:0` ("Address family not supported by protocol")
  because this container has no IPv6. Round 2 hit the same failure.
- `cargo test -p threnody-ffi --locked --no-fail-fast`: pass.
- `crates/threnody-ffi/bindings.sh`: pass.
- `cargo build -p threnody-cli -p threnody-ffi --locked` and
  `cargo build -p threnody-cli --no-default-features --locked`: build.
- `cargo audit`: no vulnerabilities. It gives 11 allowed warnings
  (unmaintained or yanked crates), the same as before.
- Kotlin unit tests: Gradle can't run them without the Android SDK. So,
  as in round 2, `WakeSetupTest` ran outside Gradle. A script copied the
  `WakeSetup` object and the `Push` text constants unchanged. They were
  compiled with the Kotlin 2.0.21 compiler that Gradle ships and run
  under JUnit 4.13.2: 19 of 19 pass. `MainActivity.kt` and
  `Push.setMailboxes` were not compiled here. CI's Android job builds
  them.
