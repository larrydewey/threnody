# Appendix R: Waking a Sleeping Device with UnifiedPush (v1)

Status: specified here. The protocol (`AppMessage::Push`, feature bit 16384), the endpoint store, the paced wake-ups and the wake-up sync are implemented in `threnody-core::push` and `threnody-net::push`, with FFI calls in `threnody-ffi`. The Android app has it as an opt-in setting. So do a household's own push server (an operator's allowlist) and endpoints that go only to chosen mailboxes (*A household's own push server* below). Not yet tested between two phones.

## The problem

Threnody has no server, so nothing can tell a phone that a message is waiting. The Android app stays reachable the only way it can: a foreground service keeps the node running with a permanent notification, and its sessions send cover traffic at a constant rate (spec §9 layer 1). That works, but it costs battery and data, Android asks the user to accept the permanent notification, and some vendors kill the service anyway.

Phones are woken by push services instead. Google's push service (FCM) would mean a Google dependency and a Google-held record of every wake-up, which Threnody won't take. [UnifiedPush](https://unifiedpush.org) is an open standard. The user picks a *distributor* app (ntfy, NextPush, Sunup and others), and that app holds the phone's one push connection to a server the user chose or runs. Any app on the phone can get a Web Push endpoint URL from the distributor. A POST to that URL wakes the app.

This appendix lets a device sleep (no foreground service, no node running) and be woken by its contacts when something is waiting for it. It is **off unless the user turns it on**, because it tells a third party things the always-on connection does not (see *What it reveals*).

## Goals

- **Wake-ups carry nothing.** No content, no sender, no conversation, not even whether a message exists: cover wake-ups look exactly like real ones.
- **No new party learns who talks to whom.** The push server learns *that* the device is woken and *by which IP addresses*. It does not learn identities, and the sender of a message never contacts it unless the sender is the one holding the message.
- **Only mutually approved contacts can wake the device.** The endpoint goes nowhere else.
- **Bounded cost.** A contact can't drain the device's battery: wake-ups are paced by the contact, and the device can withdraw the endpoint.
- **No change for devices that don't use it.** Linux and the CLI keep running and need no push.

## Who wakes whom

The party that knows something is waiting is the one that holds it. Two parties can hold a message for a sleeping device B:

1. **A mailbox (Appendix H).** A mutually approved contact R that accepted a sealed message for B. R holds it until B connects.
2. **The sender itself.** A message to B that no session, relay or mailbox could take waits in the sender's delivery queue until a session with B comes up (Appendix N, *Fallback*). With two people and no third contact online, this is the only holder.

Either one wakes B by POSTing to B's endpoint. B wakes, starts its node, connects to its contacts, receives what they held (mailbox deliveries and queued messages flow as on any new session), and sleeps again.

Volunteer relays (Appendix P) don't hold mailboxes today, so they never wake anyone. If they hold mailboxes later, they would get the endpoint the same way, from the device over an encrypted session, and follow the same rules.

## Handing out the endpoint

```
Push    = { 0 => 30, 2 => bstr .cbor PushReg }      ; AppMessage kind 30, Hello feature bit 16384
PushReg = { ? 1 => tstr,                             ; endpoint URL (≤ 1024 bytes)
            ? 2 => bstr .size 65,                    ; p256dh: the device's P-256 key, uncompressed (RFC 8291)
            ? 3 => bstr .size 16,                    ; auth secret (RFC 8291)
            ? 4 => uint,                             ; cover wake-ups per day the device asks for (0..24)
            ? 5 => uint }                            ; expires_ms: when the contact should forget it
```

An empty map withdraws the endpoint. Keys 2 and 3 come together or not at all, and only with key 1.

- **Who gets it.** A device sends its `Push` once per session, inside the ratchet, and only to a mutually approved peer whose `Hello` has bit 16384. That includes its own other devices, which are mailboxes too. When it turns push on or changes its endpoint, it sends the new one to every such peer connected at the time; the rest get it at their next session. After it turns push off, it sends the withdrawal (an empty `PushReg`) at the start of every session, so contacts that still have the endpoint learn to forget it. A device can also give it only to mailboxes it chooses (*Only to chosen mailboxes* below); the others then get the withdrawal instead, if they might have had it.
- **What the contact checks.** It accepts a `Push` only from a mutually approved peer. The URL must be `https://` with no user info, to a public host: the contact sends the wake-up from its own machine, so an address on loopback, a private or shared (CGNAT) network, link-local or other unrouted space, `localhost`, a single-label name or a name with a trailing dot would point the contact at its own machine or network. The host is read as an HTTP client reads it (`https://2130706433/` is 127.0.0.1), and when the contact sends, it connects only to the public addresses a name resolves to. Anything else is dropped, and a device can't set such an endpoint (except for chosen mailboxes, below). Endpoints that older versions took are dropped when the node starts. (Loopback is taken only by nodes that tests set up so, all on one machine.) The one exception is a push server the node's operator names in an allowlist (*A household's own push server* below); only the operator sets that list, never a contact, and every other private address stays refused.
- **How long it is kept.** Until `expires_ms`, capped at 30 days from receipt. The device sets 30 days from sending, and since it resends at every session, the endpoint stays fresh while the two talk. A contact also forgets it the moment approval stops being mutual, and when the push server answers 404 or 410 (the endpoint was unregistered).
- **Storage.** In the node's encrypted state, keyed by the device's identity key, like mailbox contents.
- **Anonymous identities never take part.** A persona node refuses to set an endpoint and ignores `Push` from its contacts. They do share the process, though: on Android, with push on, the app sleeps (every identity's node shut down) when nothing needs it, and wakes when the main identity is woken, so anonymous identities are offline and online with the main identity, and a call on one keeps them all awake until it ends. One distributor serving both the main identity and a persona would tie them together: the push server sees one phone with two endpoints, each woken by the other's contacts. A persona's messages arrive whenever the main identity's node wakes (the app opens every identity's node when it starts) or when the app is opened.

*Non-normative.* iOS has no UnifiedPush: one app can't wake another, and only Apple's push service (APNs) can wake an app, driven by whoever holds that app's APNs key, which for a published app is its publisher. By this appendix's reasoning about FCM, that is a provider-held record of every wake-up, so the iOS app doesn't use push; it relies on mailboxes and senders' queues until it is opened (see `apps/ios/README.md`). Nothing on the wire changes.

### Rotation

The endpoint is an identifier: every contact that has it can ask the push server about it, or recognise it. The Android app gets a new one (unregisters and registers again) every 30 days, and whenever the setting is turned off and on. Contacts get the new one at their next session, and the old one stops working at once (the push server answers 404 or 410 and contacts forget it).

Contacts could compare endpoints to learn that they share a contact, but they already know that: the endpoint goes only to contacts that have the device's identity key anyway.

## A household's own push server

A household that runs its own always-on mailbox at home (a relay node, [`relay-node.md`](relay-node.md)) can run its own push server next to it, with no public entrance: only the mailbox and other helpers at home ever post to it, and each phone keeps its one push connection to it through the household's own gateway. The phones' endpoints then name a host that isn't public (`http://127.0.0.1:8471/wp/<token>`, as the mailbox on the same machine reaches it), which every contact refuses, as it should. Two settings make this work without weakening that rule for anyone else.

### The operator's allowlist

A node's operator can name push servers it may wake devices at although they aren't public: `threnody run --push-allow <URL prefix>` (repeatable), `Node::set_push_allowlist` in the library.

- **An entry** is a URL prefix with a scheme, a host, a port (the scheme's default if left out) and a path, such as `http://127.0.0.1:8471/wp/` or `https://push.home.arpa/`. It has no user info, query, fragment or wildcard, and plain `http://` only for a loopback host, so wake-ups never cross a network unencrypted. Unspecified, multicast and broadcast addresses are refused.
- **What it admits.** An endpoint whose scheme, host and port are an entry's and whose path lies under the entry's path, segment by segment. Under a path narrower than `/`, an endpoint with an encoded slash, backslash or dot (`%2f`, `%5c`, `%2e`) is refused, since some servers decode them into a path outside the prefix. The origin is the boundary that matters; a path prefix only narrows what a well-behaved server serves.
- **Connecting.** For an admitted endpoint, the node connects to whatever addresses the entry's host resolves to. For every other endpoint it still connects only to public addresses, so a name off the list that resolves into the home network is refused as before. Redirects are never followed.
- **Kept and replaced.** The list is kept with the push state, so the endpoints it admitted survive a restart. `run` replaces it with the flags it was given every time it starts, so leaving the flag out clears it, and an endpoint the new list doesn't admit is dropped at once.
- **TLS.** An `https://` entry needs a certificate the node's built-in roots (Mozilla's) trust. A push server on the mailbox's own machine is best reached over loopback with plain `http://`.

The rule it relaxes exists so that a contact can't aim a node's wake-up requests at the node's own machine or network. The list keeps that: a contact can make the node post only to the service its operator named, with the fixed-size body and headers of every wake-up. It can't reach another port, host or (under a path prefix) path.

### Only to chosen mailboxes

A device can give its endpoint only to mailboxes it chooses instead of to every mutually approved contact: `Node::set_push_recipients`, *Who can wake this phone* in the Android app.

- **Who gets it.** Only the chosen mailboxes that are mutually approved and have bit 16384, in the same `Push` message as above. When the choice changes, those connected at the time hear at once: the newly chosen get the endpoint, and the newly left out its withdrawal. A contact that might have had the endpoint (the device gave it to every contact before, or chose it earlier) gets the withdrawal at the start of each session, as after turning push off. Nothing on the wire changes.
- **Any host, for chosen mailboxes.** In this mode a device may set an endpoint whose host isn't public: the chosen mailboxes check it against their own operators' allowlists, and nobody else gets it. Going back to every contact is refused while the endpoint isn't `https://` to a public host.
- **Web Push keys required.** In this mode the endpoint must come with Web Push keys (keys 2 and 3), so every wake-up is an RFC 8291 encrypted body. A household's push server refuses a plain body with 400, which a mailbox reads as the endpoint being gone, so a keyless endpoint would fail without anyone noticing. Choosing mailboxes while the endpoint has no keys is refused too.
- **What contacts left out can do.** They can't wake the device. What they hold for it waits for its next session: one they share a mailbox with deposits there, and that mailbox wakes the device; otherwise the message waits until the device next connects (its owner opens the app, or it wakes for another reason and connects to everyone).
- **Kept** with the push state, like the endpoint.

### The household flow

Everyone in the household approves the mailbox, and the mailbox approves everyone (as in `relay-node.md`, step 4), so it may take direct deposits between any two of them (Appendix H: a mailbox takes a direct deposit only from and for contacts it is mutually approved with). The members approve each other too. Then:

1. The mailbox runs with `--push-allow` naming the push server at home.
2. Each phone chooses the mailbox under *Who can wake this phone*, then turns push on with the household's push distributor. Its endpoint, with its Web Push keys, goes to the mailbox and to nobody else. Household builds of the Android app (`-Pthrenody.householdPush=true`) make push the default at this point: choosing the mailbox offers push at once, with the statement of the cover traffic it gives up, and staying connected one tap away. Other builds keep the always-on connection as their default.
3. A member writes to a sleeping phone. With no session to it, the text is sealed and deposited with the mailbox (directly, when no onion circuit reaches it, which in a small household is usual). If the writer's session with the mailbox wasn't up yet, the text waits and goes to the mailbox once that session comes up (Appendix H, *Depositing*).
4. The mailbox holds it and wakes the phone through the push server at home: jittered and paced as any wake-up. The phone wakes, connects, takes the message and sleeps again.

What changes, compared with endpoints for every contact:

| Who | Learns |
|---|---|
| The push server (the household's own) | Wake-ups from the mailbox only, over loopback: never a contact's IP address. |
| The mailbox (the household's own) | As before: who in the household writes to whom when a deposit is direct, when, and roughly how large. |
| Contacts outside the household | Nothing about the push server: they never get the endpoint. They can't wake the phone, so their messages wait, as above. |
| A network observer near the phone | As before: wake-ups and the sessions after them, instead of constant cover traffic. |

## The wake-up

A wake-up is one HTTP POST to the endpoint:

```
POST <endpoint>
TTL: 86400
Urgency: high
Content-Type: application/octet-stream
Content-Encoding: aes128gcm                        ; only when the device gave keys
<body>
```

- **The body.** 32 random bytes. When the device gave Web Push keys, they are encrypted to it as one RFC 8188 `aes128gcm` record, as RFC 8291 specifies: a fresh ephemeral P-256 key per wake-up, salt, record size 4096, then the ciphertext with the `0x02` delimiter and no padding. Every wake-up is 135 bytes then (32 bytes without keys). The distributor's decryption and the app see random bytes, and the app ignores them.
- **Nothing else.** No user agent, no cookies, no VAPID. VAPID would sign every request with a key of the sender's, which would let the push server link wake-ups from the same contact to each other and across devices. Push servers that insist on VAPID (some gateways onto FCM do) won't deliver these wake-ups; ntfy, NextPush and Sunup accept them.
- **TTL.** The push server keeps a wake-up for up to a day if the phone is unreachable (switched off, no signal), so the phone still syncs when it comes back.
- **Answers.** 2xx: sent. 404 or 410: the endpoint is gone; forget it. 400, 401, 403 or 413: the server will never take these; forget it too. Anything else (429, 5xx, no connection): don't wake this device again for 10 minutes.

### Pacing

Each contact paces wake-ups per device, whatever their cause:

- **Jitter.** A wake-up goes after a random wait of 2 to 20 seconds, so its time says less about the moment the message arrived. Every reason to wake the device in that time shares the one wake-up.
- **Spacing.** At least 60 seconds between two wake-ups of one device. A reason that comes sooner is put off until the gap has passed, not dropped.
- **Cap.** At most 20 wake-ups of one device per hour, cover included. Past that, reasons are dropped: what is held stays held and arrives at the next wake-up or session.
- **Pointless ones are skipped.** At send time, a contact that has a session with the device again, or is no longer mutually approved, sends nothing.

Together these bound what a misbehaving or compromised contact can do to the device's battery: 20 wake-ups an hour, until the user withdraws the endpoint or blocks the contact.

### Cover wake-ups

A contact also sends cover wake-ups to each device that gave it an endpoint, at random times with exponentially distributed gaps (a Poisson process) averaging the rate the device asked for in key 4. The apps ask for 4 a day. They are paced and sent exactly like real ones: same budget, same jitter, same size, same headers. The device can't tell them apart either, and doesn't try: it syncs on every wake-up.

They exist so that a wake-up does not prove a message. Without them, the push server would learn the device's message pattern from wake-up times. With them it learns an upper bound. Contacts only send them while their own node runs, which for a phone that sleeps is rarely, so most cover comes from contacts that are always on. That is the same set of contacts that hold most mailboxes.

## On the device

The device registers with its distributor, hands out the endpoint, and stops its always-on connection while the app is in the background. On a wake-up it:

1. starts its node (the Android app runs a short foreground service, allowed for a few seconds after a push),
2. dials every mutually approved contact (`wake_sync`),
3. waits until every contact is connected and things have been quiet for three cover intervals (at least 3 seconds), or until some are connected and nothing new has connected for 15 seconds, or at most 60 seconds,
4. shows notifications for whatever arrived, and sleeps again.

While it sleeps it is nobody's mailbox, and its own contacts can only reach it by waking it.

With scheduled messages pending (Appendix C, *Scheduled messages*), the device also sets an alarm for the next one. The alarm brings the node up the same way, reaches only the recipients, sends, and sleeps again.

## What it reveals

Compared with the always-on connection, push trades metadata for battery. The trade, stated plainly:

| Who | Learns with push on | Does not learn |
|---|---|---|
| The push server (and whoever can see its logs) | That this phone (by its endpoint) is woken, when, and from which IP addresses. Over time, the set of IP addresses that wake it: those of the contacts that hold mailboxes for it or write to it. | Identities, contents, senders, whether a given wake-up is real. |
| The distributor app on the phone | That Threnody is installed and gets pushes, and when. | Everything else (the body is random). |
| A network observer near the phone | That the phone talks to a push server and when it wakes, instead of seeing constant cover traffic. Sessions begin after wake-ups, so it sees when the phone is reachable. | The same things it can't see today. |
| Each mutually approved contact | The endpoint URL, so the push server's address, and so roughly which push provider the user picked. | Nothing more about other contacts. |
| A contact that misbehaves | It can wake the phone up to 20 times an hour. | — |
| A network observer near the phone, with scheduled messages | That the phone wakes around the time a scheduled message is due. Jitter blurs exact minute marks. | Whether a wake-up was for a scheduled message, or whom it went to. |

Weighing it:

- **The push server can map contacts' IP addresses.** This is the main cost. A contact's IP address is not its identity, but the two are often linkable (a home connection, a fixed server). Users who care should run their own push server (ntfy is a single binary) or use one they trust, and keep push off when that's not possible. Routing wake-ups through onion circuits would hide the contacts' addresses, but Threnody circuits end at Threnody nodes, not at web servers. That is listed under *Not yet done*.
- **Timing correlation.** Someone who sees both a sender's traffic and the push server's logs can match a message to a wake-up, within the jitter. Cover wake-ups and jitter make this a statistical attack over many messages, not a certainty for one. Constant-rate cover traffic, on by default, hides the size of what the sender sends on a live session, and with *Hide when I send* (off by default) its timing too, but not a send to a contact with no session: that one starts DHT lookups (Appendix N, *Seeking*) and, with push, a wake-up, both visible on the sender's network within a minute or so of the send. This is why push is opt-in.
- **Reachability.** A sleeping phone depends on its contacts being up when it wakes. A message whose holder goes offline before the phone wakes waits until both are up again. The always-on connection has no such gap.

The project rule holds: the always-on connection, with cover traffic, stays the default. Push is a setting the user turns on, explained where it is turned on.

## Android

- The setting *Wake up with UnifiedPush* under Settings → Connections is off by default. Turning it on explains the trade above, starting with the plain statement that push mode gives up the constant cover traffic that hides when the user is messaging, then asks the UnifiedPush connector library (`org.unifiedpush.android:connector`) for the user's default distributor. With none installed, it says so and stays off. While it is on, the setting's description says so too.
- *Who can wake this phone*, shown while push is on, gives the endpoint to every mutually approved contact (the default) or only to the mailboxes chosen there (*Only to chosen mailboxes* above). A choice the node refuses (going back to every contact with a private endpoint) is left as it was, with a note saying why.
- With an endpoint, the app stops its foreground service a minute after it goes to the background (not during a call), then shuts its nodes down and ends its process. Nothing runs until the next wake-up or until the user opens the app.
- On a wake-up, the connector's `PushService` starts the foreground service in wake mode (a brief "Checking for messages" notification). That brings the nodes up, runs `wake_sync`, and sleeps again if the app is still in the background.
- Turning the setting off unregisters the endpoint, withdraws it from contacts, and brings back the always-on service.
- With scheduled messages pending, the app sets an `AlarmManager` alarm for the next one (exact if the user allowed *Alarms & reminders*, otherwise allowed to run late in Doze). The alarm starts the foreground service in a scheduled-send mode (a brief "Sending scheduled messages" notification), which sends what is due, waits for it to be acknowledged, and sleeps again. It doesn't sleep while a scheduled message is still on its way. After a reboot, a boot receiver does the same if anything is pending, since alarms don't survive a reboot.

## Linux and the CLI

Nothing changes. Desktop and server nodes run all the time and are the contacts that hold mailboxes for sleeping phones and wake them. They need the endpoint store and the wake-up sender, which are in `threnody-net`, not a push client of their own.

## Not yet done

- **Wake-ups through a proxy or circuit**, to hide the contacts' IP addresses from the push server. That needs an exit to the web, which Threnody circuits don't have.
- **One endpoint per contact.** UnifiedPush allows several registrations per app. Giving each contact its own would let the device tell which contact woke it, and revoke one without rotating for all. But the push server would see more endpoints on one phone, which is no worse, and the app would have more registrations to manage.
- **iOS.** Apple's push service has no open equivalent. An iOS app would need APNs and its own relay.
- **Field tests** between two phones, and with push servers other than ntfy.
- **One endpoint per kind of waker.** A household push server with a narrow ingest that internet senders reach through the household's gateway could take wake-ups from contacts outside the household too. A device would then hand its mailbox the loopback endpoint and other contacts a public one for the same registration. Today a device has one endpoint, for every contact or for chosen mailboxes.
- **Telling contacts outside the household where to leave messages**, without the mailbox learning more or opening it to spam, and **prompt wake-ups for calls** through one's own mailbox: design notes in [`design/mailbox-introductions.md`](design/mailbox-introductions.md) and [`design/call-wakeups.md`](design/call-wakeups.md).
