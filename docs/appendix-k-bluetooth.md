# Appendix K: Bluetooth LE Transport (v1)

Status: implemented on Linux (`threnody-radio::ble`, using BlueZ through `bluer`; used by `threnody run --ble` and the desktop app, where Preferences → Nearby → Bluetooth is off until switched on) and Android (`apps/android`, using platform L2CAP sockets bridged through `threnody-ffi`'s `ByteLink`). Not on iOS. Fulfils spec §7.2's Bluetooth Low Energy transport.

## Advertising

A listening device opens an **LE L2CAP connection-oriented channel** and advertises:

```
service data UUID 7e9f0e1c-3b5a-4c7e-9d2a-5f1e8b6c4a01  →  beacon (146 bytes)
beacon = Appendix E beacon with port := PSM, and exactly 8 tag slots
```

The beacon is the private LAN beacon of Appendix E, with two changes:

- **Port field.** It carries the L2CAP PSM, which the stack assigns dynamically.
- **Tag count.** It always has 8 tag slots, so it is 16 + 2 + 8 × 16 = 146 bytes and fits one extended advertising PDU. With more than 8 approved peers, each beacon carries a fresh random subset of 8 of them, so every peer's tag still turns up regularly.

A beacon does not fit a 31-byte legacy advert, so both platforms use **extended advertising**: BlueZ with `SecondaryChannel = 1M`, and Android with `AdvertisingSet` in non-legacy mode. Scanners must accept non-legacy adverts. On Android that means `ScanSettings.setLegacy(false)`.

The advert carries no name and no identity. Nodes replace it at least once a minute, so the nonce, the tags and (on Android) the random address all change. Android starts a new advertising set for each beacon and then stops the old one: the stack gives every set an address of its own, while new data in the same set keeps its address, which the stack otherwise changes only every 15 minutes or so.

## Connecting

### Automatic

Nodes with Bluetooth on scan continuously. When a beacon matches a mutually approved contact, they apply the dialing rule of Appendix E:

- The side with the smaller identity key dials, pinning the peer's fingerprint.
- Neither side dials a peer it is already connected to.
- A node waits 30 s before redialing the same peer.

Bluetooth reception is often one-sided. For example, some controllers stop advertising while an old link lingers. So there is a fallback: if a node has heard a peer for **45 s** without the two being connected, it dials, whichever key is smaller. Not hearing the peer for 2 minutes restarts that clock.

### Manual

A scan lists every Threnody advert with the PSM read from the beacon's port field, which needs no key. A user can then connect to one of them, for example to meet a new contact. The scanner connects to the advertised PSM, and the two ends run the ordinary Threnody handshake and session over the channel's byte stream (Appendices A and B). The session is authenticated exactly as over TCP: by fingerprint pinning, trust on first use, or approval policy. It shows up as transport `ble`.

The device dialed has to be *discoverable* for that (see *Admission* below): the Android app's Bluetooth diagnostics and the Linux app's Preferences → Nearby have "Let anyone nearby connect for 5 minutes", the CLI `/ble discoverable [minutes]` (default 5, at most 60, 0 stops), and the FFI `set_discoverable(seconds)`; the apps are discoverable while they show an invite too. The same mode opens the listener to local addresses (Appendix E, *Admission on the listener*). Whoever connects meanwhile learns who the device is.

### Admission

The listener doesn't answer just anyone: before anything in the handshake reveals the device's identity (HS2 does), the initiator shows that it is a mutually approved contact. Its first frame on the channel is an admission frame, then comes HS1:

```text
admission = "thnadmt1" || tag
tag       = BLAKE3-keyed(D, "threnody v1 2026-12-12 radio admission" || responder_id || nonce || BLAKE3(HS1))[0..16]
```

`D` is the discovery key the pair shares (Appendix E), `nonce` the nonce of the responder's beacon the initiator heard, and HS1 the handshake message that follows, which carries the initiator's ephemeral keys. The responder keeps the nonces of its beacons of the last 10 minutes (at most 16) and checks the tag against every mutually approved contact's keys, the same work as recognising a beacon. On no match it closes the channel without a word. It does this before the link takes one of the 16 radio handshake places (Appendix A, *Limits*), and gives a link 5 s for each of these first frames, so links that never admit themselves can't hold places. When the handshake finishes, the identity must be the contact the tag named. A replayed admission frame gets nowhere: it is good only with its HS1, whose reply only the holder of that HS1's ephemeral keys can read, and only while the responder still keeps that beacon's nonce. The responder also remembers the admission frames it has accepted for 11 minutes (at most 1024) and refuses one it has seen, so each admits one connection.

The responder also answers a channel that starts with a plain HS1, as before this, while it is discoverable, or while one of its mutually approved contacts isn't known to send admission frames: one whose last session's `Hello` lacked `FEATURE_ADMIT` (an older version, or one not heard from since upgrading). So with contacts on older versions the listener behaves as it did, until they upgrade; with none, only contacts get an answer. A dialer sends an admission frame only to a contact whose last `Hello` had `FEATURE_ADMIT` and whose beacon it heard within 10 minutes; to anyone else it dials as before. Nothing else on the wire changes. (Before 2.0.2 it also answered one while a link code for a new device of its own was out; a new device joins over the network the code names.)

The Bluetooth channel itself is **insecure** at the Bluetooth layer (no pairing, no link-layer encryption). That is deliberate, because the Threnody handshake provides post-quantum, mutually authenticated encryption end to end, and Bluetooth pairing would add neither security nor convenience.

### Implementation notes

- **Linux.** A non-blocking LE L2CAP `connect` can report success before the channel exists, after which writes fail with `ENOTCONN`. The client waits until the channel's send MTU is readable (about 0.8 s on the test hardware) before starting the handshake.
- **Linux scanning.** Scans list only devices actually heard during the scan, because BlueZ also returns cached entries with stale PSMs.
- **Linux listening.** `threnody run --ble`, or the desktop app's Bluetooth switch, binds an LE L2CAP listener on a dynamic PSM and registers the advert with BlueZ's `LEAdvertisingManager1`. While an old LE link to a peer lingers (the peer's Bluetooth stack can hold it after the app has gone), some controllers stop sending the connectable advert. The next session works once that link is dropped.
- **Android.** `listenUsingInsecureL2capChannel()` (API 29+) and `BluetoothLeAdvertiser`, with the `BLUETOOTH_CONNECT` and `BLUETOOTH_ADVERTISE` runtime permissions from Android 12; on Android 10 and 11, `BLUETOOTH` and `BLUETOOTH_ADMIN` (declared up to API 30, granted at install). Each accepted socket is bridged into the node through `ByteLink` / `LinkHandle`.
- **Linux scanning for contacts.** BlueZ discovery runs without duplicate reports: asking the kernel for them makes it restart the scan on its own every few seconds, and on one controller such a restart left it scanning behind the kernel's back, refusing every later scan. Instead the node restarts discovery itself every 30 s, which clears the controller's duplicate filter so contacts are heard again, but only while some mutually approved contact has no session. Every device is checked at most every 5 s.
- **Linux recovery.** A dial that hasn't connected within 20 s is also cancelled through BlueZ, since some controllers otherwise stay "initiating" and refuse to scan. Scanning that fails is retried after 2 s, then twice as long each time up to 60 s. If it fails three times in a row because BlueZ says a scan is already in progress, the node power-cycles the adapter, at most once every 10 minutes and only if every connected device is either one it has run Threnody channels with or unpaired, so headsets and keyboards are never dropped. Otherwise, after five failures, it logs how to reset the adapter by hand. Stopping Bluetooth waits up to 3 s for the controller to stop scanning.
- **Android dialing.** A `BluetoothLeScanner` scan filtered on the service-data UUID collects adverts (`BLUETOOTH_SCAN` with `neverForLocation`; on Android 10 and 11, which have no such permission, `ACCESS_FINE_LOCATION`, asked for only there, and Location must be on), and `createInsecureL2capChannel(psm)` opens the channel. Without `BLUETOOTH_SCAN` the app still listens and advertises, so contacts can reach it. LE connection setup sometimes fails with HCI status 0x3e ("connection failed to be established"), so the app makes up to three attempts.
- **SDU size.** Android hands an L2CAP SDU (Service Data Unit) to the app only once the whole SDU has arrived, and stalls on large ones. On a Pixel 8a a 10 KB SDU arrived and a 33 KB one never did. Both ends therefore cut writes to **4096 bytes**. Linux also offers a 4096-byte receive MTU, up from the default 672.
- **Android writes.** `BluetoothSocket.write` on an L2CAP channel silently truncates a write larger than one packet, so the app writes packet-sized pieces.
- **Flow control on Android.** The bridge carries each direction on its own, so a write the platform holds up (a peer that grants no credit) doesn't stop reads reaching the session. At most 64 reads wait for the session; past that `LinkHandle.receive` waits, the app stops reading, and the peer runs out of credit. Before, a stalled write stopped the bridge reading its queue while the app kept filling it, without limit.
- **Limits.** Incoming channels share one allowance of 16 handshakes in progress (Appendix A, *Limits*); past it a channel is closed at once. Once the handshake is done, radio links count as one network among the stranger sessions: at most 4 strangers over them at once, each closed after 5 idle minutes. Contacts aren't limited.
- **Lingering links.** When a peer's app dies, its LE link can stay up. While it does, the laptop's controller stops advertising. Every 10 s, Linux therefore disconnects LE links to devices it has run Threnody channels with that no longer carry a session, after a 30 s grace period for handshakes. Other Bluetooth devices are never touched. In testing, a link left by force-stopping the app was gone within 8 s, and the app reconnected 9 s after it restarted.
- **Android background.** A foreground service of type `remoteMessaging` (and `microphone` during calls) keeps the process, and so the node and its Bluetooth sessions, alive while the app is in the background. Messages that arrive while no Activity is visible raise a notification.

## Tested

A Pixel 8a (Android API 37) and a Linux laptop (BlueZ 5.87), in both directions:

- The laptop found the phone's advert, opened the channel and completed the handshake, and messages went both ways.
- The phone found the laptop's advert (`run --ble`), dialed it, and messages went both ways.
- With the app in the background, and again after three minutes with the screen off, a message from the laptop arrived over the existing Bluetooth session and raised a notification.
- **Automatic connection.** With the laptop on `run --ble` and the app open, the phone recognised the laptop's beacon and connected without any taps.
- **Reconnection.** After the laptop node restarted, the session came back within 15 s, and a message sent with the app in the background raised a notification.
- **Fallback.** With the phone's scan permission revoked, the laptop recognised the phone's beacon and dialed it through the fallback rule. The first attempt timed out and the redial connected, about 2.5 minutes after start.

## Privacy

To anyone without a discovery key, the advert shows only that *a* Threnody device is nearby, plus its PSM. A beacon's contents are unlinkable to another's, and the phone's Bluetooth address changes with each beacon. Only mutually approved contacts can recognise the device, and the listener tells only them who it is (*Admission*). Before this, anyone could connect to the advertised PSM and read the device's identity from the handshake; that still holds while the device is discoverable, or while it has a mutually approved contact on an older version. Its presence is still visible: hiding that would mean dropping the fixed service UUID, so that scanners have to test every extended advert they hear.

**What still links beacons, stated honestly:**
- **The PSM.** It is assigned when the node starts listening and stays the same for as long as the process runs, so a scanner can follow it across address changes. It is one of about 128 dynamic values, so it identifies a device only together with timing and place. Rotating it would mean reopening the listener every refresh.
- **Linux's address.** BlueZ advertises from the adapter's own fixed address unless LE privacy is on (`Privacy = device` in `/etc/bluetooth/main.conf`, off by default). Turning it on needs root, so `threnody run --ble` can't do it; users who want their laptop's beacons unlinkable should set it.
- **Replays.** A beacon replayed within its epochs makes nearby contacts of its sender dial the replayer, after 45 s even the ones with the larger key (Appendix E, "Replays"). The replayer learns that a device nearby is a contact of the beacon's sender; with admission it no longer learns from that device's own listener who it is. Dials that bring no session back off (30 s, then 60 s, doubling up to 5 minutes), per contact and advertiser address, with at most 8 dials to a contact within 5 minutes at all its addresses together, at most 6 of them to beacons first heard elsewhere (copies), and no address refused for want of room, so copies from other addresses hold back the contact's own beacon for at most that long (Appendix E). A replayer that relays the contact's beacons as they are sent, and is heard first, can hold it off for as long as it relays (Appendix E, *Replays*). Android looks at each advertiser's adverts at most once a second (remembering the last 256 advertisers, the one looked at longest ago making room), dials one contact at one address at most once at a time, on threads of their own, and gives up an L2CAP connect after 10 s; a dial it doesn't start leaves the back-off as it was.
- **Answering at all.** A listener that refuses an unadmitted channel still accepted the channel first, so a scanner learns that a Threnody device listens on the PSM, as the advert already says.

Android starts listening and advertising whenever the node starts, once `BLUETOOTH_CONNECT` and `BLUETOOTH_ADVERTISE` have been granted, and scanning too once `BLUETOOTH_SCAN` has, so the foreground service brings Bluetooth back without the Activity. Linux runs Bluetooth only while `--ble` or the desktop app's switch asks for it.

An anonymous identity (Appendix M) never uses Bluetooth: apps and the CLI advertise, scan and accept for the main identity only, since a beacon would show nearby devices who it is.
