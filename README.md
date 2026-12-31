<img src="docs/icon.svg" width="96" alt="Threnody icon: a speech bubble holding a waveform">

# Threnody

Threnody is a private messenger that works without a company in the middle. There is no server that holds your account, sees your contact list, or logs who talks to whom and when. Your phone and computers talk to your contacts' devices directly, over the internet, the local network, Bluetooth or Wi-Fi Direct, and through your own contacts when no direct path exists.

**Website:** <https://larrydewey.github.io/threnody/>

> **Status: 2.0, not audited.** Threnody works day to day on Android and Linux, but nobody outside the project has reviewed its security yet. Don't rely on it where your safety depends on it.

## Why it's different

- **No servers that see who talks to whom.** There is no Threnody server at all. Messages go straight to your contact, or through relays that are your own approved contacts or volunteers. Whenever enough relays are available, they take onion circuits through two of them by default, so no single relay sees both ends.
- **Works with no internet nearby.** Phones find approved contacts over Bluetooth LE and connect without any taps, and a chat can move to Wi-Fi Direct for speed. Devices on the same network find each other on their own. A phone with only a Bluetooth link can reach contacts that its contacts reach over the internet.
- **Can hide when you talk, not just what you say.** Messages are padded so short ones all look the same size, and each connection sends a steady stream of padded frames with filler in the gaps. Both are on unless you switch them off. Turn on *Hide when I send* too, and your messages wait for the next frame, so an observer can't tell when you send. It's off by default, because waiting makes messages slower, so by default when you send still shows (and a long message or a file stands out by its size; see the trade-offs). Photos, GIFs and videos lose their location, camera and time details before they're sent.
- **Post-quantum encryption.** Connections, messages and groups use hybrid encryption (X25519 with ML-KEM-768), designed to resist attacks by future quantum computers as well as today's. The core protocols have machine-checked proofs (Tamarin). What is signed (identities, prekeys, account chains, MLS) uses Ed25519 alone, so post-quantum protection covers what is said, not yet who is saying it: someone who records traffic now can't read it with a future quantum computer, but such a computer could forge signatures once it exists.
- **No phone number, no email.** Your identity is a key on your device. You add contacts with a QR code, a link (which finds you on mobile data and IPv6-only networks too), or by tapping phones, or, if you choose to make one, a short handle like `larry-7K3M-QX9P` that people can type. You can compare safety numbers to be sure it's them.
- **Anonymous identities.** Make a separate identity for one conversation, with its own keys, contacts and history. Nothing links it to you unless you choose to reveal it, and it can delete itself after a day, a week or four weeks.
- **Voice and video calls** between two people, and group calls of up to eight in a group, carried inside the same encrypted connections. A call rings every device of your contact's account. Calls are in the Android and Linux apps, not yet on iOS.
- **Chats with the usual things**: photos and albums, voice and video messages, replies, reactions, edits, polls in groups, scheduled messages, link previews that only your own device fetches, cards (a contact, a Wi-Fi network, a place, an event or a secret) and chat themes that everyone in the chat sees. A file over 8 MiB, sent to one contact, arrives as an offer with a thumbnail and downloads when tapped.
- **App lock.** The apps can lock behind a PIN, a passphrase or the phone's own lock, with an optional duress PIN that erases everything.
- **Groups** using MLS, with no server. Owners and admins manage members, every member enforces their roles, and an owner can hand a group over or name a successor. Members who can't reach each other directly pass messages through a member who can.
- **Several devices, one account.** Link a laptop to your phone with a one-time code. Devices are equal: any of them can add or remove the others, and they share your contacts, history and delivery ticks. Files a contact sends show on all of them, whichever device they reached. Recent photos and voice messages follow you to your other devices on Wi-Fi; other files come over when you tap them.
- **WireGuard tunnels.** Approved contacts can get private network tunnels between their devices, with keys from the post-quantum session.
- **Messages for offline contacts** are sealed so only the recipient can open them, and held by mutual contacts until the recipient comes back. Their delivered and read ticks come back the same way, even if you are offline by then.
- **Open source**, under Apache-2.0 or MIT.

## Get it

All downloads are on the [latest release](https://github.com/larrydewey/threnody/releases/latest).

- **Android** (10 or newer): download `threnody-<version>-android.apk` and open it on your phone. It isn't in an app store yet.
- **Linux desktop**: clone this repository and run `apps/linux/install.sh`. It builds the app (you need Rust, GTK 4 and libadwaita; see [the Linux app's README](apps/linux/README.md)) and adds it to your app menu.
- **Command line** for Linux, macOS and Windows: `threnody-<version>-<platform>.tar.gz` (or `.zip`). See [Quick start](#quick-start).

Every release has a `SHA256SUMS` file, and every file carries signed build provenance: `gh attestation verify <file> -R larrydewey/threnody` checks that this repository's release workflow built it. There's no iOS release yet; the iOS app builds from source in [`apps/ios`](apps/ios/README.md).

## How it compares

A short comparison by threat, as fairly as we can put it. The other apps change too; corrections are welcome.

| | Threnody | Signal | Briar | SimpleX Chat |
|---|---|---|---|---|
| A central service carries your messages and can see who talks to whom | No servers; direct, or onion-routed through contacts and volunteer relays | Yes; Signal's servers relay all messages (sealed sender hides the sender of most messages from them) | No; peer to peer over Tor | Relays carry messages but see no user IDs; you can choose or run your own |
| Needs a phone number | No | Yes, to register (usernames can hide it from contacts) | No | No |
| Works offline over Bluetooth or Wi-Fi | Yes: Bluetooth LE, Wi-Fi Direct, local network | No | Yes: Bluetooth, Wi-Fi | No |
| Post-quantum encryption | Yes: handshake, messages and groups | Yes, for key agreement | No | Yes, in direct chats |
| Several devices on one account | Yes, all equal | Yes: one phone plus linked devices | No | Limited: a desktop can use a phone's profile |
| Groups | Yes (MLS) | Yes | Yes | Yes |
| Independent security audit | Not yet | Widely reviewed | Yes | Yes |

## The trade-offs

- **It costs data.** Hiding when you send means sending all the time. Each connected contact costs about 560 MB a day on Wi-Fi and about 110 MB a day on mobile data, both ways. You can turn cover traffic off. On Android, while the screen is off, cover traffic slows to one frame every 30 s so the phone can sleep (*Save battery with the screen off*, on by default); the cost is that an observer can tell when your screen is off. While you have an anonymous identity, the main identity keeps its screen-on rate with the screen off too (an anonymous identity always does), so that both identities' traffic doesn't change at the same moment and tie them to one phone; that costs battery. When the last anonymous identity goes while the screen is off (it expired overnight, say), the main identity keeps that rate until the screen next comes on, so its rate doesn't drop at the moment the anonymous identity's traffic stops. A change of rate (screen, network), or turning cover traffic off, takes over at the next beat, without a frame out of step. Turning cover traffic on or off reaches the main identity at once and each anonymous identity a random 1 to 10 minutes later, as a change of network does.
- **By default, when you send still shows.** Cover traffic fills the quiet, but messages, receipts and the relay and onion cells carrying them go out at once rather than waiting for the next beat: waiting cost up to 10 s on mobile data at every relay hop, enough to turn a voice message through a VPN into a minute's wait. Turn on *Hide when I send* to make everything wait for a beat again, so sending looks like idling.
- **Messages to someone who isn't connected still show.** Cover traffic hides when you send over a live connection. A message to a contact with no connection makes your phone look them up in the DHT (and wake them through push, if they use it), and that traffic shows that something happened, to within about a minute.
- **Size still shows for long messages and files.** With cover traffic on, messages of up to about 4 KB of text are all padded to one size, the size of the filler. Inside relay and onion circuits every frame up to about 4 KB of text is padded to one larger size (an 8 KiB step on each link it crosses), cover included, whether or not cover traffic is on. Longer ones, and every photo, voice message and file, are padded up to the next size step (8 KiB, 16 KiB, 32 KiB, 64 KiB, then steps of 64 KiB), so an observer can tell that something larger was sent and roughly how large. Without cover traffic the steps start at 256 bytes.
- **Your contacts need Threnody too**, and a relay is only as available as the contact or volunteer running it.
- **Finding a contact across the internet** uses the public BitTorrent DHT as a meeting point, for contacts and for invite links and handles alike. What's stored there is encrypted so only people who hold the key can read it, under keys that change, but DHT nodes see your IP address, and someone watching your own network traffic can tell you use Threnody and roughly how many contacts you have, from the records you write each hour.
- **VPNs used to get in the way.** Two devices behind NAT connect by punching a hole through it, which often fails behind symmetric NAT, as many VPNs are. A device that looks to be behind one now keeps a *meeting point* at a volunteer relay, where contacts reach it through a circuit whatever NAT either side is behind. The apps' *I'm behind a VPN* switch keeps one whatever the NAT looks like. That needs volunteer relays (a relay directory you subscribe to); without them, a brand-new contact with both of you behind VPNs may still not connect until one of you turns the VPN off.
- **Optional extras can reach outside services.** GIF search, for example, contacts GIPHY, and only after you agree to it.
- **The apps are young.** Android and Linux, with rough edges, and an iOS beta that builds from source but has no calls, tunnels, Bluetooth or Wi-Fi Direct. The Linux app does Bluetooth and Wi-Fi Direct once you switch them on (*Nearby* in Preferences), but a computer can only join a Wi-Fi Direct link that a phone hosts.

For the longer story of why this exists, see [Why Threnody](WhyThrenody.md). To see how it works in more depth, read [How it works](https://larrydewey.github.io/threnody/how-it-works.html) on the website, or the [protocol specification](Threnody-Specification.md) and its appendices below.

## For developers

Threnody is the Rust reference implementation of the [Threnody Protocol Specification](Threnody-Specification.md), an encrypted, metadata-resistant messaging protocol with post-quantum hybrid cryptography.

**Status: milestone 6.** Two devices can connect over IP and authenticate with an X-Wing (X25519 + ML-KEM-768) handshake. They can then chat and send files over a post-quantum double ratchet with encrypted headers, and mutually approve each other. Mutually approved devices find each other automatically on the local network through private beacons, and they get post-quantum-hybrid WireGuard tunnels. MLS groups use an X-Wing ciphersuite and need no server. Approved nodes relay end-to-end sessions over up to three hops. Messages to offline contacts are sealed to their prekeys and held by mutual contacts until the recipient returns. Onion circuits through two or more relays keep any single relay from seeing both ends, through approved contacts or through volunteer relays listed by directories you subscribe to, each paid with an anonymous token. Zero-knowledge credentials (BBS, with post-quantum-signed issuance) let someone prove chosen attributes another person vouched for, and nothing else. Several devices can share one account, linked with a one-time code; any device can add or remove others. The KEM matches the official X-Wing test vectors, the handshake, ratchet, credentials and relay tokens are machine-checked in Tamarin, every parser is mutation-tested, and identity keys can be protected with a passphrase. Apps can embed a node through generated Kotlin, Swift and Python bindings. Over Bluetooth LE, approved contacts recognise each other's private beacons and connect without any taps. A Pixel 8a and a laptop have chatted this way, and the phone keeps its sessions while in the background. Relays work across transports, so a phone with only a Bluetooth link can reach peers that its contacts reach over IP. Sessions over Bluetooth can be upgraded to Wi-Fi Direct for bandwidth. Across the internet, contacts find each other with no server: sessions run over QUIC as well as TCP, routers are asked to forward the port, and encrypted records in the public BitTorrent DHT lead to a hole punch. Invite links and handles meet the same way, so an invite made on mobile data still finds its maker. A device that no hole punch reaches can keep a meeting point at a volunteer relay instead. Contacts can talk in voice and video calls inside the session, and groups in calls of up to eight.

### Quick start

For a graphical messenger on Linux, run `apps/linux/install.sh` and start Threnody from your app menu ([details](apps/linux/README.md)). It shares its identity with the CLI. The rest of this section uses the CLI.

```sh
cargo build --release
alias threnody=target/release/threnody

# Device B
threnody --home ~/.thr-b init
threnody --home ~/.thr-b invite 192.0.2.7:7450       # prints a link + QR code
threnody --home ~/.thr-b run --listen 0.0.0.0:7450

# Device A
threnody --home ~/.thr-a init
threnody --home ~/.thr-a run --no-listen -c 'threnody://<fingerprint>@192.0.2.7:7450?r=<key>'
```

An invite link is `threnody://<fingerprint>[@<addr>,…][?r=<key>][&m=<meeting point>]`: the inviter's fingerprint, up to four addresses (`invite` takes several, comma-separated, with IPv6 addresses in brackets and best first), a key naming a meeting place in the DHT where the running node keeps its current addresses, and, from a device behind symmetric NAT, the volunteer relay where it can be met ([Appendix N](docs/appendix-n-internet-reachability.md), *Meeting points*). A finder tries the meeting point first, if there is one, then onion circuits, then every address and, a moment later, the meeting place, then relays through contacts you share. An anonymous identity's link has no addresses, only a meeting point. Both sides need 0.17.1 or later for the key; see [Appendix S](docs/appendix-s-handles.md#invite-links).

Inside `run`, any line you type goes to the current peer. The available commands are below. Groups use `/group new|invite|accept|decline|remove|leave|delete`, roles `/group admin|unadmin|owner|successor|claim|coordinate`, `/groups`, `/g <group> <text>`, `/gfile`, `/ghistory`, replies with `/gr`, and polls with `/gpoll` and `/gvote`. `/relay <contact|fingerprint|invite>` reaches a peer through approved relays, and `/connect` falls back to relays when a direct dial fails. Text sent to a contact who isn't connected is sealed and left with mutual contacts, who deliver it when that contact returns. `/ble scan` finds nearby Threnody devices over Bluetooth LE, and `/ble connect <n>` opens a session over the radio (Linux, BlueZ). `run --ble` makes a Linux machine advertise a private beacon, accept Bluetooth sessions, and connect to approved contacts it hears. The Android app advertises on its own once it has the Bluetooth permissions, and it can scan and dial. With `run --wifi-direct`, `/wifi-direct request` asks the current (nearby, approved) peer to host a Wi-Fi Direct group, and the laptop joins it through NetworkManager. The session then moves to the faster link.

`/onion <peer> [min-relays]` builds an onion circuit (two relays by default) so no single relay learns both ends.

**Volunteer relays and directories.** Without enough approved contacts to relay through (a new user, or an anonymous identity), circuits can go through volunteer relays instead. `/dir add <threnody-dir://…>` subscribes to a relay directory. The client fetches its signed list of relays and anonymous tokens over a link that shows the directory an address, never who you are. When contacts can't make a path, contacts are then reached through two volunteer relays, each paid with a token it can't link to you or to your other circuits; `/vonion <peer>` does it on demand. A relay is used only if enough of your directories list it (`--directory-threshold`). `run --volunteer-relay <public host:port>` volunteers this machine as a relay, and `run --serve-directory <public host:port>` runs a directory and prints its link. A directory lists a relay only after its operator approves it with `/directory list <relay>`; `--no-review-relays` lists every relay that proves reachable. See [Appendix P](docs/appendix-p-volunteer-relays.md).

**Credentials.** Anyone can vouch for attributes of someone else with a zero-knowledge credential: `/cred offer <peer> <schema> key=value…`. The holder later proves just the attributes it chooses, `/cred present`, when a verifier asks with `/cred ask <peer> <schema> <keys>`. Proofs can't be linked to each other or to the issuance, except that each verifier sees a stable pseudonym of its own. To keep it so, an issuer has one key for every holder (holders and verifiers refuse a second), and credentials are valid through the end of a month (`days=N` is rounded up to it), since every proof shows the expiry. See [Appendix O](docs/appendix-o-credentials.md).

`/history [peer] [n]` shows recent messages, numbered and stored encrypted. `/search <words>` finds messages in every conversation, and `/search @<peer|group> <words>` in one; every word must appear (ignoring case, in the text or a file name), and `"quoted words"` match as a phrase. Search decrypts history in memory, so no index of your messages is ever written to disk. Results of a search in one chat are numbered like `/history`'s. `/del <n>` deletes message *n* of that list on all your devices, and `/del <n> all` deletes one of your own messages for everyone too. `/edit <n> <text>` edits one of your own messages everywhere. `/reply <n> <text>` replies quoting message *n*, and `/pin <n>` pins it to the chat (`/pins` lists them). `/react <n> <emoji>` adds a reaction (several per message are fine; the same command again takes it back). Messages stay unless you choose a timer. `/disappear 1h` (or `30s`, `10m`, `1d`, `1w`, `off`) sets one for the current chat, and the peer adopts it. `--disappear-default <time>` sets one for chats that haven't chosen their own. `/clear [peer]` deletes your messages with someone but keeps them as a contact; `/forget <peer>`, or `threnody forget <peer>`, deletes the contact and the conversation. Both apply on all your devices.

`threnody backup <file>` saves your identity, contacts and history to a file sealed under a passphrase you choose. After losing a device, `threnody restore <file>` puts them on a new one; the apps do the same from their menus (Settings on Android, Preferences on Linux). Anonymous identities, received files' contents, disappearing messages, scheduled messages and tunnel peers aren't in a backup.

`threnody wipe` erases this device's identity, contacts, history, received files and anonymous identities, and their keyring keys. It asks you to type `erase` (or takes `--yes`), refuses while a node runs on the data directory, and keeps any files in it that Threnody didn't write. Nothing is sent: contacts and your other devices aren't told, and your other devices keep listing this one until you remove it there. The apps do the same from "Erase all Threnody data", and can lock behind a PIN, passphrase or the phone's own lock, with an optional duress PIN that erases everything when typed on the lock screen.

To add a device to your account, run `/device add [host:port]` on a device you already have. It prints a one-time code (and a QR code) with this machine's LAN address, or the one given. Then run `threnody link '<code>'` on the new device. `/devices` lists your devices, `/device rename <name> <new name>` renames one, and `/device remove <name>` revokes one. Your contacts see device changes, and refuse removed devices. Messages to a contact go to all of their devices. Your devices share your message history, and a new device gets it all when linked.

```
/connect <invite|handle|contact|host:port>   /handle [name|off]   /to <peer>   /peers   /contacts
/name <peer> <name>   /approve [peer]   /revoke [peer]
/safety [peer]   /verify [peer]   /file [-s] <path>... [| caption]   /download <id>   /drop [peer]
/policy anyone|contacts|approved   /status   /quit
```

`/file` sends a file of up to 8 MiB whole. A larger one is offered instead and stays on your disk: the contact sees its name and size, and `/download <id>` (or tapping it in the apps) pulls it in pieces from your node while it runs ([Appendix U](docs/appendix-u-large-files.md)).

**Message requests.** Messages from someone you haven't accepted are kept apart as requests. You accept someone by approving them, dialing their invite, or writing to them. `/requests` lists them, `/accept <peer>` takes them in, `/block <peer>` refuses that sender from then on and deletes the conversation, and `/delete <peer>` discards the request. Strangers can't wear a node down: it holds at most 64 sessions with people you haven't accepted, 4 from one network, and closes each after 5 idle minutes. A request that finds the node full waits with its sender, whose node tries again later (Appendix A, *Limits*). A request keeps at most 20 short messages (2 KiB each, 16 KiB in all); more are dropped, and its sender can send them again once accepted. A new device you're linking still gets in while they're full.

You can also manage contacts outside a session with `threnody contacts | name | approve | revoke | verify | forget`. While a node runs on the same data directory these refuse (it would write its own contacts over the change); use `threnody ctl` or the app instead. Only one node runs on a data directory at a time.

**Metadata protection is on by default.** Every message is padded. Each session also sends one padded frame every 2 s, with cover traffic in the gaps. What you write still goes out at once rather than waiting for the next frame (the node's `pace_messages` is off by default; the apps call it *Hide when I send*, the CLI `--pace`), so an observer can see when you send. Every frame up to the size of an onion cell's is padded to it, about 6.5 kB, so a link looks the same whether it carries short messages, onion circuits or nothing (longer messages and files still show their size). That's roughly 560 MB a day per connected contact, both ways (about 110 MB on mobile data, where the interval is 10 s). Contacts are also reached through two-relay onion circuits first, whenever approved relays make one possible, including when the node reconnects them by itself (after a network change, through the DHT, on the LAN). The first contact back after start-up or a network change (two, if the first is slow to answer) may be dialed directly, so that the circuits have a first hop; so may a contact found on the LAN. Messages left in mailboxes for offline contacts go over such circuits too, so the mailbox doesn't learn who sent them. `--constant-rate-ms N` changes the interval, `--pace` holds what you send for the next frame (slower, but sending then looks like idling), `--no-cover` turns cover traffic off, and `--no-onion` dials directly. Photos, GIFs and videos lose their location, camera and time details before they're sent, and photos, videos and sound files are sent as `photo.jpg`, `video.mp4` and so on instead of the name the phone gave them. HEIC, AVIF and TIFF photos, whose details the node can't remove, aren't sent until converted to JPEG; `--keep-metadata` sends photos and videos as they are. `--policy approved` only accepts mutually approved contacts.

**Anonymous identities.** `threnody persona new <label> [--burn-after 7d]` makes a separate identity, and `threnody --persona <label> run` uses it, listening on none of this machine's addresses (it is reached at its meeting point at a volunteer relay). It has its own keys, contacts and history, and nothing links it to you. `/profile set name …` and `/share <peer> name` choose what each contact sees of your profile; nothing is shared by default. As a persona, `/reveal <peer> <host:port>` proves to that peer who you are, with a signature that can't be taken back. `threnody persona burn <label>` deletes a persona and everything it kept.

While listening, nodes send private UDP beacons that only mutually approved peers can recognise, and reconnect to each other automatically. Neither the beacons nor the listeners tell anyone else who the device is: over Bluetooth, and to connections from the local network, a node answers only contacts that show who they are first, while it is discoverable (whenever an app shows your invite, or for five minutes on request, to add someone new), or while a contact is still on an older version. Connections from the internet are answered as before, since invites and handles bring them. Use `--no-discover` to turn this off. See [Appendix E](docs/appendix-e-discovery.md).

`threnody init` seals the identity key (Argon2id) with a random key kept in the system keyring: the Secret Service on Linux (GNOME Keyring, KWallet, KeePassXC), the Keychain on macOS, or the Credential Manager on Windows. A copy of the data directory is then useless without your unlocked keyring. Without a keyring (say, on a headless server), or with `--no-keyring`, the key is stored unprotected. `threnody keyring on|off|status` moves an existing identity into or out of the keyring. A new key goes into the keyring (under a second, temporary entry) before the identity is sealed with it, and the key that opens the identity stays until the identity on disk is rewritten, so an interruption or a full disk never leaves it sealed under a key no one has; `keyring on` again finishes a change cut short, and does nothing when the keyring's key already opens the identity. `init` and `restore` replace the keyring's key only once the new identity is written. Alternatively, `threnody init --passphrase` seals it with a passphrase you type, and `threnody passphrase` adds, changes or removes it. `$THRENODY_PASSPHRASE` supplies it non-interactively, and so does a file named by `$THRENODY_PASSPHRASE_FILE` or a systemd credential named `threnody-passphrase`.

Text that comes from others (messages, captions, names, file names, group names, Bluetooth device names) is printed with control characters and the invisible characters that reorder text written as visible escapes, and the extra lines of a message indented, so nothing anyone sends can move the cursor, send the terminal escape sequences (such as OSC 52 clipboard writes) or pass for a line from someone else.

**Running as a service.** `threnody run --daemon` runs without a terminal (under systemd, say). It takes commands over an owner-only control socket in the data directory (`$THRENODY_CONTROL` to put it elsewhere) instead of stdin: `threnody ctl /peers`, `threnody ctl /approve <peer>`, and so on. Its log never shows message text, captions, the names of files sent or offered, or the answers to `ctl`. [Running an always-on relay node](docs/relay-node.md) uses this to give phones a relay that's always reachable, wherever they are.

`--tunnel [PORT]` builds WireGuard tunnels to mutually approved peers. Each pair's preshared key comes from its Threnody session, which makes the tunnels post-quantum hybrid. The node keeps `<home>/wireguard/thr0.conf` current: bring the interface up with `sudo wg-quick up …`, then add `--wg-apply` to push changes live. Tunnel peers survive restarts. See [Appendix D](docs/appendix-d-tunnels.md).

### Layout

| Crate | Contents |
|---|---|
| `threnody-core` | Sans-IO protocol: identity and fingerprints, the hybrid KEM, the handshake, the ratchet, the CBOR wire format (via [`const-cbor`](https://crates.io/crates/const-cbor)), padding, and the contact/identity store |
| `threnody-net` | Stream framing, the async handshake driver, and `Node` (sessions, trust policy, approval exchange, constant-rate mode, relays, onion circuits, mailboxes, internet reachability, handles, calls). Sessions run over TCP and QUIC, and the session driver works over any byte stream (Bluetooth, Wi-Fi Direct). |
| `threnody-groups` | MLS groups on openmls with the X-Wing ciphersuite. Credentials are bound to Threnody identities, owners and admins agree on roles in the MLS group context, one owner device commits what they propose, and messages travel as sans-IO fan-out over the 1:1 sessions |
| `threnody-media` | Voice and video call media (WebRTC), carried over a Threnody call |
| `threnody-tun` | A TUN interface from a file descriptor, for userspace WireGuard on Android |
| `threnody-radio` | Linux radio transports, shared by the CLI and the desktop app: Bluetooth LE through BlueZ, and joining Wi-Fi Direct groups through NetworkManager |
| `threnody-ffi` | UniFFI bindings (Kotlin, Swift, Python) for embedding a node in apps; see [its README](crates/threnody-ffi/README.md) |
| `threnody-cli` | The `threnody` binary |
| `threnody-desktop` | A graphical messenger for the Linux desktop (GTK 4, libadwaita) in [`apps/linux`](apps/linux); see [its README](apps/linux/README.md) |

The normative details that the spec deferred are written up in [`docs/`](docs/):

- [Appendix A: handshake](docs/appendix-a-handshake.md)
- [Appendix B: ratchet](docs/appendix-b-ratchet.md)
- [Appendix C: CBOR schemas](docs/appendix-c-wire-format.md)
- [Appendix D: WireGuard tunnels](docs/appendix-d-tunnels.md)
- [Appendix E: private LAN discovery](docs/appendix-e-discovery.md)
- [Appendix F: MLS groups](docs/appendix-f-groups.md)
- [Appendix G: relay circuits](docs/appendix-g-relay.md)
- [Appendix H: offline delivery](docs/appendix-h-offline.md)
- [Appendix I: onion circuits](docs/appendix-i-onion.md)
- [Appendix J: accounts and multiple devices](docs/appendix-j-devices.md)
- [Appendix K: Bluetooth LE transport](docs/appendix-k-bluetooth.md)
- [Appendix L: Wi-Fi Direct link upgrade](docs/appendix-l-wifi-direct.md)
- [Appendix M: anonymous identities and selective disclosure](docs/appendix-m-anonymity.md)
- [Appendix N: reaching contacts across the internet](docs/appendix-n-internet-reachability.md) (0.3.0)
- [Appendix O: zero-knowledge credentials](docs/appendix-o-credentials.md) (0.4.0)
- [Appendix P: volunteer relays and directories](docs/appendix-p-volunteer-relays.md) (0.4.0)
- [Appendix Q: voice and video calls](docs/appendix-q-calls.md) (voice and video between two people, and group calls of up to eight)
- [Appendix R: waking a sleeping device with UnifiedPush](docs/appendix-r-push.md) (opt-in)
- [Appendix S: handles](docs/appendix-s-handles.md)
- [Appendix T: adding contacts by NFC tap](docs/appendix-t-nfc.md)
- [Appendix U: large files](docs/appendix-u-large-files.md) (draft; its first phase, offering files and downloading them in pieces, is in the apps and the CLI)
- [Appendix V: cards](docs/appendix-v-cards.md): contacts, Wi-Fi, places, events and secrets as messages
- [Appendix W: chat themes](docs/appendix-w-themes.md): shared backgrounds, accents and group pictures
- Design notes, not yet built: [telling contacts where to leave messages](docs/design/mailbox-introductions.md), [waking a sleeping phone for a call](docs/design/call-wakeups.md), [the household mailbox's port and ways to avoid it](docs/design/mailbox-port.md)
- [Test vectors](docs/test-vectors/v1.txt), regenerated and checked by `cargo test`
- [Tamarin proofs of the handshake, ratchet, sealed messages, onion hops and device linking](proofs/README.md)

### Spec coverage

| Spec | Status |
|---|---|
| §3.2 Hybrid KEM X25519 + ML-KEM-768 | ✅ X-Wing (draft-11), passes the official vectors |
| §3.2 Ed25519, ChaCha20-Poly1305 + AES-256-GCM, domain-separated KDF | ✅ BLAKE3 KDF; both AEADs negotiated |
| §3.3 FS / PCS ratchet with hybrid PQ updates | ✅ KEM double ratchet with header encryption |
| §3.4 Formal verification | ✅ Tamarin, 61 lemmas: handshake, ratchet, sealed messages, onion hops, device linking and account chains, credentials, relay tokens, and meeting places for invites and handles; `proofs/check.sh` |
| §4.2 Pseudonymous identity, §4.4 fingerprint | ✅ 32-character Crockford Base32 |
| §4.1 Anonymous mode, §4.3 selective disclosure | ✅ anonymous identities (personas) with their own keys, contacts and history, unlinkable to the main identity, optionally burning themselves, revealed only by a signed proof; profiles shared per contact, nothing by default ([Appendix M](docs/appendix-m-anonymity.md)); zero-knowledge credentials: BBS selective disclosure with per-verifier pseudonyms, blind issuance, ML-DSA-signed issuer keys and receipts ([Appendix O](docs/appendix-o-credentials.md)) |
| §4.5 Multi-device | ✅ signed device chains (equal peers, threshold-ready), link codes, revocation, own-device contact sync and history sync (with a backfill for newly linked devices), account-wide offline keys and group invites |
| §5 TOFU, out-of-band invites with pinned fingerprint, QR, safety numbers, mutual approval and revocation | ✅ invite links with several addresses and a DHT meeting place, handles that need no directory ([Appendix S](docs/appendix-s-handles.md)), relay directories ([Appendix P](docs/appendix-p-volunteer-relays.md)), adding contacts by NFC tap ([Appendix T](docs/appendix-t-nfc.md)): Android both ways, iPhone and Linux (PC/SC reader) tapping an Android phone; web-of-trust not yet |
| §6.1 1:1 text + files | ✅ voice and video messages, played in the chat; photos and albums with captions, a *sensitive* flag that shows them covered until opened, and metadata (location, camera, time) stripped from photos, GIFs and videos, and their file names made neutral, before sending by default; including disappearing messages (the timer travels with each message); end-to-end acknowledgements, with resending after a dropped session or a restart; files over 8 MiB offered and pulled in pieces ([Appendix U](docs/appendix-u-large-files.md)); link previews fetched by the sender, cards ([Appendix V](docs/appendix-v-cards.md)) and chat themes ([Appendix W](docs/appendix-w-themes.md)) |
| §6.2 MLS groups | ✅ openmls with the X-Wing ciphersuite; text, files, photos, voice and video messages; owners and admins, with roles every member enforces, a successor and fork repair; encrypted persistence; members forward and hold messages for members who can't be reached directly |
| §6.3 / §11 CBOR, versioning, unknown-field tolerance | ✅ |
| §6.4 Local-first store | ✅ encrypted identity, contacts, groups and message history, including file transfers, synced across an account's devices; passphrase-sealed backups that restore onto a new device ([Appendix C](docs/appendix-c-wire-format.md#backups)) |
| §7 Transports | ✅ TCP/IP and QUIC, reaching contacts across the internet with no server (router port mapping, DHT rendezvous, hole punching, fast recovery after a network change; [Appendix N](docs/appendix-n-internet-reachability.md)), Bluetooth LE (L2CAP, tested phone ↔ laptop), private LAN discovery with auto-connect, multi-hop relay circuits (≤ 3 relays), store-and-forward mailboxes, Wi-Fi Direct upgrade (Android hosts or joins; Linux joins); opt-in UnifiedPush wake-ups instead of an always-on connection on Android: content-free, paced, padded with cover wake-ups, sent by the contacts holding messages ([Appendix R](docs/appendix-r-push.md)), or only by a household's own mailbox through a push server at home (`run --push-allow`, [household mailbox](docs/relay-node.md#a-household-mailbox-with-a-push-server-at-home)); opt-in prompt wake-ups for calls (rings) and mailbox hints that tell chosen contacts where to leave messages |
| §8 WireGuard full-mesh tunnels | ✅ kernel WireGuard on desktops, userspace WireGuard (boringtun) through a VPN interface on Android; PQ PSK from the session; gated on mutual approval; peers kept, encrypted, across restarts |
| §9 Metadata layers | ✅ on by default: padding, constant-rate cover traffic, onion-first routing (≥ 2 relays, fixed-size cells), onion-routed mailbox deposits, each only off when switched off; volunteer relays from subscribed directories (k-of-n listing, Ed25519 + ML-DSA signed), paid with unlinkable rate-limited tokens, entered without revealing who you are ([Appendix P](docs/appendix-p-volunteer-relays.md)) |
| §10 Status indicators | ✅ `/status` |
| §3.1 Platform keystore | ✅ Android: the identity is sealed under an Android Keystore key (StrongBox or TEE). iOS: under a Secure Enclave key (a this-device-only Keychain item without one). Desktop: sealed with a key in the system keyring by default, or a passphrase; 0600 files without either |
| §15 Test vectors | ✅ `docs/test-vectors/v1.txt` |

### Roadmap

0. **Internet reachability (remaining).** 0.3.0 reaches contacts across the internet with no server: sessions over QUIC, rendezvous in the public BitTorrent DHT under keys only the two contacts share, hole punching, and fast recovery that reconnects in under a second when a phone changes network (see [Appendix N](docs/appendix-n-internet-reachability.md)). Since then: router port mapping (UPnP, PCP, NAT-PMP), an always-on relay that a device keeps a session with (`run --anchor`, *Always-on relay* in the apps; see [Running an always-on relay node](docs/relay-node.md)), invite links and handles that meet in the DHT, and meeting points at volunteer relays for devices behind symmetric NAT (many VPNs), which no hole punch reaches. Still to do: tests between two phones, and a way through for two people who are both behind symmetric NAT, share no contact to relay through and use no volunteer relays.
1. **Hardening (remaining).** An external audit.
2. **Groups (remaining).** Member key updates for post-compromise security.
3. **Tunnels (remaining).** The userspace data plane on iOS and unprivileged desktops (Android has it).
4. **Mesh (remaining).** Upgrading to Wi-Fi Direct automatically for large transfers, and a phone-to-phone Wi-Fi Direct test.
5. **Metadata (remaining).** Relays as the usual way to reach a device behind NAT, as onion services are (Appendix N, "Later"; meeting points already do it, but only for devices behind symmetric NAT, anonymous identities and anyone who switches one on), and cover traffic inside circuits.
6. **Mobile (remaining).** An Android app is in [`apps/android`](apps/android), with conversations, chat, files, groups, invites by QR code and link, approval and safety numbers. Its transports have been tested on a Pixel 8a, and it keeps sessions alive in the background with a foreground service, or, if the user chooses, sleeps and is woken through UnifiedPush by the contacts holding its messages ([Appendix R](docs/appendix-r-push.md)). An iOS app is in [`apps/ios`](apps/ios) (SwiftUI) with Android's features except calls, tunnels, Bluetooth and Wi-Fi Direct links, and recording voice and video messages; it receives only while open, as iOS push would need a server that sees every wake-up ([why](apps/ios/README.md#why-no-push-on-ios)). Still to do: calls on iOS, a field test of push wake-ups between two phones, and sending wake-ups through circuits so the push server doesn't see contacts' addresses.

### Development

```sh
cargo test                    # unit, vector, mutation and TCP integration tests
cargo clippy --all-targets
cargo +nightly fuzz run envelope   # see fuzz/README.md
crates/threnody-ffi/bindings.sh    # generate bindings, run the Python binding test
```

### CI and releases

Every push and pull request runs formatting, clippy, the full test suite, the Python binding test, Android builds with and without calls (the second as F-Droid builds it), an iOS simulator build with its unit tests and a dependency advisory check (`.github/workflows/ci.yml`). It also builds and tests on macOS and Windows. Fuzzing and the Tamarin proofs run weekly, and the proofs also run whenever they change.

To release, bump `version` in the workspace `Cargo.toml` and the matching `versionCode` and `versionName` literals in `apps/android/app/build.gradle.kts` (the Android build fails if they differ), add the Android changelog `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` (500 characters at most) and set the version in the F-Droid recipe (`apps/android/fdroid/org.threnody.app.yml`), then push a matching tag:

```sh
git tag -a v0.2.0 -m "Threnody 0.2.0" && git push origin v0.2.0
```

The release workflow runs CI, then publishes a GitHub Release with:
- CLI binaries for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows;
- the Android APK;
- FFI libraries with Python, Kotlin and Swift bindings, including the Android libraries;
- a `SHA256SUMS` file.

Every file carries signed build provenance, so you can check that it was built by this repository's release workflow: `gh attestation verify <file> -R larrydewey/threnody`.

A tag with a suffix (`v0.2.0-rc.1`) makes a pre-release. The APK is signed when the `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` secrets are set; otherwise it is published unsigned.

## License

Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).
