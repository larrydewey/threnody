# Running an Always-On Relay Node

Two phones on mobile data, or behind home routers, often can't open a direct path to each other. When one of them is in the background, it may also not notice for many minutes that the other is looking for it (Appendix N). A node you run on a server with a public address fixes both: each phone keeps a session with it, and when no direct path opens, the phones reach each other through it as a relay circuit (Appendix G).

The relay is an ordinary Threnody identity that is a mutually approved contact of each phone. It is not linked to anyone's account, so it never gets your contacts or message history.

## What it can and can't see

- **It can't read anything.** Sessions through it are end-to-end encrypted between the phones, with their own handshake and ratchet. The relay forwards ciphertext.
- **It does see metadata:** which of its contacts talks to which, when, and how much. That is why you run it yourself. When phones reach each other through an onion circuit with the relay as one of its hops (Appendix I), it sees only the hops next to it.
- **It holds messages for phones that are away.** Being mutually approved with both sides, it is one of their mailboxes (Appendix H): it keeps sealed messages for a phone (at most 100 and 16 MiB per phone, for up to 14 days, encrypted in its state) and delivers them when the phone connects. It can't open them. A sender that deposits through an onion circuit stays hidden from it; one that deposits directly doesn't.
- **Its address is in your invite to it.** Anyone with that invite can try to connect. Only contacts you approve can use it as a relay, and with `--policy approved` nobody else gets a session at all.

## What you need

- A small Linux server with a public IPv4 address (IPv6 too, if possible): 1 vCPU and 512 MB of memory are plenty. Pick a region near the people using it, since every relayed packet goes through it.
- TCP and UDP port 7450 open to the internet, in the provider's firewall as well as the server's.
- systemd 250 or newer, for encrypted credentials (any current distribution).

Traffic: each connected phone sends a padded frame every 10 seconds in each direction (cover traffic), roughly 110 MB a day per phone. A relayed voice call adds about 25 MB an hour, and video a few hundred MB an hour.

## 1. Install the binary

Download `threnody-<version>-x86_64-unknown-linux-gnu.tar.gz` (or `aarch64-…` for ARM servers) from the GitHub release, then:

```sh
tar xzf threnody-*-linux-gnu.tar.gz
sudo install -m 755 threnody-*/threnody /usr/local/bin/threnody
```

## 2. Create the service user and identity

```sh
sudo useradd --system --home-dir /var/lib/threnody --shell /usr/sbin/nologin threnody
sudo install -d -o threnody -g threnody -m 700 /var/lib/threnody
sudo -u threnody env THRENODY_HOME=/var/lib/threnody threnody init --passphrase
```

Servers have no desktop keyring, so the identity key is sealed with a passphrase instead (at least 8 characters). Without `--passphrase`, `init` stops with an error when there is no keyring, rather than store the key unprotected; `--no-keyring` asks for that explicitly. Store the same passphrase as an encrypted systemd credential. Only this machine's systemd can decrypt it, and the service gets it at start without it ever sitting in a plain file:

```sh
sudo mkdir -p /etc/credstore.encrypted
sudo systemd-creds encrypt --name=threnody-passphrase - /etc/credstore.encrypted/threnody-passphrase
# type the passphrase, Enter, then Ctrl-D (a trailing newline is ignored)
```

The node also reads a passphrase from `$THRENODY_PASSPHRASE`, or from the file `$THRENODY_PASSPHRASE_FILE` names, if you'd rather manage it yourself. Either takes precedence over the systemd credential.

## 3. The service

`/etc/systemd/system/threnody.service`:

```ini
[Unit]
Description=Threnody always-on relay
After=network-online.target
Wants=network-online.target

[Service]
User=threnody
Group=threnody
Environment=THRENODY_HOME=/var/lib/threnody
LoadCredentialEncrypted=threnody-passphrase:/etc/credstore.encrypted/threnody-passphrase
ExecStart=/usr/local/bin/threnody run --daemon --listen [::]:7450 --policy approved \
    --constant-rate-ms 10000 --no-discover
Restart=on-failure
RestartSec=5

StateDirectory=threnody
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @swap @reboot
SystemCallErrorNumber=EPERM
ProtectProc=invisible
ProcSubset=pid
PrivateUsers=yes
RemoveIPC=yes
KeyringMode=private
DevicePolicy=closed
CapabilityBoundingSet=
UMask=0077
# A share of a 512 MB server: a leak or a flood restarts the service
# rather than waking the kernel's OOM killer. Raise both on a larger one.
MemoryMax=400M
TasksMax=256

[Install]
WantedBy=multi-user.target
```

- `--daemon` runs without a terminal and takes commands over a control socket, `/var/lib/threnody/control.sock` (owner-only), through `threnody ctl`.
- `--listen [::]:7450` takes IPv6 and IPv4 on TCP and QUIC (UDP).
- `--policy approved` gives sessions only to contacts you approved (see step 4 for adding the first ones).
- `--constant-rate-ms 10000` keeps cover traffic on, but at the rate phones use on mobile data, so the relay doesn't cost them more than any other contact. It hides when the link is idle, not when something passes: what the relay carries goes on at once. Add `--pace` to hold it for the next frame as well, so passing traffic looks like idling, at the cost of up to 10 s more per message through the relay.
- `--no-discover`: there is no LAN to announce on.
- The node parses what strangers send, during the `/policy anyone` window in step 4 too, so the unit gives it as little as it needs. It runs as its own user in a user namespace of its own (`PrivateUsers`), sees only its own processes (`ProtectProc`, `ProcSubset`), can make only the system calls an ordinary service makes (`SystemCallFilter`; nothing privileged, no changing resource limits, priorities or mounts), has no devices or capabilities, and is held to 400 MB and 256 threads. It still binds port 7450, lists the network interfaces over netlink, reads its credential and makes its control socket. `PrivateUsers=` with `LoadCredentialEncrypted=` needs systemd 250 or later (Debian 12, Ubuntu 22.10 and later); on an older one, leave `PrivateUsers=yes` out. `systemd-analyze security threnody` lists what is left: this unit scores 1.1 ("OK"), the one before 3.0. Before 2.0.0 the unit had no system call filter, memory or task limit.

The log (`journalctl -u threnody`) shows sessions and events, but never message text, captions, the names of files sent or offered (only who sent one, its size and its id), or the answers to `threnody ctl`. Names and other text that come from others are written with control characters escaped, so nothing anyone sends can add lines to the log.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now threnody
sudo ufw allow 7450/tcp && sudo ufw allow 7450/udp   # or your firewall's equivalent
```

A shorthand for the commands below:

```sh
alias tctl='sudo -u threnody env THRENODY_HOME=/var/lib/threnody threnody ctl'
```

## 4. Add each phone

For each phone that should use the relay (yours, your partner's, any other device):

1. Let new devices in while you add them: `tctl /policy anyone`.
2. Print the relay's invite, with the server's public addresses (comma-separated, an IPv6 address in brackets and first):
   `sudo -u threnody env THRENODY_HOME=/var/lib/threnody threnody invite '[<public-ipv6>]:7450,<public-ip>:7450'`
   The link also carries a key (`?r=…`) naming a meeting place in the DHT, where the running node keeps its current addresses (Appendix S, *Invite links*), so the invite still works if the server's address changes. The running node reads a new key only when it starts, so after the first `threnody invite`, run `sudo systemctl restart threnody` once.
3. On the phone, scan the QR code (or open the `threnody://…` link). The relay shows up as a new contact.
4. On the server, find the phone and approve it:
   `tctl /contacts`, then `tctl /approve <fingerprint>`.
5. On the phone, open the relay's chat and tap **Approve**. Approval has to be mutual for relaying.
6. Compare safety numbers (`tctl /safety <fingerprint>` against the phone's) and mark it verified on both sides (`tctl /verify <fingerprint>`).
7. When every phone is in: `tctl /policy approved`. Sessions the new policy refuses, from anyone who connected while it was open, end at once. Revoking a contact under this policy ends its session too.

`tctl /peers` lists live sessions; each phone should be there. `tctl /help` lists every command.

## 5. Use it on the phones

On each phone, open Settings › Connections › **Always-on relay** and choose the relay contact. On the Linux app it's Settings › **Always-on relay**. The iOS app has no such setting yet. The setting applies to the main identity only: an anonymous identity's address stays its own. The device then keeps a session with the relay at all times, in the background too, and redials it within seconds when the network changes. Calls and messages go through it whenever no direct path opens, and a call that starts through it moves to a direct path if the two devices can open one.

The setting's title says whether the relay is connected right now. On the server, `tctl /peers` lists every device that is.

## A household mailbox with a push server at home

A household can run this node at home instead of on a rented server, as its mailbox, next to a push server of its own that only helpers at home can post to. Phones then sleep and are woken by the mailbox through that push server ([Appendix R](appendix-r-push.md), *A household's own push server*). Nothing changes for anyone else: the defaults stay as they are, and contacts outside the household still refuse a private push address.

1. **Run the push server on the mailbox's machine, its helper ingest on loopback only** (Nyrralis's push server: `127.0.0.1:8471`, endpoints `/wp/<token>`). Phones reach it through the household's own gateway, never through an open port. The endpoint each phone hands out must be the address the mailbox uses, `http://127.0.0.1:8471/wp/<token>`, with the phone's Web Push keys: the push server refuses unencrypted wake-ups.
2. **Let the mailbox wake devices there.** Add `--push-allow http://127.0.0.1:8471/wp/` to `ExecStart` in step 3. That is the only private push server the node then takes endpoints on: one on another port, host or path is still refused, and so is a name outside the list that resolves into the home network. Leaving the flag out clears the list at the next start. Plain `http://` is taken only on loopback, written as an IP address (`127.0.0.1`, `[::1]`) or as `localhost` itself, and the mailbox then connects only to loopback addresses; a name such as `push.localhost` is refused, since some resolvers send it to DNS. A push server elsewhere on the home network needs `https://` with a certificate from a public authority; the mailbox reaches its name at any address but a link-local one. An IP address is the safer entry: a name is only as trustworthy as whoever answers for it in DNS.
3. **Everyone approves the mailbox, and the mailbox approves everyone** (step 4), and the members approve each other. A mailbox takes a direct deposit only when it is mutually approved with both the writer and the recipient, which a household where everyone approves the mailbox always is.
4. **On each phone**, choose the mailbox under Settings › Connections › **Who can wake this phone**, then turn on **Wake up with UnifiedPush** with the household's push distributor (household builds offer it at once). The phone's push address goes to the mailbox only. If the phone gave its address to every contact before, it asks the distributor for a new one, so the old one stops working. If that fails, the app says the old one may still work. Until the mailbox is chosen, or if the distributor gave no Web Push keys, the phone refuses to hand the address out, says why under *Who can wake this phone*, and stays connected.

   **Check that the mailbox took it.** The mailbox answers each phone's push address: it took it, or refused it (Appendix R, *The holder's answer*). Under **Who can wake this phone** the phone shows *Not confirmed yet* until the answer comes, then *Confirmed: the mailbox took this phone's wake-up address* or *Wake-ups won't work: the mailbox refused …*. A refusal means no `--push-allow` entry matches (or one has a typo); the phone then stays connected, since nothing can wake it. If you change `--push-allow` so that it no longer matches, the mailbox tells the connected phones at once. A mailbox of an older version never answers: the phone then stays at *Not confirmed yet* and sleeps as before, so check the mailbox's log instead: `journalctl -u threnody` shows `push endpoint from <fingerprint> refused: …`, and `<fingerprint> can be woken through its push server` once it took it.

5. **Calls that wake a sleeping phone.** Choosing the mailbox in step 4 asks whether calls may wake the phone (the app also asked once at first run), and whether to tell contacts outside the household to leave messages there (step 6); both can be changed later under Settings › Connections. A household member calling a sleeping phone then asks the mailbox to wake it at once, without the random delay of other wake-ups (Appendix R, *Rings*); the woken phone connects and the call rings. The mailbox keeps the count: at most 12 rings an hour, and 20 wake-ups an hour with everything else, counted over any hour while the mailbox keeps running (a restart starts its count again). Any contact of the mailbox may ask it to ring a phone that allows rings, not only that phone's own contacts; the answer never says whether the phone was online. The setup says what that costs: the push server can tell over time which wake-ups are for calls, and in a small household the mailbox learns who is calling whom.
6. **Optional: contacts outside the household.** Add `--meeting-point` to `ExecStart` and subscribe the node to a relay directory (`tctl /dir add <link>`), so the mailbox keeps a meeting point at a volunteer relay. On each phone, the household-mailbox setup (or **Where contacts leave messages** under Settings › Connections) names the mailbox and the contacts to tell. Those contacts then leave messages for that phone at the mailbox when they can't reach it, through a circuit to the meeting point, with a key that works only for that phone (Appendix H, *Mailbox hints*): for messages, and for ringing it if the phone allows rings. They use it only when they can't reach the phone or any mailbox they share with it (one that is offline right now counts as out of reach). The mailbox stops taking a key 14 days after it made it, and replaces it for the phone sooner, so hints renew while the phone keeps in touch. Taking a contact off the list, or blocking or removing one, ends every hint as soon as the phone next reaches the mailbox. The mailbox learns no more than from any message left without a sender; the contacts learn its meeting point, never the home address. If the phone later moves to another mailbox, the setup asks about hints again.

What each part then sees:

- **The push server** sees wake-ups from the mailbox only, over loopback: never a contact's address.
- **The mailbox** sees, as before, who in the household writes to whom when a deposit is direct, which is usual in a small household (an onion circuit to the mailbox needs two other live contacts), when, and roughly how large. It can't read anything.
- **Contacts outside the household** never get the push address, so they can't wake the phones themselves. What they write waits in a mailbox they share with the recipient, at the household's mailbox if the phone gave them a hint (which wakes the phone as for any deposit, and can ring it for a call), or until the phone next connects.
- **Push mode gives up the constant cover traffic** that hides when someone is messaging. The app says so where push is turned on.

**The one open port.** Phones away from home reach the mailbox on TCP and UDP port 7450, which has to be forwarded to it. It is the household's one deliberate exception to "no public entrance", besides the gateway itself: it answers a Threnody handshake from anyone (which tells them the mailbox's identity key, Appendix A), and with `--policy approved` gives a session only to approved contacts. Left to itself, the node also asks the router to forward the port (UPnP, PCP, NAT-PMP; Appendix N, section 0). At home, add `--no-portmap` to `ExecStart`, so that the node never opens the port by itself, and set up the forward yourself: the node still keeps its address in the DHT, so the phones' invite to it keeps working when the home address changes. (`--no-rendezvous` would also stop that.) Ways to avoid the port altogether are in [`design/mailbox-port.md`](design/mailbox-port.md).

## Updating

Replace `/usr/local/bin/threnody` with the new release's binary and run `sudo systemctl restart threnody`. Phones reconnect within seconds.
