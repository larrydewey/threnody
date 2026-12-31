# Design note: the household mailbox's port, and ways to avoid it

Status: design note. The exception is documented in [`relay-node.md`](../relay-node.md) (*A household mailbox with a push server at home*); the alternatives are not implemented.

## The exception

A household mailbox at home has to be reachable by the household's phones wherever they are, so that a phone writing from mobile data can leave a message with it and a woken phone can collect its messages. Today that means **TCP and UDP port 7450** forwarded from the home router to the mailbox's machine. It is the one deliberate exception to "the home has no public entrance besides its gateway". It is separate from the push server, which has no entrance at all.

What the port does:

- **Anyone can start a handshake.** A Threnody responder reveals its identity key to whoever initiates (SIGMA-I, Appendix A, *Identity hiding*); only connections from local addresses must first show they are a mutually approved contact. So a port scan that speaks Threnody learns that the address runs Threnody and the mailbox's identity key.
- **Only approved contacts get a session.** With `--policy approved`, a handshake from anyone else ends in a refused session. The handshake and frame parsers it exposes are fuzzed and mutation-tested, and the systemd unit in `relay-node.md` confines the process.
- **Strangers are bounded** before approval matters (Appendix A: 64 stranger sessions, 4 per network, paced reads), and anonymous deposits need a deposit-key tag (Appendix H).
- **The node may open it by itself.** With internet reachability on (the default), the node asks the router to forward its port (UPnP, PCP, NAT-PMP; Appendix N, section 0). At home that creates a public entrance without anyone deciding to. `--no-portmap` turns off only that, and keeps the DHT records that keep an invite link working when the home address changes. (`--no-rendezvous` turns off both, so a household that uses it needs a stable address or a dynamic DNS name in the invite.)

## Alternatives that avoid the port

### 1. Reach the mailbox through the household's gateway (Ostium)

Put the mailbox behind an Ostium sidecar, like every other home service, listening on loopback only. Household phones reach it through the gateway by its home name, with the gateway's zero-trust checks on every connection.

- **Removes the port** for the household. Revoking a device at the gateway also cuts it off from the mailbox.
- **Needs a byte stream through Ostium.** A Threnody session is a long-lived, two-way stream (TCP, or QUIC over UDP). Ostium relays HTTP bodies today and plans streaming (track 2a); a session needs a CONNECT-style or WebSocket stream, held while the phone is awake. Threnody's session driver already runs over any byte stream, so the phone side is small: dial the home name through the system's routing.
- **TCP only**, unless the gateway carries UDP: no QUIC, so no QUIC datagrams for call media relayed through the mailbox (calls between household members go direct or over the stream).
- **Household phones only.** Contacts outside the household can't reach the mailbox this way, which matches the default: only the household approves it. Outsiders would use option 2 (see [`mailbox-introductions.md`](mailbox-introductions.md)).
- **The lease question.** Reaching the mailbox while the phone is locked (after a wake-up) is a background action; the gateway's policy would have to allow it under a device lease, as it allows listening for push.
- **Nyrralis only.** Upstream Threnody doesn't depend on Ostium; nothing changes there.

### 2. A meeting point at a volunteer relay

The mailbox keeps a meeting point at a volunteer relay (Appendix N, section 6), making only outbound connections. Phones, and contacts given a mailbox hint, reach it through a circuit that ends at the relay. (Built for hints: `run --meeting-point`, Appendix H, *Mailbox hints*.)

- **Removes the port** for everyone, outsiders included, and never shows anyone the home address.
- **Depends on volunteer relays** (a subscribed directory), adds a relay hop of latency, and the relay sees the mailbox's address (not who talks to it).
- **Already built** for devices behind symmetric NAT and anonymous identities; a mailbox would keep one always, as the apps' *I'm behind a VPN* switch does.

### 3. A relay on a rented server, with the mailbox at home dialing out

The household's mailbox at home keeps a session with a node on a rented server (the original `relay-node.md` deployment), and phones reach the mailbox through that node as a relay circuit.

- **Removes the home port**; the server's port 7450 is open instead, away from home.
- **Costs a server**, and that node sees which household devices talk through it and when (it is the household's own).

### 4. Hole punching only

Phones and the mailbox find each other in the DHT and punch through both NATs (Appendix N), with no forward.

- **No configuration**, but it fails behind symmetric NAT on either side and takes seconds to minutes on a fresh network: too unreliable for a 45-second wake-up target on its own. Today it already runs alongside the forwarded port.

## Recommendation

- **Now (household step 1):** keep port 7450 as the documented exception, forwarded by the household itself, with `--policy approved`, `--no-portmap` and the hardened unit.
- **Next:** option 1 for household phones once Ostium carries a session stream, which removes the port for the household case; option 2 for contacts outside the household together with mailbox hints. With both, the port can close.
