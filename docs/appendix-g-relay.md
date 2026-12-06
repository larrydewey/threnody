# Appendix G: Relay Circuits (v1)

Status: implemented in `threnody-net::relay`, with `/relay` and fallbacks in the CLI. Fulfils spec §7.3 ("multi-hop routing among approved devices") and §7.4 ("any node MAY act as a relay … for other approved nodes"). Store-and-forward to offline peers is not part of circuits; see Appendix H.

## Model

A circuit is a chain of links between neighbours, each with a circuit id local to that link. Each relay stores only `(P, c) ↔ (Q, d)`.

The endpoints run the ordinary Threnody handshake (Appendix A) and ratchet (Appendix B) *over* the circuit. Relayed sessions are therefore authenticated end to end, forward-secret and post-quantum hybrid, just like direct ones.

Every relay message travels inside the ratchet of the link it crosses, so the end-to-end ciphertext is wrapped once more per hop.

```
A ──ratchet(A,B)──▶ B ──ratchet(B,C)──▶ C
   [ Data(c1, ratchet(A,C) frame) ]       [ Data(c2, same frame) ]
```

## Messages

These are carried as `AppMessage::Relay` (Appendix C, kind 7):

```
RelayMsg = { 0: op, 1: circ u64, ? 2: dest fingerprint (20), ? 3: ttl, ? 4: nonce (16), ? 5: frame }
op: 1 Open   2 Opened   3 Refused   4 Data   5 Close
```

Destinations are fingerprints, so anyone whose fingerprint you know (for example from an invite link) can be reached. The originator pins that fingerprint against the identity authenticated in the end-to-end handshake.

## Opening a circuit

1. **The originator** sends `Open { circ, dest, ttl = MAX_TTL - 1, nonce }` to each mutually approved neighbour with a live direct session in turn, until one answers `Opened`. Circuit ids are random.
2. **A relay** receiving `Open` from `P` first checks five things, and replies `Refused` if any fails:
   - `P` is mutually approved with it.
   - `ttl ≤ 3`.
   - `P` has fewer than 64 circuits open through it, counting `Open`s from `P` still looking for a path.
   - `circ` is not already in use on the link with `P`: neither a circuit open through it nor an `Open` of its own to `P` still waiting for an answer.
   - It has never seen this `nonce` before. Nonces are remembered for 10 minutes, which breaks loops.

   It then extends the circuit:
   - If it is the destination, it binds the circuit to a new session and answers `Opened`.
   - Otherwise, if it has a live direct session with a mutually approved contact whose fingerprint is `dest`, it opens to that contact with `ttl = 0`.
   - Otherwise, if `ttl > 0`, it tries each other mutually approved neighbour with `ttl - 1`, depth-first.

   It answers `Opened` once a next hop accepts, or `Refused` when none does. It waits for each next hop's answer at most 5 s for every relay that hop may still add, plus 5 s (`OPEN_TIMEOUT × (ttl + 1)`); the originator waits 20 s per first hop.
3. **On `Opened`**, the originator starts the handshake as initiator over the circuit. The destination accepts as responder and applies its normal accept policy; a stranger arriving this way takes one of its stranger places (Appendix A).
4. **Data** frames are forwarded hop by hop. `Close` tears down both halves at every relay, and so does the loss of any underlying link or a failure to pass a frame on. `Data` for a circuit a node doesn't know is answered with `Close`. At an endpoint, at most 64 MiB of frames may wait for the session to read them (`RELAY_BUDGET`); a peer sending faster has the circuit closed. When the circuit goes, so does the end-to-end session.

The default `MAX_TTL` of 3 allows up to three relays between the endpoints.

## Policy

- **Who relays.** A node relays only between its own **mutually approved** contacts, and accepts circuits only from mutually approved neighbours. Relaying therefore follows existing trust, and strangers can't use a node as an open proxy.
- **No nesting.** Relayed sessions never carry relay traffic themselves.
- **No tunnel offers.** WireGuard tunnel offers are sent only on direct sessions. Once a tunnel exists, its packets can still ride a relayed session when the tunnel's own UDP path is blocked (Appendix D, *Over the session*).

## Metadata

Relays learn who the destination is (its fingerprint), which neighbour a circuit came from, and when and how much traffic flows. Message contents stay hidden, and so does everything inside the end-to-end ratchet: headers, counters and keys. Hiding the communicating pair from relays requires layered (onion) encryption of the `Open` request. That belongs to the onion-routing layer of spec §9 (Appendix I), not to these circuits.

## Transports

Circuits are made of sessions, and a session can run over any link: TCP, Bluetooth LE (Appendix K), or anything an app bridges in through `attach_link`. A phone that only has a Bluetooth link to a laptop can therefore reach peers the laptop reaches over IP. The relay forwards between its Bluetooth session and its TCP session like any other pair.

`Node::reach(addr, pin)` first tries an onion circuit to `pin` (Appendix I), or volunteer relays toward `addr` (Appendix P), when those are on and possible; then `addr` directly; then a circuit to `pin`. A wrong identity at `addr` ends the attempt rather than falling back. When onion routing is on and a contact is reached directly or through a relay circuit instead, the app is told (`Event::Fallback`, Appendix I). `Node::reach_peer(peer)` reuses a live session, or else calls `reach` with the contact's last address. `Node::reconnect_peer(peer)`, which apps call in the background on start and when the network comes back, does the same with onion circuits first (Appendix I, *Background reconnection*). Apps use these through the FFI:

- `connect` accepts an invite link, a handle (Appendix S), a contact or a bare fingerprint, and falls back to relays. An invite link goes through `Node::reach_invite`: onion circuits, then every address in the link, then the meeting place its key names, then relays (Appendix S, *Invite links*).
- `send_text` and the other sends try to reach a peer that has no session (`reach_peer`, for up to 15 s) before falling back to sealed mailbox delivery.

Tested with a Pixel 8a linked to a laptop only by Bluetooth. The phone opened the invite of a second node listening on the laptop's `127.0.0.1`, an address the phone cannot reach. The session ran end to end through the laptop, and messages went both ways.

## CLI

- **`/relay <contact|fingerprint|invite>`** opens a relayed session.
- **`/connect <contact|invite>`** falls back to relays when the direct dial fails or no address is known. For an invite, the relay goes to the fingerprint in the link, after its addresses and its meeting place (Appendix S).
- **Group fan-out** holds a message for a member it can't deliver or forward (Appendix F), and tries a relay circuit to that member meanwhile.
- **`/peers`** shows `relay through <neighbour>` for relayed sessions.

## Not yet done

- Bandwidth-aware or shortest-path route selection. The current search is depth-first in session order.
