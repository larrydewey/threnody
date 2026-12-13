# Appendix A: Hybrid Handshake (v1)

Status: implemented in `threnody-core::handshake`. Fills in spec §3.2's "exact pattern to be specified in the detailed crypto appendix".

## Primitives

| Role | Choice |
|---|---|
| KEM | X25519 + ML-KEM-768 with the X-Wing combiner (draft-connolly-cfrg-xwing-kem) |
| Signature | Ed25519, strict verification (`verify_strict`), weak keys rejected |
| AEAD | ChaCha20-Poly1305 (preferred) or AES-256-GCM, negotiated |
| Transcript hash / KDF | BLAKE3 in `derive_key` mode, length-prefixed inputs |

### Hybrid KEM

```
pk = pk_M (1184) || pk_X (32)                     1216 bytes
ct = ct_M (1088) || ct_X (32)                     1120 bytes
ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
```

This is X-Wing exactly as specified in draft-connolly-cfrg-xwing-kem-11: a private key is a 32-byte seed expanded with SHAKE256, and encapsulation uses a 64-byte `eseed`. The implementation passes all three test vectors from the draft's Appendix C (`crypto/xwing-draft-11-vectors.txt`). In addition, parsing a public key runs the FIPS 203 §7.2 modulus check, and an all-zero X25519 output is rejected.

### KDF

```
KDF(label, p0, p1, ...) = BLAKE3-derive_key(label, le64(|p0|) || p0 || le64(|p1|) || p1 || ...)
```

Labels have the form `threnody v1 <date> <purpose>`, where the date is when the label was introduced (`2026-10-03` for every label in this appendix). Most are listed in `crypto/kdf.rs`; a few live beside the protocol that uses them (`rendezvous.rs`, `handle.rs`, `invite.rs`, and the beacon tag's in `discovery.rs`). This appendix writes labels by their purpose alone: `"session root"` stands for `"threnody v1 2026-10-03 session root"`.

## Messages

```
I -> R  HS1 = { 0: [suite, ...], 1: e_I }
R -> I  HS2 = { 0: suite, 1: ct, 2: sealed_R }
I -> R  HS3 = { 0: sealed_I }
```

Each one travels in the envelope from Appendix C.

The initiator offers both suites, ChaCha20-Poly1305 (1) first. The responder takes the first suite in its own order (ChaCha20-Poly1305, then AES-256-GCM) that the offer contains, and refuses an offer of more than 16 suites, or of none it supports.

### Transcript

`T` is an incremental BLAKE3 hash in `derive_key` mode with the transcript label (`"handshake transcript"`). `absorb(name, data)` appends `le64(|name|) || name || le64(|data|) || data`.

```
absorb("protocol", "threnody/1")
absorb("offer",    offered suite bytes)          -- HS1
absorb("e_i",      e_I)
absorb("suite",    [suite])                       -- HS2
absorb("kem_ct",   ct)
h2 = T
absorb("sealed_r", sealed_R)
h3 = T
absorb("sealed_i", sealed_I)                      -- HS3
session_id = T
```

### Keys

```
(ss, ct)       = Encap(e_I)                       -- responder
k_R || k_I     = KDF("handshake traffic keys", ss, h2)   (64 bytes)
root           = KDF("session root", ss, session_id)
exporter       = KDF("exporter secret", ss, session_id)
export(ctx)    = KDF("exported key", exporter, ctx)
```

Each handshake AEAD key encrypts exactly one message, so the nonce is fixed at zero.

`export(ctx)` gives both ends the same session-bound secret for a context, in the spirit of the TLS exporter (RFC 8446 §7.5). It keys LAN discovery (Appendix E), rendezvous recovery slots (Appendix N) and WireGuard preshared keys (Appendix D).

### Payloads

```
sealed_R = AEAD(k_R, nonce 0, ad = h2, { 0: id_R, 1: sig_R, 2: rk_R })
sig_R    = Sign(id_R, L("responder signature") || L(h2) || L(id_R) || L(rk_R))

sealed_I = AEAD(k_I, nonce 0, ad = h3, { 0: id_I, 1: sig_I })
sig_I    = Sign(id_I, L("initiator signature") || L(h3) || L(id_I) || L(""))
```

`L(x) = le64(|x|) || x`. `rk_R` is the responder's first hybrid ratchet public key (Appendix B).

## Properties and rationale

- **Post-quantum confidentiality.** Every session key depends on the hybrid shared secret, so an attacker has to break both X25519 and ML-KEM-768 to read traffic. Authentication is classical (Ed25519), as spec §3.2 allows. A later version can add ML-DSA through the major version.
- **Mutual authentication (SIGMA-I).** Each side signs a transcript hash that covers both ephemeral contributions, the negotiated suite and the full offer. A signature replayed from another session fails because `h2` and `h3` are fresh, and a suite downgrade fails because the offer is part of the signed transcript.
- **Key confirmation.** Each side's identity payload can only be decrypted with keys derived from `ss`.
- **Identity hiding.** Both identities are encrypted. The initiator's identity stays hidden from active attackers. The responder's identity is revealed to whoever initiates, which is inherent to SIGMA-I. On Bluetooth links, and to TCP and QUIC connections from local addresses, the responder therefore answers only an initiator that has first shown it is a mutually approved contact (an admission frame keyed by the pair's discovery key, Appendices K and E), unless it is discoverable or has contacts on older versions. Connections from public addresses, which bring invites and handles, are answered for anyone, as before. This holds only if the initiator checks the responder before sending HS3: when it dialed for a particular fingerprint (an invite, a stored contact, a relayed or onion route, a hole punch) and a different identity answers, it closes the connection without sending HS3, so an impostor at the dialed address never learns who was calling.
- **Forward secrecy.** The ephemeral hybrid key is discarded once the handshake finishes.
- **Policy is out of band.** The handshake only reports the peer's identity. Deciding whether to trust it (TOFU, a pinned fingerprint from an invite, or approved-only) is up to the caller (`threnody-net::node`).

## Limits

Anyone who can reach a listener can start a handshake, and each one holds a socket until it finishes or times out (15 s). A node runs at most 256 inbound TCP handshakes at once, 16 from one source; an IPv6 source counts by its /64. Radio links (Bluetooth, Wi-Fi Direct) have no address to tell callers apart, so they share one allowance of 16, kept apart from TCP's so that load from the internet can't shut out the local fallback. A Bluetooth link takes its place only once it has shown it is a contact (Appendix K, *Admission*), or sent its HS1 while the listener answers anyone, and has 5 s for each of those first frames. Over the limit a connection is closed at once. If accepting fails (usually because the process is out of file descriptors), the listener pauses for 100 ms instead of trying again at once. QUIC has its own limits (Appendix N, *Security*). These limits end with the handshake: a session it starts is not counted here.

Sessions with strangers are limited on their own, since under the `Anyone` accept policy a peer could otherwise make a fresh identity for each connection and hold one session, and one socket, per identity for good. A stranger is a peer we haven't accepted, that isn't one of our devices and isn't mutually approved. A node holds at most 64 stranger sessions at once, at most 4 from one network (an IPv4 address or an IPv6 /64, as above; radio links count as one network). The check comes after the handshake, over TCP, QUIC and radio links alike: past the limit the session is refused and closed straight away. A stranger's session also ends after 5 minutes without application traffic in either direction (cover traffic and heartbeats don't count). Accepting the stranger, or approving each other, lifts both at once. Nothing changes on the wire, so 0.17 peers see a refusal as a session that closed. A sender whose messages are left unacknowledged that way, by a peer that isn't mutually approved, dials again after 30 s, then twice as long each time up to 30 minutes, 20 times at most (about 8 hours). So a message request gets through once a place is free. Sessions with accepted contacts, own devices and mutually approved peers are never counted or expired. A stranger whose session arrives through a relay or onion circuit (Appendices G and I) takes one of the same places, counted against the network of the anonymous link it came over or, failing that, of the neighbour that carried it: before 1.1.0 circuits weren't counted, which let anyone with an anonymous link hold thousands of sessions under fresh identities. Every stranger that completes a handshake also leaves a message request behind, and at most 256 are kept: past that, the one least recently heard from (one without a live session first) is deleted with its conversation, as if the user had. Otherwise fresh identities could grow the contact book, which every probe and beacon is checked against, without bound. What one request keeps is bounded too (since 2.0.2): each text at most 2 KiB (longer ones are cut, with an ellipsis), quotes at most 200 characters, no link-card pictures, at most 20 messages and 16 KiB in all (texts, file names and captions, quotes and cards counted), with file offers' captions cut the same way. Messages past those bounds are acknowledged but neither stored nor shown, now or after the request is accepted: the sender can send them again then. A request's sender can't edit, react to or pin anything, and its read receipts are ignored (we sent it nothing to read). Its texts, file offers and deletions are stored at most 10 a second across all requests (bursts of 30). Of that pace, the senders behind one source (an IPv4 address or an IPv6 /64, as for stranger sessions) share at most 2 a second (bursts of 3), and those in one wider network (an IPv4 /24, an IPv6 /48) at most 4 a second (bursts of 6). Identities cost nothing, so everyone behind one relay shares one relay's share (1 a second, bursts of 3), and relayed requests together take at most 6 a second (bursts of 12): four relays empty that burst and six hold its rate. One sender on a popular relay that anonymous strangers use slows every stranger behind that relay to 1 request a second between them; their requests wait, none is lost. Requests whose source isn't known (from a mailbox) share 5 a second (bursts of 10), and requests' deletions of their own messages a share of the same size of their own. Any cap on the whole pace can be taken by enough networks: sending from addresses in three /24s (or two /48s) can hold the 10 a second, and in five or more empty the burst too, putting other requests off until they stop. File offers count as texts do, against the same shares. Only what is stored counts: a copy already here, a request past its bounds or a deletion naming none of its messages takes nothing (before 2.0.2 each took a place, so one stranger could keep every other's first message out). A text over that pace that came over a session is kept by the session (at most 8, and 256 KiB, each as a request stores it) and taken once the pace allows, while the session goes on (one too large for what is left of that is kept as a request stores it); acknowledged only then, it stays with its sender meanwhile, who sends it again if the session ends. Offers over the pace stay unacknowledged with their senders, who send them again later; texts that came through a mailbox are tried again a second later (at most 64 waiting at once), offers are dropped. A stranger's session is also read at a pace: at most 10 frames a second (bursts of 20 for its start), and beyond a reserve of its own (10 frames, refilled at one every 5 s) from a budget of 100 frames a second all strangers share; while it takes part in a call with us, at most 80 frames a second (bursts of 80) of its own instead (before 2.0.2 a call lifted the pace altogether). Frames past it wait unread. Anonymous links have limits of their own (Appendix P). Mailbox deposits come from mutual neighbours or over onion circuits, and anonymous links (Appendix P) have their own limits, so neither uses these places. A new device of ours linking with a link code (Appendix J) is a stranger until it shows the code inside its session, so while a code is out (10 minutes, or until used) up to 4 sessions past the limit, 2 from one network, are let in for it. Each must have become one of our devices within 30 s, or it ends. Strangers filling every place can't keep the user from adding a device that way, though one flooding the node at that very moment could take those 4 places too.

Contacts are bounded in what they can make a node hold, too. A session may have at most 4096 messages waiting to go out (queued, or held for cover ticks); past that it ends, and what the peer was owed and hadn't acknowledged goes again with the next session. Sessions with our own devices are exempt (history sync can queue more). A circuit's end (Appendices G and I) holds at most 4 MiB of onion cells, or 64 MiB of relayed frames, for the session behind it to read; a far end sending faster than that has the circuit torn down. Before 1.1.0, an approved contact that never read its side could make a node queue without end.

## Not yet done

- Tamarin models of identity hiding in general (needs observational equivalence) and of suite negotiation. [`proofs/radio.spthy`](../proofs/README.md) proves that a responder that requires admission (on Bluetooth, or to local addresses) answers, and so reveals its identity to, only initiators holding a discovery key it shares. Secrecy, forward secrecy, KCI resistance, hybrid security and mutual authentication are already proved in [`proofs/handshake.spthy`](../proofs/README.md).
