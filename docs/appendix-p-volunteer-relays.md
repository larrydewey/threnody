# Appendix P: Volunteer Relays and Directories (v1)

Status: specified here, modelled in [`proofs/relay_tokens.spthy`](../proofs/README.md), implemented in `threnody-core::directory`, `threnody-net::anon`, `threnody-net::volunteer` and `threnody-net::onion`. Fulfils spec §5.1 (optional directories) and §9 layer 2 ("onion / multi-hop routing through volunteer or user-run nodes"). It closes the gaps Appendix I ("contacts-only relays") and Appendix M (a persona's network address) left open. Its volunteers also host the meeting points that reach devices behind symmetric NAT on both ends (Appendix N, section 6; *Meeting points* below).

Onion circuits (Appendix I) can only use relays that are your own approved contacts, and a new user or a new persona has few or none. Volunteer relays carry circuits for strangers. Directories tell users which volunteers exist. Anonymous tokens (Appendix O) pay for each circuit, so relays can limit abuse without learning who is asking.

```
A ─anonymous link─▶ V1 ─anonymous link─▶ V2 ─anonymous link─▶ C
     fresh identity      (V1's identity)      (V2's identity)
```

## Roles

- **Directory.** An identity that lists volunteer relays and signs the list with its issuer keys (Appendix O). It also issues relay tokens. Anyone can run one. There are no built-in directories.
- **Volunteer relay.** A node that registers with directories and carries strangers' circuits when they pay with a token from one of them. Off by default.
- **Client.** Subscribes to directories and builds circuits through their relays. With at least one subscription this is on by default (it can be switched off). Subscriptions are the user's choice: nothing is subscribed by default.

Personas can be clients but never relays or directories, since both publish an identity with an address.

Front ends: the CLI volunteers with `--volunteer-relay` and runs a directory with `--serve-directory`. The Linux desktop app does both from Preferences → Volunteer relays. Both review relays before listing them unless the operator turns review off (`--no-review-relays`, or the switch in the app). Volunteering is refused up front when an address breaks the descriptor rule below (1–8 `host:port`s, each at most 64 bytes, no whitespace). Stopping a directory deletes its state (`directory-server`), so it doesn't resume at the next start; its clients are then told "not a directory", as for an offline one, and keep their tokens until they expire.

## Anonymous links

A link to a relay or directory isn't a contact session. Its initiator's first frame is the bytes `threnody anonymous link v1` instead of the first handshake message. After that, the usual handshake (Appendix A) and an encrypted session run, with the node's cover traffic. Neither side becomes the other's contact, and the app hears nothing about it. Only `AppMessage::Onion` (kind 10) and `AppMessage::Directory` (kind 22) are processed on such a link; anything else is ignored.

- **Clients dial with a fresh identity** for every link to a directory and every circuit's first hop. The far end learns an address, never who is dialing.
- **Relays dial onward as themselves**, since their identity is public anyway.
- **Limits.** A node holds at most 1024 inbound anonymous links, 16 from one address (an IPv6 address by its /64). A link counts from the moment its `MAGIC` frame arrives, while its handshake is still running. An idle outbound link closes after 2 minutes, an idle inbound one after 10; a link that carries a circuit, a directory request or a meeting point isn't idle.
- **Features.** The `Hello` on an anonymous link always carries the full feature set, even where the node withholds some bits from its contacts, so the link doesn't tell builds apart.

## Relay descriptors

```
Descriptor = { 0: 1, 1: identity (32), 2: [* addr tstr] (1–8, each ≤ 64), 3: published_ms,
               4: expires_ms, 5: Ed25519(identity, KDF("… relay descriptor", identity,
               le64(published), le64(expires), le64(count), addr…)) }
```

A descriptor lives at most 48 hours; relays register a fresh one every 6 hours, valid 24 hours. Addresses are `host:port` for TCP.

## Directory documents

```
Document = { 0: 1, 1: issuer_id (32), 2: published_ms, 3: valid_until_ms,
             4: [* Descriptor bstr] (≤ 1024), 5: sig_ed (64), 6: sig_mldsa }
d        = KDF("… directory document", issuer_id, le64(published), le64(valid_until),
               le64(count), Descriptor…)
sig_ed   = Ed25519(issuer identity, d)
sig_mldsa = ML-DSA(issuer, d, ctx "threnody directory")
```

A document is accepted only if:

- its `issuer_id` is the subscription's;
- both signatures verify against the subscription's pinned issuer key, so forging one takes breaking Ed25519 and ML-DSA;
- it isn't published in the future (10 minutes of skew allowed);
- it hasn't expired, and it was valid for at most 48 hours.

Every descriptor in it must verify too. A directory re-signs its document every 30 minutes, or when its relays change. Each document is valid 6 hours.

## Links and subscribing

```
threnody-dir://<issuer_id, 52 Crockford base32 symbols>@<host:port>
```

To subscribe, a client dials the address over an anonymous link and asks for the directory's issuer key. It checks two things: that the key's id is the one the link pins, and that the node it reached holds that key's identity. Then it fetches the document and its tokens. A link pointing at another directory's address is refused. Clients refresh subscriptions every 30 minutes.

**Selection.** A client uses a relay only when at least `k` of its subscribed directories list it in a current document. By default `k` is 1 with one subscription and 2 with more (`--directory-threshold`). A directory that lists Sybil relays then gains nothing unless another subscribed directory lists them too. Of the matching descriptors, the newest is used.

## Relay tokens

A relay token is a presentation (Appendix O) of a credential with schema `threnody/relay-access/1`, no attributes, and `expires_day` = the day it is for:

```
RelayToken = { 0: epoch (day), 1: slot (u16 < 64), 2: Presentation }
context    = "threnody relay token v1" || relay identity || le32(epoch) || le16(slot)
binding    = KDF("… relay token binding", e_pub)        the hop's ephemeral X-Wing key
```

- **Issuing.** A client asks each directory for credentials for today and tomorrow, over a fresh anonymous link. A directory issues at most 8 per day to one network (an IPv4 /24 or an IPv6 /56), and at most 64 per day to one wider network (an IPv4 /16 or an IPv6 /40), so someone holding a /48 can't collect 8 for each of its 256 /56s. It learns an address, which says nothing about the circuits the credential later pays for.
- **Spending.** For each circuit through a volunteer relay, the client picks an unused slot for that relay and day. The resulting pseudonym is the same whenever that slot is reused, and unrelated across slots, relays and days. A relay accepts a token if all of these hold:
  - it is for this relay;
  - it is for today or yesterday, and its credential is for that same day (`expires_day` = epoch) and has no attributes. A credential valid on other days too would pay for their slots as well, and an attribute count, which every presentation shows, could mark one client's circuits; clients refuse such credentials from a directory too;
  - it is bound to the CREATE's `e_pub`;
  - a directory this relay is registered with issued it;
  - its pseudonym hasn't been seen this epoch. Relays keep the pseudonyms of today and yesterday in encrypted state, so restarting doesn't let a spent slot pay again. New pseudonyms are saved together a second after the first of them (`relay-seen-recent`), and folded into the whole set (`relay-seen`) every 256, so a circuit never waits for the disk and a busy relay doesn't rewrite the whole set for each one. Shutting down saves at once; a relay that crashes may forget the last second's.

  So one credential opens at most 64 circuits per relay per day, and the relay learns nothing else about it. A relay checks at most 120 tokens per neighbour per minute, since each check costs pairings; over anonymous links, where identities are free, per neighbour network (a /24 or a /56). Tokens paying for a meeting point's `Listen` (Appendix N, section 6) count against the same budget; before 2.0.0 they had none, and one link could keep a relay's threads busy checking them. Since 2.0.0 a relay checks tokens on worker threads, two at a time, and answers the CREATE or `Listen` when its check is done, so many networks' tokens at once slow paid circuits down but never stall the circuits, directories and meeting points the relay already carries. At most 256 checks wait; past that a token is treated as missing (a CREATE goes on unpaid).
- **Clients** keep the credentials and used slots in encrypted state (`relay-wallet`). Used slots are never reused, and credentials older than yesterday are dropped.
- **Versions.** Since 2.0.0 tokens carry the new presentation format (Appendix O, *Before 2.0.0*). A relay before 2.0 can't check them, nor a 2.0 relay theirs, so each treats the other's token as missing: the CREATE goes on unpaid, and the hop can't extend, and a meeting point's `Listen` isn't registered. Until relays upgrade, a client's volunteer path through one of the other version fails, and it falls back as under *Paths* below. Relay credentials still work between versions, as issuance didn't change: a directory of either version can pay for circuits through relays of the client's version. Relays before 2.0 accept forged tokens (Appendix O), so anyone can ride them for free.

## Circuits

Appendix I changes as follows:

```
OnionMsg CREATE gains  ? 7: token bstr
EXTEND data          = to (20) || e_pub (1216) [ || flags (1) [|| u16 len || addr] [|| u16 len || token] ]
                       flags: 1 address present, 2 token present
```

Without the optional part, EXTEND is exactly Appendix I's.

- **Who may create.** Any neighbour may CREATE a hop, but a hop may EXTEND only if it is *full*: the CREATE came from a mutually approved contact's session (as before), or carried a valid token. Other hops may only end there, with BEGIN (a session to that node, subject to its accept policy) or DEPOSIT (Appendix H, rate-limited). This is how a destination accepts the last relay's circuit without being a relay itself. A node carries at most 4096 hops for strangers (any hop not created over a mutually approved contact's session, whether it came over an anonymous link or a stranger's ordinary session), at most 256 of them from one network (a /24 or a /56), and tears down any hop that hasn't extended or begun a stream within 120 s (Appendix I), so idle hops can't fill the space.
- **Meeting points.** A volunteer also listens for meeting points (Appendix N, section 6): `Listen` registers a cookie on an anonymous link, and an EXTEND with flag `4` (`EXTEND data` then carries `u16 len || cookie` after the token) goes down that link. Any hop may extend to a meeting point, paid or not, and only there; at most 30 a minute toward one cookie from one carrier (the neighbour, or over an anonymous link its network).
- **Extending.** A hop a mutually approved contact created extends as before to a live, mutually approved contact. A volunteer relay may also dial the EXTEND's address over an anonymous link, pinned to `to`, and send CREATE with the EXTEND's token. A hop that is full only because it was paid extends only that way: a stranger's circuit never goes on to the relay's contacts, who relay for their own contacts alone, and an EXTEND naming one can't be used to ask whether someone is the operator's contact and online. Non-volunteers never dial addresses for others. The address must be public (a name is looked up, and every address it has must be): never loopback, private, carrier-NAT, link-local (where cloud metadata services live) or multicast, unless the relay itself serves at a loopback or private address (tests, a community network), when it also dials ones of that kind, link-local still excepted. A dial in flight counts as the hop's one extension; a relay dials at most 32 addresses at once, and one hop may ask for at most 3 in its life. Before 1.1.0 a paying stranger could have a relay open any number of connections to anything it could reach, its own network included, and time them. A directory probing a relay's descriptor (below) dials only addresses of the same kinds.
- **Paths.** A client tries circuits in this order: two contact relays (Appendix I), then two volunteer relays. Then it dials directly, then uses relay circuits (Appendix G). A volunteer path is entered over an anonymous link with a fresh identity: `V1` (paid), then `V2` (paid, by address), then the destination (by its last known address). The two volunteers are picked from different networks when possible. Anonymous mailbox deposits (Appendix H) use the same fallback. Circuits over volunteers allow 20 s for the first hop and 40 s for each extension (60 s overall when reached automatically), since cover traffic on every link may space messages (with pacing on, Appendix C, *Padding*).

## Registering

```
DirMsg = { 0: op, 1: id u64, ? 2: IssuerKey, ? 3: Document, ? 4: epoch, ? 5: commitment,
           ? 6: Issued, ? 7: Descriptor, ? 8: status, ? 9: reason tstr }
op: 1 get key, 2 key, 3 get document, 4 document, 5 token request, 6 token,
    7 register, 8 registered (status 1 listed, 2 pending review), 9 refused
```

A node answers at most 12 requests per anonymous link per minute and ignores the rest: every answer, a document or key of several kilobytes, waits for the link's cover ticks, so a stream of tiny requests would otherwise pile answers up without end. An anonymous link holds at most 1024 waiting cells of one circuit and 4096 waiting messages in all. A volunteer's links carry many people's circuits, so when a link is that far behind, the circuit with the most cells waiting is torn down (in both directions, its waiting cells dropped) and the link carries on; only a link filled by directory messages alone is closed.

A volunteer registers with every subscribed directory over an anonymous link, as itself. The directory checks that the descriptor verifies and is current, and accepts at most 8 registrations per network per day. It then dials one of the descriptor's addresses over a fresh anonymous link, expecting the relay's identity. Only a relay that answers is listed, and by default only after the operator's review (`/directory list <relay>`), so a flood of self-registered relays can't fill the list. `--no-review-relays` lists relays as soon as they answer. Review used to be opt-in (`--review-relays`); that flag is still accepted, for older service files, and does nothing. A directory restarted without `--no-review-relays` reviews new registrations; relays it already listed stay listed.

## Running one

```sh
threnody run --listen 0.0.0.0:7450 --serve-directory dir.example.org:7450      # prints the link
threnody run --listen 0.0.0.0:7450 --volunteer-relay relay.example.org:7450    # then /dir add <link>
threnody run                                                                    # /dir add <link>, then as usual
```

## What this protects, and what it doesn't

- **Against a single relay.** The entry relay sees the client's address but neither its identity nor the destination. The middle relay sees two relays. The last relay sees the destination and the middle relay. The destination sees the last relay's address, and authenticates the client end to end.
- **Sybil relays.** A directory vouches for reachability only. The threshold `k` and the user's choice of directories are the defence. A user who subscribes to a single directory trusts it not to list colluding relays.
- **Directories see addresses** of clients fetching documents and tokens. They don't see identities, or which relays or destinations those clients use.
- **Global adversary** (spec §2.3). As in Appendix I, an observer of every link could correlate circuits by timing. Cover traffic applies on every anonymous link but not inside circuits, and pads its frames to at least an onion cell's size (Appendix C, *Padding*). Unless pacing is on (*Hide when I send*, off by default), the cells a link carries go out as they come rather than on its ticks, so their timing shows.
- **Reachability.** Volunteers must accept TCP at the addresses they publish. Destinations reached through volunteers need a TCP address the last relay can dial, or a meeting point at a volunteer (Appendix N, section 6); others are reached through contact relays or rendezvous (Appendix N).
- **Tokens and quantum adversaries.** Tokens are BBS presentations (Appendix O). A quantum adversary could forge them and so ride relays for free. That would cost relays bandwidth, not users' anonymity.
