# Threnody Protocol Specification

**Version:** 1.0 (wire protocol major version 1, minor version 0; see [Appendix C](docs/appendix-c-wire-format.md))  
**Date:** 2026-12-06 (first issued 2026-10-03)  
**Status:** Formal Design Specification (Closed). Implemented by the Rust reference implementation, release 2.0.0; where it does not yet do what this document asks, the text says so.  
**License:** This specification is released under the Apache License 2.0.  
**Copyright:** Public domain dedication of the protocol design intent; implementations remain under their own licenses.

---

## Abstract

Threnody is a cross-platform protocol and application for encrypted, metadata-resistant communication. It combines:

- End-to-end encrypted 1:1 messaging and large-group/channel communication (MLS)
- Automatic full-mesh WireGuard-style tunnels between mutually approved devices
- Opportunistic multi-transport mesh networking (Bluetooth, Wi-Fi Direct, cellular, Wi-Fi, and any other available link)
- Strong post-quantum hybrid cryptography
- Layered metadata protection against global adversaries
- Hybrid identity model supporting anonymity, pseudonymity, and selective disclosure
- Fully decentralized operation by default with optional trusted introducers/directories

The protocol is transport-agnostic, local-first, and designed so that all payload traffic travels only through encrypted channels. The reference implementation language preference is Resid (where platform support exists) with Rust as the practical cross-platform fallback. The reference implementation is written in Rust (Section 12.1).

This document is a closed formal specification: every major design decision has been resolved. Implementers are expected to follow the normative requirements exactly.

---

## 1. Introduction

### 1.1 Goals

- Provide high-assurance encrypted messaging and real-time connectivity across desktop (macOS, Linux, BSD, Windows) and mobile (iOS, Android) platforms.
- Support automatic discovery and multi-path mesh networking among approved devices while keeping all communication encrypted.
- Offer automatic full-mesh encrypted tunnels (WireGuard-compatible) between mutually approved devices.
- Minimize metadata leakage even against a global passive + active adversary.
- Support large dynamic groups via the Messaging Layer Security (MLS) protocol.
- Allow users to operate fully anonymously, pseudonymously, or with selective disclosure of identity attributes.
- Remain fully open-source and auditable under a permissive license.

### 1.2 Non-Goals

- Remote hardware attestation (Secure Enclave / TPM / Keystore remote attestation is explicitly out of scope).
- Centralized identity or mandatory phone-number registration.
- Built-in lawful-intercept or exceptional-access mechanisms.
- Guaranteeing delivery or connectivity when no path exists between devices.

### 1.3 Terminology

- **Device**: A single running instance of a Threnody implementation (phone, laptop, etc.).
- **Identity**: A long-term cryptographic identity (see Section 4).
- **Approved peer**: A remote identity that has been mutually accepted for full mesh / tunnel participation.
- **Transport**: Any underlying link (Bluetooth LE, Wi-Fi Direct, IP, etc.).
- **Overlay**: The encrypted messaging and tunnel layer that sits above all transports.
- **MLS Group**: A Messaging Layer Security group used for large multi-party communication.

---

## 2. Threat Model

Threnody defines three nested threat models. Security properties are stated relative to each.

### 2.1 Casual Adversary
- Local network observer
- Malicious Wi-Fi access point
- Curious service provider on any single path

**Properties required**: Confidentiality and integrity of all payload; basic authenticity of peers.

### 2.2 Targeted Adversary
- Active network attacker who can modify, inject, or drop traffic on some paths
- Compromise of a minority of user devices
- Ability to run malicious introducer or directory nodes

**Properties required**: All Casual properties + forward secrecy, post-compromise security where feasible, resistance to key-compromise impersonation, and ability to revoke compromised devices.

### 2.3 Global Adversary
- Passive and active observer of the entire network
- Ability to correlate timing, volume, and destination patterns across all links
- Ability to operate a large fraction of relay / mesh nodes

**Properties required**: All Targeted properties + strong metadata protection (who communicates with whom, when, and how often) when the user enables the corresponding protection layers.

The protocol does **not** claim protection against a global adversary who can also compromise a majority of a user’s own devices simultaneously or who can break the underlying post-quantum assumptions.

---

## 3. Cryptographic Design

### 3.1 Design Principles

- Post-quantum hybrid cryptography from day one.
- Follow current IETF / CFRG recommendations for hybrid KEMs and messaging as of late 2026.
- Prefer algorithms with mature implementations and clear security proofs.
- All long-term secrets protected by the platform’s best available keystore (Secure Enclave, StrongBox, TPM, etc.) when present; software fallback otherwise.

### 3.2 Concrete Ciphersuites (Normative)

The specification pins the following. [Appendix A](docs/appendix-a-handshake.md) gives the exact constructions.

- **Hybrid KEM**: X25519 + ML-KEM-768 with the X-Wing combiner (draft-connolly-cfrg-xwing-kem-11).  
  The shared secret is SHA3-256 over both shared secrets, the X25519 ciphertext and public key, and a fixed label. MLS groups use openmls's X-Wing ciphersuite (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`), which follows an earlier draft ([Appendix F](docs/appendix-f-groups.md)).
- **Signatures**: Ed25519 (primary), with strict verification. ML-DSA-65 (FIPS 204) signs beside Ed25519 where a signature must stay unforgeable against a quantum adversary: credential issuer keys and receipts ([Appendix O](docs/appendix-o-credentials.md)) and relay directories ([Appendix P](docs/appendix-p-volunteer-relays.md)). Handshake authentication is Ed25519 only; a post-quantum signature there may be added later via versioning.
- **AEAD**: ChaCha20-Poly1305 or AES-256-GCM. Both MUST be supported. The handshake negotiates one: the responder takes the first suite in its own preference order that the initiator offers. The reference implementation offers both and prefers ChaCha20-Poly1305. Files kept at rest use XChaCha20-Poly1305 ([Appendix C](docs/appendix-c-wire-format.md)).
- **Hash / KDF**: BLAKE3 in `derive_key` mode, with versioned labels and length-prefixed inputs. SHA3-256 and SHAKE256 appear only inside X-Wing. HKDF-SHA256 is used only where an outside standard requires it: the MLS ciphersuite, and Web Push message encryption (RFC 8291, [Appendix R](docs/appendix-r-push.md)). Passphrases are stretched with Argon2id.
- **Handshake framework**: a three-message SIGMA-I handshake with the X-Wing KEM in place of Diffie-Hellman ([Appendix A](docs/appendix-a-handshake.md)).

All symmetric keys derived from the handshake MUST use a domain-separated KDF.

### 3.3 Forward Secrecy and Post-Compromise Security

- 1:1 channels use a double ratchet with header encryption, its Diffie-Hellman step replaced by an X-Wing KEM step, so every step is a hybrid PQ update ([Appendix B](docs/appendix-b-ratchet.md)).
- MLS groups provide their own epoch-based forward secrecy. MLS gives post-compromise security only to members whose leaf keys change, and Threnody members don't yet send key updates (only the coordinator's leaf key changes, with each commit; other members change theirs only when a group is upgraded for roles). Until they do, a compromised member stays compromised until it is removed (Appendix F, "Member key updates").
- WireGuard tunnels rekey with WireGuard's own handshakes, and take a new preshared key from each Threnody session ([Appendix D](docs/appendix-d-tunnels.md)).

### 3.4 Formal Verification

Critical components (handshake, ratchet, MLS integration points, group key derivation) SHOULD have machine-checked proofs (Tamarin, ProVerif, or equivalent) where feasible. The Tamarin models in [`proofs/`](proofs/README.md) cover the handshake, the ratchet, sealed messages for offline delivery, onion hops, device linking and account chains, credentials, relay tokens, and meeting places for invites and handles; its README lists each lemma and the property it proves. MLS itself is not modelled here.

---

## 4. Identity Model

Threnody supports three complementary identity modes. A single device MAY present different modes to different peers.

### 4.1 Anonymous Mode
- Ephemeral or frequently rotated identifiers.
- No long-term linkability across sessions unless the user explicitly links them.
- Suitable for maximum privacy.
- The reference implementation provides this as anonymous identities (personas) with their own keys, contacts and history ([Appendix M](docs/appendix-m-anonymity.md)).

### 4.2 Pseudonymous Mode
- Stable long-term Ed25519 (and optional PQ) key pair.
- Fingerprint or short cryptographic identifier used as the primary handle.
- No forced binding to real-world identity.

### 4.3 Selective Disclosure Mode
- Attribute-based or zero-knowledge style credentials: BBS credentials with selective disclosure and per-verifier pseudonyms ([Appendix O](docs/appendix-o-credentials.md)).
- User controls exactly which attributes are revealed to which peers. Profiles are shared per contact, nothing by default ([Appendix M](docs/appendix-m-anonymity.md)).

### 4.4 Identity Representation

- Primary identity is the long-term public verification key (Ed25519).
- Short fingerprint for human verification: 160 bits derived from the identity key, shown as 32 Crockford Base32 characters in groups of four. Two identities also have a 60-digit safety number, the same on both sides.
- Optional human-memorable handles, never required. The reference implementation needs no directory for them: a handle carries a code bound to its owner's key and is found through encrypted, rotating records in the public Mainline DHT, which only someone holding the handle can locate ([Appendix S](docs/appendix-s-handles.md)).

### 4.5 Multi-Device

The strongest practical multi-device model compatible with MLS and the identity system will be used. Requirements:

- Cryptographic binding of devices to the identity.
- Easy addition and revocation of devices.
- No single point of failure if the “primary” device is lost (preference for threshold or equal-peer models where feasible).

[Appendix J](docs/appendix-j-devices.md) specifies the design: each device keeps its own key, and an account groups equal devices under a signed, hash-linked chain of changes to its device set, with a signature threshold.

---

## 5. Trust Establishment and Approval

### 5.1 Discovery Methods (all complementary)

1. Out-of-band: QR codes, invite links, NFC, safety numbers, shared secrets, physical exchange. In the reference implementation an invite link (`threnody://FP[@addr,…][?r=KEY]`) pins the inviter's fingerprint, lists up to four of its addresses, and, when internet reachability is on, carries a key naming a DHT meeting place where the inviter keeps its current addresses ([Appendix S](docs/appendix-s-handles.md#invite-links)). Handles (Section 4.4) serve the same purpose for someone who can only type or say a short name. Two devices can also add each other by tapping (NFC): the reader gets the other's invite link and gives back only its fingerprint, both encrypted to a one-time X-Wing key ([Appendix T](docs/appendix-t-nfc.md)).
2. Optional public directories / introducers (rate-limited, anti-scraping). Not implemented: the reference implementation has no directory of people. Handles need none (Section 4.4), and the directories it does have list volunteer relays, not users ([Appendix P](docs/appendix-p-volunteer-relays.md)).
3. Social / web-of-trust encrypted introductions. Not implemented yet. A contact card ([Appendix V](docs/appendix-v-cards.md)) can pass on someone's invite link or handle, as forwarding the link would, but nothing vouches for it.

### 5.2 Trust Lifecycle

- **Discovery**: Trust-on-first-use (TOFU) allowed for initial contact.
- **Full mesh / WireGuard participation**: Explicit mutual cryptographic approval required from both sides.
- **Revocation**: Immediate and easy. Revocation propagates through the mesh and MLS groups according to the group’s policy.

Safety-number style continuous verification MUST be supported and encouraged.

---

## 6. Messaging Layer

### 6.1 1:1 Messaging

- Double-ratchet (or equivalent) with hybrid PQ key updates ([Appendix B](docs/appendix-b-ratchet.md)).
- Support for text, files, and future media. The reference implementation also has voice and video messages, files too large for one message ([Appendix U](docs/appendix-u-large-files.md)), cards ([Appendix V](docs/appendix-v-cards.md)) and voice and video calls ([Appendix Q](docs/appendix-q-calls.md)).
- Disappearing messages as an optional policy.

### 6.2 Large Groups and Channels

- Messaging Layer Security (MLS) as defined by the IETF.
- Support for large dynamic membership.
- Admin and membership control semantics defined by the application layer on top of MLS ([Appendix F](docs/appendix-f-groups.md)).

### 6.3 Message Format

- All application messages encoded in **CBOR** ([Appendix C](docs/appendix-c-wire-format.md)).
- Explicit version field and extensibility tags (Section 11 says how the reference implementation does both).
- Strict semantic versioning of the protocol.
- Unknown fields must be ignored for forward compatibility (with documented exceptions for security-critical fields).

### 6.4 History and Sync

- Local-first storage.
- Optional encrypted multi-device sync ([Appendix J](docs/appendix-j-devices.md)).
- User-controlled encrypted backups (no plaintext ever leaves the user’s devices unless the user explicitly exports it; [Appendix C](docs/appendix-c-wire-format.md#backups)).
- Local search, within one conversation or across all of them. Search runs over history decrypted in memory; implementations MUST NOT write a plaintext search index to disk.
- Scheduled sending is local to the sending device; scheduled messages are stored encrypted, are not synced or backed up, and are indistinguishable on the wire from messages sent by hand.

---

## 7. Transport and Mesh Layer

### 7.1 Design

- Transport-agnostic messaging core.
- Pluggable backends for every available physical or virtual link.
- Automatic discovery of nearby approved devices.
- Multi-path, multi-hop routing among approved devices.
- **All payload traffic MUST travel only through encrypted channels.** Cleartext is forbidden on any transport.

### 7.2 Supported Transports (non-exhaustive)

- Bluetooth Low Energy / Classic
- Wi-Fi Direct / Wi-Fi Aware
- IP (Wi-Fi, cellular, Ethernet)
- Any future link that can carry datagrams or streams

The reference implementation carries sessions over TCP and QUIC ([Appendix N](docs/appendix-n-internet-reachability.md)), Bluetooth LE L2CAP channels ([Appendix K](docs/appendix-k-bluetooth.md)) and Wi-Fi Direct ([Appendix L](docs/appendix-l-wifi-direct.md)). Bluetooth Classic and Wi-Fi Aware are not implemented.

### 7.3 Mesh Routing

The formal design will specify a multi-path, multi-hop system that prioritizes:

- Encrypted channels only
- Metadata protection
- Resilience and scale

A hybrid approach (local gossip / direct paths + structured overlay or onion-style multi-hop for wider reach) is expected. The normative requirement is that it remains secure under the Global adversary model when the corresponding protection layers are enabled. The appendices give the algorithms: private LAN discovery ([Appendix E](docs/appendix-e-discovery.md)), relay circuits through approved contacts ([Appendix G](docs/appendix-g-relay.md)), store-and-forward mailboxes ([Appendix H](docs/appendix-h-offline.md)), onion circuits ([Appendix I](docs/appendix-i-onion.md)), reaching contacts across the internet with no server ([Appendix N](docs/appendix-n-internet-reachability.md)), and volunteer relays ([Appendix P](docs/appendix-p-volunteer-relays.md)).

### 7.4 Built-in Connectivity

Any Threnody node MAY act as a relay or path provider for other approved nodes. This is designed to support large-scale mesh networking without mandatory central infrastructure.

---

## 8. WireGuard-Style Full-Mesh Tunnels

### 8.1 Behavior

- Once two devices have mutually approved each other, they automatically attempt to establish a WireGuard-compatible encrypted tunnel. In the reference implementation this happens only while the user has tunnels turned on (off by default).
- Full mesh: every pair of mutually approved devices should be able to form a direct tunnel when network conditions allow.
- Tunnels are used for both messaging traffic and general IP connectivity between the devices (user-configurable). In the reference implementation tunnels carry IP traffic between devices' overlay addresses only; messaging stays on Threnody sessions ([Appendix D](docs/appendix-d-tunnels.md)).

### 8.2 Key Management

- Tunnel keys derived from the same long-term identity material and ephemeral handshakes used by the messaging layer.
- Automatic rekeying and rotation.
- Seamless fallback to the overlay messaging path when a direct tunnel is unavailable. In the reference implementation only userspace WireGuard (Android) falls back this way; kernel WireGuard on desktops does not ([Appendix D](docs/appendix-d-tunnels.md), *Over the session*).

---

## 9. Metadata Protection Layers

Users can enable any combination of the following (all optional, all layered):

1. **Padding + cover traffic + constant-rate sending** where feasible.
2. **Onion / multi-hop routing** through volunteer or user-run nodes.
3. **Local-first preference**: prefer Bluetooth / Wi-Fi Direct / local mesh to avoid exposing traffic to the global Internet.

The protocol must make the current protection level visible to the user.

In the reference implementation padding is always applied, and constant-rate cover traffic and onion-first routing are on by default, each until switched off ([Appendix C](docs/appendix-c-wire-format.md), *Padding*; [Appendix I](docs/appendix-i-onion.md)).

---

## 10. User Experience Requirements (Protocol Support)

The protocol and reference clients MUST support:

- QR-code, NFC, and link-based contact addition with safety-number verification.
- Seamless multi-device linking and revocation.
- Group and channel creation with clear administrative controls.
- One-tap or automatic local mesh joining among already-approved devices.
- Clear, persistent indicators of:
  - Active transport(s)
  - Whether a WireGuard tunnel is up
  - Current metadata-protection level

---

## 11. Serialization and Versioning

- Primary encoding: **CBOR**
- Every top-level message carries an explicit protocol version.
- Extensibility via CBOR tags and reserved fields.
- Semantic versioning of the protocol (MAJOR.MINOR.PATCH).
- MAJOR version increments indicate breaking changes; implementations MUST reject unknown major versions for security-critical messages.

In the reference implementation every frame is an envelope carrying the major and minor version (1 and 0 today); every envelope type is security-critical, so an unknown major version is rejected, and the minor version is read but not acted on. Extensions so far have been new map keys, which older readers ignore, and new message kinds and features, announced by feature bits in each side's `Hello` ([Appendix C](docs/appendix-c-wire-format.md)). No CBOR tags are used.

---

## 12. Implementation Guidance

### 12.1 Language

- Protocol is language-agnostic.
- Preferred reference implementation language: **Resid** (larrydewey/Resid) where the target platform is supported, because of its security model (no ambient authority, signed provenance) and performance characteristics.
- Practical cross-platform fallback: **Rust** (including mobile via appropriate frameworks).
- The reference implementation is written in Rust ([`crates/`](crates/)): the protocol core, networking, MLS groups, calls and a command-line client. The Android (Kotlin) and iOS (Swift) apps reach it through UniFFI bindings (`threnody-ffi`); the Linux app is Rust with GTK 4.

### 12.2 Open Source

- Fully open source.
- Preferred license for reference code: Apache 2.0 or MIT.

### 12.3 Platform Support

Simultaneous cross-platform development is the goal. Shared core logic is mandatory.

The reference implementation has apps for Android, iOS and Linux, and the command-line client. macOS, BSD and Windows have no app yet. Not every feature is on every platform; the appendices say where one is missing.

---

## 13. Compliance and Legal Stance (Non-Normative)

- Threnody is designed for maximum user privacy and security.
- No backdoors, no exceptional access, no intentional weaknesses.
- The protocol itself stores no user data on any server by default.
- Implementers are solely responsible for compliance with local law, export regulations, age-appropriate design rules, and data-protection regulations in the jurisdictions where they distribute software.
- Data-minimization is a core design principle.

---

## 14. Performance Targets (Non-Normative)

The following are goals, not hard requirements:

- 1:1 message latency over a direct path: < 100 ms under good conditions.
- Group message fan-out should scale reasonably with MLS.
- Cover traffic and padding overhead should be user-configurable and clearly communicated (battery and bandwidth impact).
- Local mesh discovery should complete within a few seconds when devices are in radio range.
- Battery impact of background mesh maintenance should be minimal when the user has not enabled aggressive cover traffic.

---

## 15. Document Structure and Future Work

This document is the top-level formal specification. The detailed appendices are in [`docs/`](docs/):

- [Appendix A](docs/appendix-a-handshake.md): the hybrid handshake (X-Wing, SIGMA-I), its key schedule, and the limits on handshakes and strangers' sessions
- [Appendix B](docs/appendix-b-ratchet.md): the hybrid double ratchet with header encryption
- [Appendix C](docs/appendix-c-wire-format.md): CBOR schemas for every frame and message, padding, stream framing, local storage, app lock, erasing and backups
- [Appendix D](docs/appendix-d-tunnels.md): WireGuard full-mesh tunnels and their key derivation
- [Appendix E](docs/appendix-e-discovery.md): private LAN discovery
- [Appendix F](docs/appendix-f-groups.md): MLS groups (the MLS integration profile)
- [Appendix G](docs/appendix-g-relay.md): relay circuits
- [Appendix H](docs/appendix-h-offline.md): offline delivery (prekeys, sealed messages, mailboxes)
- [Appendix I](docs/appendix-i-onion.md): onion circuits
- [Appendix J](docs/appendix-j-devices.md): accounts and multiple devices
- [Appendix K](docs/appendix-k-bluetooth.md): Bluetooth LE transport
- [Appendix L](docs/appendix-l-wifi-direct.md): Wi-Fi Direct link upgrade
- [Appendix M](docs/appendix-m-anonymity.md): anonymous identities and selective disclosure
- [Appendix N](docs/appendix-n-internet-reachability.md): reaching contacts across the internet
- [Appendix O](docs/appendix-o-credentials.md): zero-knowledge credentials
- [Appendix P](docs/appendix-p-volunteer-relays.md): volunteer relays and directories
- [Appendix Q](docs/appendix-q-calls.md): voice and video calls
- [Appendix R](docs/appendix-r-push.md): waking a sleeping device with UnifiedPush
- [Appendix S](docs/appendix-s-handles.md): handles and invite links
- [Appendix T](docs/appendix-t-nfc.md): adding contacts by NFC tap
- [Appendix U](docs/appendix-u-large-files.md): large files
- [Appendix V](docs/appendix-v-cards.md): cards
- [Appendix W](docs/appendix-w-themes.md): chat themes
- Formal verification claims ([`proofs/`](proofs/README.md))
- Test vectors ([`docs/test-vectors/v1.txt`](docs/test-vectors/v1.txt)): the KDF, two identities with their fingerprints and safety number, the X-Wing KEM, a complete handshake, ratchet frames, and an offered file's keys, pieces and offer (Appendix U), all from fixed seeds. A test in `threnody-core` (`vectors.rs`) regenerates every value and requires an exact match. X-Wing is also checked against the three vectors in the draft's Appendix C ([Appendix A](docs/appendix-a-handshake.md)).

---

## 16. Security Considerations

See Section 2 (Threat Model) and Section 3 (Cryptography). Additional considerations will be expanded in the full security considerations section of the final RFC-style document.

Key residual risks that implementers must address:

- Side-channel resistance of the cryptographic implementations.
- Secure deletion of keys and message material.
- Protection against physical seizure of devices. The apps can lock behind an app PIN, passphrase or the device's own authentication (a gate on the screen, not encryption at rest), with an optional duress secret that erases everything, and can erase all local data on request ([Appendix C](docs/appendix-c-wire-format.md), *App lock* and *Erasing*).
- Correct implementation of revocation.

---

## 17. IANA / Registry Considerations

None at this time. Future versions may define CBOR tag assignments or protocol version registries.

---

## Summary of Locked Decisions

| Area                        | Decision |
|----------------------------|----------|
| Name                       | Threnody |
| Primary purpose            | Hybrid messaging + mesh + full-mesh WireGuard tunnels |
| Attestation                | Mutual authentication via keys/certificates only |
| Identity model             | Hybrid (anonymous + pseudonymous + selective disclosure) |
| Discovery                  | Out-of-band + optional directories + web-of-trust |
| Trust establishment        | TOFU for discovery; explicit mutual approval for mesh/VPN |
| Groups                     | MLS |
| Crypto                     | Post-quantum hybrid: X-Wing (X25519 + ML-KEM-768), Ed25519 (+ ML-DSA-65 where needed), ChaCha20-Poly1305 / AES-256-GCM, BLAKE3 (Section 3.2) |
| Serialization              | CBOR with versioning and extensibility |
| Metadata protection        | Layered (padding/cover, onion, local-first) — user selectable |
| Transports                 | Pluggable, all payload encrypted |
| Mesh                       | Automatic discovery + multi-path/multi-hop among approved devices |
| WireGuard                  | Automatic full-mesh between mutually approved devices |
| Multi-device               | Accounts of equal devices under a signed device chain (Appendix J) |
| History                    | Local-first + optional encrypted sync + user-controlled backups |
| Formal verification        | Machine-checked proofs for critical components where feasible |
| Implementation language    | Protocol agnostic; Resid preferred, Rust practical fallback; reference implementation in Rust |
| License preference         | Permissive (Apache 2.0 / MIT) |
| Compliance stance          | Strong privacy by design; no backdoors; non-normative legal guidance |

---

**End of Threnody Protocol Specification v1.0**

This document is intentionally complete with respect to all architectural decisions. The concrete algorithms, test vectors and formal verification artifacts are in the appendices and files listed in Section 15.
