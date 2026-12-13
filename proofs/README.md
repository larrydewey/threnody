# Formal model

This directory has these Tamarin models:

- `handshake.spthy` models the v1 handshake ([Appendix A](../docs/appendix-a-handshake.md)).
- `ratchet.spthy` models the KEM double ratchet ([Appendix B](../docs/appendix-b-ratchet.md)).
- `sealed.spthy` models sealed messages and prekeys for offline delivery ([Appendix H](../docs/appendix-h-offline.md)).
- `onion.spthy` models the onion hop handshake ([Appendix I](../docs/appendix-i-onion.md)).
- `devices.spthy` models device linking and account chains ([Appendix J](../docs/appendix-j-devices.md)).
- `credentials.spthy` models zero-knowledge credentials: blind issuance, receipts and selective disclosure ([Appendix O](../docs/appendix-o-credentials.md)).
- `relay_tokens.spthy` models relay directories and relay tokens ([Appendix P](../docs/appendix-p-volunteer-relays.md)).
- `meeting.spthy` models meeting places in the DHT for invite links and handles ([Appendix S](../docs/appendix-s-handles.md)).
- `radio.spthy` models admission on Bluetooth links and on the listener for local addresses ([Appendix K](../docs/appendix-k-bluetooth.md), [Appendix E](../docs/appendix-e-discovery.md)).

Every lemma verifies automatically, in a few minutes in total:

```sh
proofs/check.sh   # fails unless every lemma in every model verifies
```

`check.sh` proves every `*.spthy` file in this directory. It also fails if Tamarin prints no results for a model or prints a warning. The well-formedness check gets 120 seconds instead of Tamarin's default 5, which slower machines can hit on `sealed.spthy`; set `DERIVCHECK_TIMEOUT` to change it.

This needs Tamarin 1.12 and a Maude that Tamarin supports. CI uses Maude 3.5.1; Ubuntu 24.04's Maude 3.2 does not work. On Arch Linux, use `pacman -S tamarin-prover`. Elsewhere, use the release binaries from <https://github.com/tamarin-prover/tamarin-prover/releases> and <https://github.com/maude-lang/Maude/releases>. Arch's Maude package does not export `MAUDE_LIB`, so `check.sh` sets it to `/usr/share/maude` when it is unset.

`.github/workflows/proofs.yml` runs `check.sh` with Tamarin 1.12.0 and Maude 3.5.1 on pushes to `master` and pull requests that touch `proofs/` or the workflow, every Monday, and on demand.

## Handshake

| Lemma | Property |
|---|---|
| `executable` | Honest initiator and responder can complete a session. |
| `secrecy_initiator` | The session key stays secret unless the responder's long-term key leaked before the session, or *both* ML-KEM and X25519 are broken. |
| `secrecy_responder` | The same guarantee from the responder's side. |
| `responder_authentication` | The initiator agrees with the responder on the transcript unless the responder's key leaked earlier. |
| `initiator_authentication_injective` | Injective agreement on the session id unless the initiator's key leaked earlier. |
| `sanity_*` | Attacks exist when the exceptions apply, so the security lemmas are not vacuous. |

Taken together, the secrecy lemmas show the following:

- **Forward secrecy.** A long-term key that leaks *after* the session does not expose the session key.
- **KCI resistance.** A party's own leaked key does not let an attacker impersonate peers to it.
- **Hybrid security.** Breaking either KEM alone is not enough.

## Ratchet

| Lemma | Property |
|---|---|
| `executable` | Three alternating ratchet steps complete. |
| `step_secret_secrecy` | The secret an honest step mixes into the root stays secret unless the recipient's ratchet key was revealed while held, or both KEMs are broken. Every root key may be known. |
| `message_secrecy` | The same guarantee for every message. |
| `sanity_*` | Key reveals and double breaks really do leak messages, and messages to fresh keys after a root leak are possible. |

Together these give:

- **Post-compromise security.** A full state compromise heals as soon as a message is sent to a ratchet key generated after it.
- **Forward secrecy.** Keys can only be revealed while held, because of the `reveal_only_while_held` restriction. Once a key is deleted, leaking anything else does not expose messages sent to it.
- **Hybrid security.** Breaking either KEM alone is not enough.

Abstractions specific to this model:

- The ratchet starts from the handshake's root key and the responder's first ratchet key.
- Each chain carries one message, because the symmetric chain is a one-way hash chain.
- Header encryption is not modelled.
- Reveal rules read persistent copies of each state, so Tamarin does not have to unroll the ratchet's history.

## Sealed messages

| Lemma | Property |
|---|---|
| `executable_opk`, `executable_spk_only` | Both message forms can be delivered. |
| `secrecy_with_opk` | The body stays secret unless B's identity key leaked before sending (forged prekeys), both the SPK and OPK secrets were revealed while they existed, or the KEM is broken. |
| `secrecy_spk_only` | The same with the SPK alone. |
| `sender_authentication` | B accepts a message from A only if A sent exactly that body to B, unless A's key leaked earlier. Holds even when all of B's keys are compromised (KCI). |
| `no_replay` | Every message is accepted at most once. |
| `sanity_*` | Revealing both prekeys, or A's key, really does enable an attack. |

Key lifecycles are restrictions over persistent facts:

- An SPK cannot be used after it is retired.
- An OPK is accepted at most once.
- A key can only be revealed before it is deleted.

That last restriction is what makes the secrecy lemmas forward-secrecy statements.

## Onion hop handshake

| Lemma | Property |
|---|---|
| `executable` | An anonymous client and a relay agree on layer keys. |
| `client_key_secrecy` | The client's layer keys stay secret unless the relay's identity key leaked before the handshake, or the KEM is broken. This gives forward secrecy: later leaks don't help. |
| `relay_authentication` | The hop the client finishes with is the relay it addressed, on this very exchange. |
| `key_agreement` | Client and relay derive the same keys. |
| `sanity_*` | An early identity-key leak really does allow impersonation. |

Client anonymity holds by construction: the client sends only a fresh ephemeral key and signs nothing. A formal proof would need observational equivalence, which isn't modelled.

## Devices

| Lemma | Property |
|---|---|
| `only_code_holder_is_linked` | A device is linked only if it received the out-of-band link code. Proofs are bound to the session and the device, so a code captured off the network is useless. |
| `honest_signer_authorized_and_linked` | When an honest member signs an add, it authorised exactly that add, after linking that very device. |
| `honest_devices_consent` | An honest device is never put into an account without its own signature. |
| `*_executable`, `sanity_*` | Both protocols can complete, and a leaked code or a compromised member really does let an intruder in. |

These lemmas are stated per add, so the prover never has to unroll the chain. Applied link by link from the genesis link, they give the global property: with no compromised device and no leaked code, every member of an account is an honest device that an existing member linked.

## Credentials

| Lemma | Property |
|---|---|
| `executable` | A credential can be issued, then a disclosed attribute proved to a verifier. |
| `issuance_authentic` | A holder accepts a credential only if the issuer issued exactly it, unless the issuer's ML-DSA key leaked. This holds even when BBS is broken: issuance is post-quantum authenticated. |
| `presentation_sound` | A verifier accepts an attribute for its nonce only if an honest holder of a credential with that attribute presented it for that very nonce, unless BBS was broken or a holder's device leaked. This covers soundness and no replay. |
| `presented_was_issued` | Whatever is presented was issued with that attribute. |
| `link_secrecy` | The holder's link secret stays secret from the issuer and everyone else, unless the holder's device leaked. Blind issuance hides it. |
| `hidden_attribute_secrecy` | An undisclosed attribute never leaks through presentations, only from the holder's device or the issuance session. |
| `sanity_*` | A BBS break forges presentations; forging an issuance takes both of the issuer's keys; a stolen device presents. |

Abstractions specific to this model:

- A presentation is a constructor `zkp(…)` with no destructor for its hidden witnesses (the hidden attribute, link secret and blinding).
- Building a presentation that verifies needs every witness. This is soundness and zero knowledge, idealised.
- Unlinkability (two presentations, or a presentation and its issuance, can't be tied together) is an equivalence property. It is not modelled; it rests on the BBS drafts' proofs.

## Relay directories and tokens

| Lemma | Property |
|---|---|
| `executable` | A volunteer relay accepts a circuit paid with a token. |
| `listing_authentic` | A client uses a relay from a directory only if that directory listed it, unless *both* of the directory's keys (Ed25519 and ML-DSA) leaked. |
| `listed_relays_registered` | A directory lists only relays that signed their own registration. |
| `token_from_issued_credential` | Every token a relay accepts comes from a credential the directory issued, unless its BBS key was broken. |
| `honest_token_binding` | An honest client's token is spent only on the relay, epoch, slot and hop key it was minted for, unless the client's device leaked. A relay that sees a token inside an EXTEND can't spend it elsewhere. |
| `pseudonym_secret_secrecy` | An honest client's pseudonym secret stays secret. |
| `one_circuit_per_slot` | One credential pays at most one circuit per relay, epoch and slot. The relay refuses repeated pseudonyms (a restriction), and the pseudonym is fixed by the credential's secret and the context. |
| `sanity_*` | A BBS break mints tokens; leaked client secrets spend them; both directory keys forge a listing. |

Anyone may hold relay credentials: directories limit them per network, not per identity. So the token lemmas bound what a credential can do, not who holds one.

## Meeting places

| Lemma | Property |
|---|---|
| `invite_executable`, `handle_executable` | A finder can reach an invite's or a handle's owner through its meeting place. |
| `invite_finder_authentication` | A finder that follows an invite link ends up in a session with the device whose fingerprint the link carries, unless that device's long-term key leaked earlier. This holds even when the link has leaked and anyone can forge records at its meeting place. |
| `handle_finder_authentication` | The same for a handle, which is public by design: a record counts only if its key matches the handle's code. |
| `invite_record_secrecy` | The owner's addresses at an invite's meeting place stay secret from everyone without the link, unless the link leaked. |
| `knock_secrecy` | A finder's addresses in a knock likewise. |
| `handle_knock_executable` | A finder's knock sealed to a handle's owner reaches the owner. |
| `handle_knock_secrecy` | A finder's addresses in a knock on a public handle stay secret from everyone but the owner, even though anyone can write records at the handle's meeting place, unless the owner's long-term key leaked or the owner's own signed record asked for readable knocks. |
| `sanity_*` | A leaked link really does expose the owner's addresses and lets an attacker send finders to an address of its own (where they fail authentication), a leaked long-term key really does allow impersonation, and an owner that asks for readable knocks really does get knocks anyone with the handle can read. |

Abstractions specific to this model:

- The session handshake is abstracted to a signed challenge. Its real guarantees are proved in `handshake.spthy`.
- Sealing a knock to the owner (X25519 with the owner's identity key, Appendix S) is abstracted to public-key encryption under that key.
- `code/1` is an ideal one-way function. Brute-forcing a handle's Argon2 code is not modelled.
- Epochs and knock slots only partition the DHT and are not modelled. Neither is unlinkability of records across epochs, which is an equivalence property.

## Radio admission

| Lemma | Property |
|---|---|
| `admission_executable`, `lan_admission_executable` | A contact that heard a responder's beacon gets an answer and finishes; so does a contact dialing a local address, with a tag bound to a time epoch. |
| `radio_answers_only_contacts` | A responder (Bluetooth, or the listener to a local address) that isn't discoverable (and has no contacts on older versions) answers an HS1 only if a contact it shares a discovery key with sent that HS1 with an admission tag, unless that key leaked. A replayed tag is answered only for its own HS1. |
| `radio_identity_hidden` | Nobody learns a device's identity from a listener that requires admission unless the device was discoverable, a discovery key it shares leaked, or its identity was made public some other way (an invite). |
| `sanity_open_responder_reveals_identity` | A discoverable responder really does tell anyone who it is. |

Abstractions specific to this model:

- HS2 is abstracted to the responder's identity encrypted under a Diffie-Hellman key with the initiator's ephemeral key; signatures and HS3 are left out (`handshake.spthy` proves the handshake).
- A device's identity is a secret name standing for its long-term key; its being public through invites or handles is the `IdLeaked` case.
- Beacon nonces never expire in the model (the code keeps them 10 minutes), and the listener takes a tag for any epoch (the code: the current one and the one before), which only gives the attacker more. Which source addresses count as local is not modelled: the model is of a connection the listener treats as local. The code counts a source as local when it lies inside one of the device's own interface prefixes (Appendix E); an attacker who can route packets with a source outside those prefixes to the device, from the same link, is answered as if from the internet.
- Identity hiding is stated as secrecy of that name, not as observational equivalence.
- `Respond_Admitted` doesn't check that the initiator who finishes the handshake is the contact the tag admitted; the code does (`node.rs`, after HS3), refusing the session otherwise. HS3 is left out of the model, and the check comes after HS2 has already gone, so it changes none of the properties above.

## Abstractions and limits

- Primitives are ideal. KEM breaks are modelled as an oracle that leaks a component's decapsulation key.
- Suite negotiation, identity hiding, header-encryption metadata properties and ratchet message authenticity are not modelled yet. Neither are unlinkability of credentials and tokens, or client anonymity on onion circuits; all three are equivalence properties. Credential unlinkability also assumes each issuer shows every holder the same key, which the code enforces between peers (Appendix O) but the model takes as given.
- Groups have no Tamarin model: MLS itself, the roster and roles, the coordinator, forwarding, and bringing a device back in step (*Resync*, Appendix F) rest on openmls and on the code's tests alone.
- These models are not computational proofs.
