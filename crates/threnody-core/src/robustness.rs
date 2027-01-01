//! Mutation testing of every parser that touches untrusted bytes.
//!
//! Stable-toolchain stand-in for coverage-guided fuzzing (the `fuzz/`
//! directory has cargo-fuzz targets for nightly). Valid frames are mutated
//! with a seeded RNG; every decoder must return `Err` or `Ok`, never panic,
//! and a mutated frame must never be accepted as authentic.

use rand_core::{Rng, SeedableRng};

use crate::channel::SecureChannel;
use crate::handshake::{Initiator, Responder};
use crate::identity::Identity;
use crate::message::AppMessage;
use crate::store::Contacts;
use crate::wire;

const ITERATIONS: usize = 3000;

fn mutate(rng: &mut impl Rng, input: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    let edits = 1 + rng.next_u32() % 4;
    for _ in 0..edits {
        let len = v.len().max(1);
        let pos = rng.next_u32() as usize % len;
        match rng.next_u32() % 6 {
            0 if !v.is_empty() => v[pos] ^= 1 << (rng.next_u32() % 8),
            1 if !v.is_empty() => v[pos] = rng.next_u32() as u8,
            2 => v.truncate(pos),
            3 => v.insert(pos.min(v.len()), rng.next_u32() as u8),
            // Interesting CBOR heads: huge lengths, indefinite, break, tags.
            4 if !v.is_empty() => {
                const HEADS: [u8; 10] =
                    [0x1b, 0x5b, 0x7b, 0x9b, 0xbb, 0x5f, 0x9f, 0xff, 0xc6, 0xf9];
                v[pos] = HEADS[rng.next_u32() as usize % HEADS.len()];
            }
            _ => {
                let n = (rng.next_u32() % 16) as usize;
                for _ in 0..n {
                    v.push(rng.next_u32() as u8);
                }
            }
        }
    }
    v
}

#[test]
fn parsers_survive_mutated_input() {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([7; 32]);
    let a = Identity::generate();
    let b = Identity::generate();

    let (ini, hs1) = Initiator::start(&a).unwrap();
    let (resp, hs2) = Responder::respond(&b, &hs1).unwrap();
    let (hs3, ea) = ini.finish(&hs2).unwrap();
    let eb = resp.finish(&hs3).unwrap();
    let mut ca = SecureChannel::from(ea);
    let mut cb = SecureChannel::from(eb);
    let hello = ca.seal(&AppMessage::Hello { features: 0 }).unwrap();
    cb.open(&hello).unwrap();
    let text = ca
        .seal(&AppMessage::Text {
            sent_ms: 1,
            body: "x".into(),
            expires_in_s: None,
            id: 0,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        })
        .unwrap();
    let app = AppMessage::File {
        sent_ms: 9,
        name: "n".into(),
        data: vec![1, 2, 3],
        id: 0,
        sensitive: false,
        caption: String::new(),
        album: 0,
        clip: Some(crate::message::Clip {
            video: true,
            duration_ms: 1_000,
        }),
        forwarded: false,
    }
    .encode()
    .unwrap();
    let mut contacts = Contacts::default();
    contacts.observe(a.public(), Some("h:1".into()), 1);
    let contacts_bytes = contacts.encode().unwrap();

    for _ in 0..ITERATIONS {
        let _ = wire::decode_envelope(&mutate(&mut rng, &hs1));
        let _ = Responder::respond(&b, &mutate(&mut rng, &hs1));

        let (ini, hs1) = Initiator::start(&a).unwrap();
        let (resp, hs2) = Responder::respond(&b, &hs1).unwrap();
        let bad2 = mutate(&mut rng, &hs2);
        if bad2 != hs2 {
            assert!(ini.finish(&bad2).is_err(), "mutated HS2 accepted");
        }
        let bad3 = mutate(&mut rng, &hs3);
        assert!(
            resp.finish(&bad3).is_err(),
            "foreign or mutated HS3 accepted"
        );

        let bad = mutate(&mut rng, &text);
        if bad != text {
            assert!(cb.open(&bad).is_err(), "mutated ratchet frame accepted");
        }
        let _ = AppMessage::decode(&mutate(&mut rng, &app));
        let _ = Contacts::decode(&mutate(&mut rng, &contacts_bytes));
    }
    // The channel still works after thousands of rejected frames.
    assert_eq!(
        cb.open(&text).unwrap(),
        AppMessage::Text {
            sent_ms: 1,
            body: "x".into(),
            expires_in_s: None,
            id: 0,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    );
}

/// Credentials, relay tokens and directories (Appendices O and P): no
/// mutation may panic a parser, and none may make a forged key, document,
/// issuance or proof verify.
#[test]
fn credential_and_directory_parsers_survive_mutated_input() {
    use crate::credential::{
        self, CredMsg, Issued, Issuer, IssuerKey, Presentation, RELAY_SCHEMA, RelayToken, Request,
    };
    use crate::directory::{DirMsg, DirectoryDoc, RelayDescriptor};
    use crate::onion::{CreateState, ExtendReq};

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([11; 32]);
    let now = crate::now_ms();
    let issuer = Issuer::new(&Identity::generate(), 0).unwrap();
    let key = issuer.key().clone();
    let key_bytes = key.encode().unwrap();
    let attrs = vec![
        ("a".to_owned(), "1".to_owned()),
        ("b".to_owned(), "2".to_owned()),
    ];
    let req = Request::new().unwrap();
    let issued = issuer
        .issue(&req.commitment, "s", &attrs, credential::day(now) + 5)
        .unwrap();
    let issued_bytes = issued.encode().unwrap();
    let commitment = req.commitment.clone();
    let cred = req.finish(&key, &issued).unwrap();
    let ctx = credential::peer_context(&Identity::generate().public());
    let pres = cred.present(&["b"], &ctx, &[1; 32]).unwrap();
    let pres_bytes = pres.encode().unwrap();

    let relay = Identity::generate();
    let tok_req = Request::new().unwrap();
    let tok_issued = issuer
        .issue(
            &tok_req.commitment,
            RELAY_SCHEMA,
            &Vec::new(),
            credential::day(now),
        )
        .unwrap();
    let tok_cred = tok_req.finish(&key, &tok_issued).unwrap();
    let token = RelayToken::new(
        &tok_cred,
        &relay.public(),
        credential::day(now),
        3,
        &[4; 32],
    )
    .unwrap();
    let token_bytes = token.encode().unwrap();

    let desc = RelayDescriptor::new(&relay, vec!["192.0.2.1:7450".into()], now, 3_600_000).unwrap();
    let desc_bytes = desc.encode().unwrap();
    let doc = DirectoryDoc::sign(&issuer, std::slice::from_ref(&desc), now, 3_600_000).unwrap();
    let doc_bytes = doc.encode().unwrap();
    let cred_msg = CredMsg::Ask {
        id: 1,
        schema: "s".into(),
        keys: vec!["a".into()],
        nonce: [2; 32],
    }
    .encode()
    .unwrap();
    let dir_msg = DirMsg::TokenRequest {
        id: 1,
        epoch: 2,
        commitment: commitment.clone(),
    }
    .encode()
    .unwrap();
    let (_, e_pub) = CreateState::new(relay.public().fingerprint());
    let extend = ExtendReq {
        to: relay.public().fingerprint(),
        e_pub,
        addr: Some("192.0.2.1:7450".into()),
        token: Some(token_bytes.clone()),
        meet: None,
    }
    .encode()
    .unwrap();

    for _ in 0..1000 {
        if let Ok(k) = IssuerKey::decode(&mutate(&mut rng, &key_bytes)) {
            assert_eq!(k, key, "mutated issuer key verified");
        }
        if let Ok(d) = RelayDescriptor::decode(&mutate(&mut rng, &desc_bytes)) {
            assert_eq!(d, desc, "mutated relay descriptor verified");
        }
        if let Ok(d) = DirectoryDoc::decode(&mutate(&mut rng, &doc_bytes))
            && d.verify(&key, now).is_ok()
        {
            assert_eq!(
                (d.relays, d.published_ms, d.valid_until_ms),
                (doc.relays.clone(), doc.published_ms, doc.valid_until_ms)
            );
        }
        let _ = CredMsg::decode(&mutate(&mut rng, &cred_msg));
        let _ = DirMsg::decode(&mutate(&mut rng, &dir_msg));
        let _ = Issued::decode(&mutate(&mut rng, &issued_bytes));
        let _ = crate::credential::Credential::decode(&mutate(&mut rng, &issued_bytes));
        if let Ok(x) = ExtendReq::decode(&mutate(&mut rng, &extend)) {
            assert!(x.encode().is_ok());
        }
    }
    // Proof checks are slower: fewer rounds.
    for _ in 0..150 {
        if let Ok(p) = Presentation::decode(&mutate(&mut rng, &pres_bytes))
            && let Ok(v) = p.verify(&key, &ctx, &[1; 32], now)
        {
            assert_eq!(
                v.attributes,
                vec![("b".to_owned(), "2".to_owned())],
                "mutated proof verified"
            );
        }
        if let Ok(t) = RelayToken::decode(&mutate(&mut rng, &token_bytes))
            && t.verify(std::slice::from_ref(&key), &relay.public(), &[4; 32], now)
                .is_ok()
        {
            assert_eq!(
                (t.epoch, t.slot),
                (token.epoch, token.slot),
                "mutated token verified"
            );
        }
    }
    for _ in 0..40 {
        let r = Request::new().unwrap();
        let good = issuer
            .issue(&r.commitment, "s", &attrs, credential::day(now) + 5)
            .unwrap()
            .encode()
            .unwrap();
        let bad = mutate(&mut rng, &good);
        if bad != good
            && let Ok(i) = Issued::decode(&bad)
            && let Ok(c) = r.finish(&key, &i)
        {
            assert_eq!(c.attributes, attrs, "mutated issuance accepted");
        }
    }
}

/// What our own devices send each other about files and ticks (Appendix
/// J): no mutation may panic a decoder, and what decodes keeps its limits.
#[test]
fn device_sync_parsers_survive_mutated_input() {
    use crate::devsync::{
        FileMissing, FilePart, FileRef, FileWant, MAX_TICK_DEVICES, PART, TICKS_PER_MESSAGE, Tick,
        Ticks,
    };

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([13; 32]);
    let file = FileRef {
        device: [1; 32],
        id: 2,
        name: "photo.jpg".into(),
        size: 3000,
        at_ms: 4,
    };
    let file_bytes = file.encode().unwrap();
    let want = FileWant {
        request: 5,
        file,
        offset: 6,
        hash: Some([7; 32]),
    }
    .encode()
    .unwrap();
    let part = FilePart {
        request: 5,
        offset: 0,
        total: 3000,
        hash: [7; 32],
        data: vec![8; 1000],
    }
    .encode()
    .unwrap();
    let missing = FileMissing { request: 5 }.encode().unwrap();
    let ticks = Ticks(vec![
        Tick {
            id: 1,
            device: [2; 32],
            delivered: true,
            read_ms: 3,
            recipients: 4,
            delivered_to: vec![[5; 32], [6; 32]],
        },
        Tick {
            id: 9,
            device: [2; 32],
            ..Tick::default()
        },
    ])
    .encode()
    .unwrap();

    for _ in 0..ITERATIONS {
        let _ = FileRef::decode(&mutate(&mut rng, &file_bytes));
        let _ = FileWant::decode(&mutate(&mut rng, &want));
        let _ = FileMissing::decode(&mutate(&mut rng, &missing));
        if let Ok(p) = FilePart::decode(&mutate(&mut rng, &part)) {
            assert!(p.data.len() <= PART);
            assert!(p.offset + p.data.len() as u64 <= p.total);
        }
        if let Ok(t) = Ticks::decode(&mutate(&mut rng, &ticks)) {
            assert!(t.0.len() <= TICKS_PER_MESSAGE);
            assert!(t.0.iter().all(|t| t.delivered_to.len() <= MAX_TICK_DEVICES));
        }
    }
}

/// Offers and transfer messages for large files (Appendix U): no mutation
/// may panic a decoder, and what decodes keeps its limits.
#[test]
fn transfer_parsers_survive_mutated_input() {
    use crate::transfer::{
        HASHES_PER_PART, MAX_OFFERED, MAX_THUMBNAIL, MAX_WANT, Offer, PIECE, PIECE_OVERHEAD,
        TransferMsg,
    };

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([14; 32]);
    let offer = Offer {
        sent_ms: 1,
        id: 2,
        name: "film.mkv".into(),
        size: 3 * PIECE as u64,
        root: [3; 32],
        key: [4; 32],
        sensitive: true,
        forwarded: true,
        clip: None,
        caption: "caption".into(),
        album: 5,
        thumbnail: vec![6; 100],
    }
    .encode()
    .unwrap();
    let msgs: Vec<Vec<u8>> = [
        TransferMsg::Want {
            request: 1,
            root: [2; 32],
            first: 3,
            count: 4,
            hashes: true,
        },
        TransferMsg::Piece {
            request: 1,
            index: 2,
            data: vec![3; 1000],
        },
        TransferMsg::Hashes {
            request: 1,
            first: 0,
            data: vec![4; 64],
        },
        TransferMsg::Missing {
            request: 1,
            pieces: vec![1, 2],
        },
        TransferMsg::Have { root: [5; 32] },
    ]
    .iter()
    .map(|m| m.encode().unwrap())
    .collect();

    for _ in 0..ITERATIONS {
        if let Ok(o) = Offer::decode(&mutate(&mut rng, &offer)) {
            assert!(o.size <= MAX_OFFERED);
            assert!(o.thumbnail.len() <= MAX_THUMBNAIL);
            assert!(o.name.len() <= 255);
        }
        for m in &msgs {
            match TransferMsg::decode(&mutate(&mut rng, m)) {
                Ok(TransferMsg::Want { count, .. }) => assert!((1..=MAX_WANT).contains(&count)),
                Ok(TransferMsg::Piece { data, .. }) => {
                    assert!(data.len() <= PIECE + PIECE_OVERHEAD)
                }
                Ok(TransferMsg::Hashes { data, .. }) => {
                    assert!(!data.is_empty() && data.len() % 32 == 0);
                    assert!(data.len() / 32 <= HASHES_PER_PART);
                }
                Ok(TransferMsg::Missing { pieces, .. }) => {
                    assert!(pieces.len() as u64 <= MAX_WANT)
                }
                Ok(TransferMsg::Have { .. }) | Err(_) => {}
            }
        }
    }
}

/// Call signalling and media packets (Appendix Q): what decodes keeps
/// its limits and round-trips, and no mutated packet opens.
#[test]
fn call_parsers_survive_mutated_input() {
    use crate::call::{
        CallMsg, GroupCallMsg, HangupReason, MAX_SIGNAL, MediaKeys, call_of, unwrap_relayed,
        valid_reaction, wrap_relayed,
    };

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([15; 32]);
    let calls: Vec<Vec<u8>> = [
        CallMsg::Offer {
            call: 1,
            secret: [2; 32],
            video: true,
        },
        CallMsg::Ringing { call: 1 },
        CallMsg::Answer {
            call: 1,
            secret: [3; 32],
            video: false,
        },
        CallMsg::Hangup {
            call: 1,
            reason: HangupReason::Busy,
        },
        CallMsg::Update {
            call: 1,
            video: true,
        },
        CallMsg::Signal {
            call: 1,
            data: b"v=0 o=- 1 1 IN IP4 0.0.0.0".to_vec(),
        },
        CallMsg::Reaction {
            call: 1,
            emoji: "\u{1f44d}".into(),
        },
    ]
    .iter()
    .map(|m| m.encode().unwrap())
    .collect();
    let groups: Vec<Vec<u8>> = [
        GroupCallMsg::Start {
            call: 5,
            video: true,
            secret: [4; 32],
            salt: Some([8; 16]),
        },
        GroupCallMsg::Join {
            call: 5,
            video: false,
            links: vec![[1; 32], [6; 32]],
            salt: Some([5; 16]),
        },
        GroupCallMsg::Leave { call: 5 },
        GroupCallMsg::Leg {
            call: 5,
            to: [2; 32],
            data: b"o v=0".to_vec(),
        },
        GroupCallMsg::Update {
            call: 5,
            video: true,
            links: vec![[3; 32]],
        },
    ]
    .iter()
    .map(|m| m.encode().unwrap())
    .collect();
    let mut caller = MediaKeys::new(9, &[1; 32], &[2; 32], true);
    let packets: Vec<Vec<u8>> = (0..4).map(|i| caller.seal(i, &[i; 100]).unwrap()).collect();

    for _ in 0..ITERATIONS {
        for m in &calls {
            if let Ok(c) = CallMsg::decode(&mutate(&mut rng, m)) {
                assert_ne!(c.call(), 0);
                match &c {
                    CallMsg::Signal { data, .. } => assert!(data.len() <= MAX_SIGNAL),
                    CallMsg::Reaction { emoji, .. } => assert!(valid_reaction(emoji)),
                    _ => {}
                }
                assert_eq!(CallMsg::decode(&c.encode().unwrap()).unwrap(), c);
            }
        }
        for m in &groups {
            if let Ok(g) = GroupCallMsg::decode(&mutate(&mut rng, m)) {
                assert_eq!(GroupCallMsg::decode(&g.encode().unwrap()).unwrap(), g);
            }
        }
        let mut callee = MediaKeys::new(9, &[1; 32], &[2; 32], false);
        for p in &packets {
            let bad = mutate(&mut rng, p);
            if bad != *p {
                assert!(callee.open(&bad).is_err());
            }
            let relayed = mutate(&mut rng, &wrap_relayed(&[7; 32], p));
            if let Some((_, inner)) = unwrap_relayed(&relayed) {
                let _ = call_of(inner);
            }
        }
    }
}

/// Wake-up registrations (Appendix R): no mutation may panic the parser,
/// and whatever decodes against an operator's allowlist names either a
/// public `https://` endpoint or one the list admits, never another
/// service on the node's own machine or network.
#[test]
fn push_registrations_survive_mutated_input() {
    use crate::push::{
        AllowedPush, PushAnswer, PushAnswerStatus, PushReg, PushTarget, WebPushKeys, admitted,
        endpoint_id, valid_url,
    };

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([13; 32]);
    let allow = [AllowedPush::parse("http://127.0.0.1:2586/up/").unwrap()];
    let regs: Vec<Vec<u8>> = [
        "http://127.0.0.1:2586/up/device",
        "https://push.example.org/up/device",
    ]
    .iter()
    .map(|url| {
        let mut p256dh = [7; 65];
        p256dh[0] = 4;
        PushReg(Some(PushTarget {
            url: (*url).into(),
            keys: Some(WebPushKeys {
                p256dh,
                auth: [9; 16],
            }),
            dummies_per_day: 4,
            expires_ms: 123,
            ring: true,
        }))
        .encode()
        .unwrap()
    })
    .collect();
    // Holders' answers come from contacts too, in the same message.
    let answers: Vec<Vec<u8>> = [PushAnswerStatus::Taken, PushAnswerStatus::Refused]
        .into_iter()
        .map(|status| {
            PushAnswer {
                status,
                endpoint: endpoint_id("https://push.example.org/up/device"),
            }
            .encode()
            .unwrap()
        })
        .collect();
    for _ in 0..ITERATIONS {
        for b in regs.iter().chain(&answers) {
            let bad = mutate(&mut rng, b);
            let _ = PushReg::endpoint_id_of(&bad);
            if let Ok(Some(a)) = PushAnswer::decode(&bad) {
                assert_eq!(PushAnswer::decode(&a.encode().unwrap()).unwrap(), Some(a));
            }
        }
        for reg in &regs {
            let bad = mutate(&mut rng, reg);
            let _ = PushReg::decode(&bad);
            let _ = PushReg::decode_for_chosen(&bad);
            if let Ok(PushReg(Some(t))) = PushReg::decode_allowing(&bad, false, &allow) {
                assert!(
                    valid_url(&t.url).is_ok() || admitted(&t.url, &allow),
                    "mutated endpoint {:?} accepted",
                    t.url
                );
            }
        }
    }
}

/// Mailbox hints come from contacts: whatever decodes names at least one
/// meeting point, and no more than a record may carry.
#[test]
fn mailbox_hints_survive_mutated_input() {
    use crate::grant::MailboxHint;
    use crate::rendezvous::{MAX_MEETINGS, MeetingPoint};

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([17; 32]);
    let point = |n: u8, addr: &str| MeetingPoint {
        relay: crate::identity::Fingerprint([n; 20]),
        addr: addr.parse().unwrap(),
        cookie: [n; 16],
    };
    let hint = MailboxHint {
        mailbox: [3; 32],
        meetings: vec![point(1, "192.0.2.7:7450"), point(2, "[2001:db8::7]:7450")],
        key: [4; 32],
        epoch: 9,
        expires_ms: 1_234_567,
    }
    .encode()
    .unwrap();
    for _ in 0..ITERATIONS {
        let bad = mutate(&mut rng, &hint);
        if let Ok(h) = MailboxHint::decode(&bad) {
            assert!(!h.meetings.is_empty() && h.meetings.len() <= MAX_MEETINGS);
        }
    }
}

#[test]
fn tap_card_survives_mutated_apdus() {
    use crate::crypto::hybrid::HybridSecret;
    use crate::invite::{InviteKey, InviteLink};
    use crate::tap::{self, Card, Outcome, Reader};

    let mut rng = rand_chacha::ChaCha20Rng::from_seed([11; 32]);
    let link = InviteLink {
        fingerprint: Identity::from_seed(&[1; 32]).public().fingerprint(),
        addrs: vec!["198.51.100.4:7450".into()],
        key: Some(InviteKey::from_bytes(&[9; 16]).unwrap()),
        meet: None,
    };
    let fp_b = Identity::from_seed(&[2; 32]).public().fingerprint();
    let card = || Card::with_seed(&link, [5; 64]).unwrap();

    // Record a valid, seeded exchange.
    let mut recorder = card();
    let mut transcript = Vec::new();
    let mut reader = Reader::with_secret(fp_b, HybridSecret::from_seed(&[3; 32]));
    let outcome = tap::run(&mut reader, |cmd| {
        let resp = recorder.process(cmd);
        transcript.push((cmd.to_vec(), resp.clone()));
        Some(resp)
    });
    assert!(matches!(outcome, Outcome::Tapped { mutual: true, .. }));
    // Seeded on both sides, so a replay reproduces it byte for byte.
    let mut replay = card();
    for (cmd, resp) in &transcript {
        assert_eq!(&replay.process(cmd), resp);
    }
    assert_eq!(replay.finished(), Some(fp_b));

    for _ in 0..ITERATIONS {
        let mut c = card();
        let which = rng.next_u32() as usize % transcript.len();
        for (i, (cmd, _)) in transcript.iter().enumerate() {
            let cmd = if i == which {
                mutate(&mut rng, cmd)
            } else {
                cmd.clone()
            };
            let r = c.process(&cmd);
            assert!((2..=243).contains(&r.len()), "{}", r.len());
        }
        if let Some(fp) = c.finished() {
            assert_eq!(fp, fp_b, "a mutated tap finished with another peer");
        }
    }
}
