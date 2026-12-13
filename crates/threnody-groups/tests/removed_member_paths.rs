//! A removed member stays out by every path (repairs asked for before
//! the removal, lead changes, restarts, stale invitations); forwarded
//! messages carry no word of the coordinator's; and messages for a later
//! epoch from senders we don't know yet have their own bounded room.
#![allow(dead_code)]
use std::collections::HashMap;

use threnody_core::{Identity, PublicIdentity};
use threnody_groups::{
    GroupEvent, GroupId, GroupWire, Groups, MAX_FUTURE_UNKNOWN, Outgoing, Output, RosterChange,
    SyncHint,
};

struct Net {
    nodes: HashMap<PublicIdentity, Groups>,
    events: HashMap<PublicIdentity, Vec<GroupEvent>>,
    /// Invitations left to the user: (who, group, from whom).
    prompts: Vec<(PublicIdentity, GroupId, PublicIdentity)>,
}

impl Net {
    fn new(ids: &[&Identity]) -> Self {
        Self {
            nodes: ids.iter().map(|i| (i.public(), Groups::new(i))).collect(),
            events: HashMap::new(),
            prompts: Vec::new(),
        }
    }

    fn node(&mut self, id: &PublicIdentity) -> &mut Groups {
        self.nodes.get_mut(id).unwrap()
    }

    fn deliver(&mut self, from: PublicIdentity, out: Output) {
        self.events.entry(from).or_default().extend(out.events);
        for o in out.send {
            self.send(from, o);
        }
    }

    fn send(&mut self, from: PublicIdentity, o: Outgoing) {
        if !self.nodes.contains_key(&o.to) {
            return;
        }
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let res = match self.node(&o.to).handle(from, wire) {
            Ok(r) => r,
            Err(e) => panic!("{:?} handling from {from:?}: {e}", o.to),
        };
        for e in &res.events {
            if let GroupEvent::InviteRequested { group, peer, .. } = e {
                if self.takes(&o.to, group, peer) {
                    let reply = self.node(&o.to).accept_invite(group, *peer).unwrap();
                    self.deliver(o.to, reply);
                } else {
                    self.prompts.push((o.to, *group, *peer));
                }
            }
        }
        self.deliver(o.to, res);
    }

    /// What a node does with an invitation: takes it without asking for
    /// a group it isn't in, or as the repair it asked for (out of step,
    /// from an owner device); otherwise it is the user's to accept, and
    /// stays a prompt here.
    fn takes(&mut self, at: &PublicIdentity, group: &GroupId, peer: &PublicIdentity) -> bool {
        let n = self.node(at);
        n.epoch_state(group).is_none()
            || (n.out_of_step(group) && n.roster(group).is_ok_and(|r| r.owners.contains(peer)))
    }

    fn restart(&mut self, ident: &Identity) {
        let id = ident.public();
        let state = self.node(&id).export().unwrap();
        self.nodes
            .insert(id, Groups::restore(ident, &state).unwrap());
    }

    fn take(&mut self, id: &PublicIdentity) -> Vec<GroupEvent> {
        self.events.remove(id).unwrap_or_default()
    }
}

fn people(n: usize) -> Vec<Identity> {
    let mut ids: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
    ids.sort_by_key(|i| *i.public().as_bytes());
    ids
}

fn team(ids: &[Identity]) -> (Net, Vec<PublicIdentity>, GroupId) {
    let refs: Vec<&Identity> = ids.iter().collect();
    let mut net = Net::new(&refs);
    let p: Vec<PublicIdentity> = ids.iter().map(Identity::public).collect();
    let g = net.node(&p[0]).create("team").unwrap();
    for q in &p[1..] {
        let out = net.node(&p[0]).invite(&g, *q).unwrap();
        net.deliver(p[0], out);
    }
    for q in &p {
        net.take(q);
    }
    (net, p, g)
}

const BEHIND: SyncHint = SyncHint {
    epoch: 0,
    term: 0,
    auth: [0; 8],
    lead: [0xff; 8],
};

fn settle(net: &mut Net, p: &[PublicIdentity]) {
    for q in p {
        net.take(q);
    }
}

/// m's unsigned self-Resync straight to `to`; returns whether `to` asked
/// for a key package (or relayed it).
fn early_resync(net: &mut Net, to: PublicIdentity, m: PublicIdentity, g: GroupId) -> Output {
    let wire = GroupWire::Resync {
        group: g,
        member: None,
        sync: BEHIND,
        signature: None,
    };
    net.node(&to).handle(m, wire).unwrap()
}

/// m answers with a key package to `to`; errors are fine.
fn kp_to(net: &mut Net, m: PublicIdentity, to: PublicIdentity, g: GroupId) -> bool {
    let Ok(kp) = net.node(&m).accept_invite(&g, to) else {
        return false;
    };
    let mut ok = false;
    for o in kp.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let tgt = o.to;
        if let Ok(out) = net.node(&tgt).handle(m, wire) {
            ok = true;
            net.deliver(tgt, out);
        }
    }
    ok
}

fn nowhere(net: &mut Net, p: &[PublicIdentity], m: PublicIdentity, g: GroupId) {
    for q in p {
        if *q == m {
            continue;
        }
        assert!(
            !net.node(q).members(&g).unwrap().contains(&m),
            "removed member back in at {q:?}"
        );
    }
}

/// An early resync at the lead, the lead itself removes m (own commit), m answers.
#[test]
fn lead_own_removal() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let out = early_resync(&mut net, a, m, g);
    assert!(!out.send.is_empty());
    let out = net.node(&a).remove(&g, &m).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    kp_to(&mut net, m, a, g);
    nowhere(&mut net, &p, m, g);
}

/// An early resync at lead a (and at a2 after a lead change, while still a member),
/// then lead changes, then m removed; m answers both.
#[test]
fn lead_change_after_resync() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, a2, b, m) = (p[0], p[1], p[2], p[3]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::Lead(a2)])
        .unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert_eq!(net.node(&a2).roster(&g).unwrap().lead, a2);
    // also via relay through a (now a non-lead owner)
    let relayed = early_resync(&mut net, a, m, g);
    net.deliver(a, relayed);
    let direct = early_resync(&mut net, a2, m, g);
    let _ = direct;
    settle(&mut net, &p);
    // b (admin, not lead) removes m; lead a2 commits; all receive.
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    assert!(!net.node(&a2).members(&g).unwrap().contains(&m));
    for t in [a, a2, b] {
        kp_to(&mut net, m, t, g);
    }
    nowhere(&mut net, &p, m, g);
}

/// Repair entries survive a restart (encode/decode) on both sides of the
/// removal, and the removal still drops them.
#[test]
fn restart_between_resync_removal_and_kp() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    net.restart(&ids[0]);
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    net.restart(&ids[0]);
    kp_to(&mut net, m, a, g);
    nowhere(&mut net, &p, m, g);
}

/// A real repair still works across a restart: a resync (m still a member),
/// restart the lead, m answers: m is removed and re-added (a repair), still
/// a member everywhere, and reads what b sends next.
#[test]
fn legit_repair_after_restart() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let before = net.node(&a).epoch_state(&g).unwrap().0;
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    net.restart(&ids[0]);
    assert!(
        kp_to(&mut net, m, a, g),
        "the lead takes the repair key package"
    );
    settle(&mut net, &p);
    assert!(
        net.node(&a).epoch_state(&g).unwrap().0 > before,
        "a repair commit"
    );
    for q in [a, b] {
        assert!(net.node(&q).members(&g).unwrap().contains(&m));
    }
    let out = net.node(&b).send_text(&g, "after repair").unwrap();
    net.deliver(b, out);
    assert!(
        net.take(&m)
            .iter()
            .any(|e| matches!(e, GroupEvent::Text { .. }))
    );
}

/// Removed after a resync, then re-invited legitimately (by the admin, then
/// by the lead): she gets in.
#[test]
fn reinvite_after_removal_by_admin() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    nowhere(&mut net, &p, m, g);
    let out = net.node(&b).invite(&g, m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    for q in [a, b] {
        assert!(
            net.node(&q).members(&g).unwrap().contains(&m),
            "re-invite works at {q:?}"
        );
    }
    let out = net.node(&a).send_text(&g, "welcome back").unwrap();
    net.deliver(a, out);
    assert!(
        net.take(&m)
            .iter()
            .any(|e| matches!(e, GroupEvent::Text { .. }))
    );
}

#[test]
fn reinvite_after_removal_by_lead() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    let out = net.node(&a).remove(&g, &m).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let out = net.node(&a).invite(&g, m).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    for q in [a, b] {
        assert!(net.node(&q).members(&g).unwrap().contains(&m));
    }
}

/// An invitation of ours whose invitee joined through someone else and was
/// later removed must not let her back in.
#[test]
fn stale_invitation_dropped_on_removal() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    // Both a and b invite m; only b's invitation is answered.
    let _ = net.node(&a).invite(&g, m).unwrap();
    let out = net.node(&b).invite(&g, m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    assert!(net.node(&a).members(&g).unwrap().contains(&m));
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    kp_to(&mut net, m, a, g);
    nowhere(&mut net, &p, m, g);
}

/// A plain member's forwarded message with a junk chain, or a hint, makes
/// no OutOfStep at the recipient.
#[test]
fn forwarded_chain_no_out_of_step() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, b, v, d) = (p[0], p[1], p[2], p[3]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let mut out = net.node(&d).send_text(&g, "hi").unwrap();
    out.send.retain(|o| o.to == v);
    let Some(Outgoing {
        wire:
            GroupWire::Message {
                message,
                proposals,
                sync: Some(mut h),
                ..
            },
        ..
    }) = out.send.pop()
    else {
        panic!()
    };
    h.term += 1;
    h.auth = [0x5a; 8];
    let fwd = GroupWire::Forward {
        group: g,
        to: *v.as_bytes(),
        message,
        reference: 0,
        proposals,
        sync: Some(h),
        chain: Some(vec![0xa1, 0x00, 0x00]),
    };
    let out = net.node(&a).handle(d, fwd).unwrap();
    for o in out.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        if let GroupWire::Message { sync, .. } = &wire {
            assert!(sync.is_none());
        }
        let r = net.node(&o.to).handle(a, wire);
        if let Ok(r) = r {
            assert!(
                !r.events
                    .iter()
                    .any(|e| matches!(e, GroupEvent::OutOfStep { .. }))
            );
        }
    }
    assert!(!net.node(&v).out_of_step(&g));
}

/// 8 stranger messages for a later epoch, then: a message from a member
/// and from an invitee of ours are kept; a member just added on another
/// admin's invitation (Add commit not yet seen) is dropped.
#[test]
fn just_added_member_control_without_junk() {
    assert_eq!(quota2(0, 0), (true, true));
}

#[test]
fn unknown_quota_and_just_added_member() {
    let (kept, got) = quota2(MAX_FUTURE_UNKNOWN, 0);
    assert!(
        kept && got,
        "just-added member's message dropped (kept={kept}, got={got})"
    );
}

fn quota2(n_junk: usize, after: usize) -> (bool, bool) {
    let ids = people(4);
    let (mut net, p, g) = team(&ids[..3]);
    let n_id = &ids[3];
    net.nodes.insert(n_id.public(), Groups::new(n_id));
    let n = n_id.public();
    let (a, b, c) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    // b invites n; a commits the add; c misses that commit for now.
    let out = net.node(&b).invite(&g, n).unwrap();
    let mut pending: Vec<(PublicIdentity, Outgoing)> =
        out.send.into_iter().map(|o| (b, o)).collect();
    let mut to_c: Vec<(PublicIdentity, Outgoing)> = Vec::new();
    while let Some((from, o)) = pending.pop() {
        if o.to == c {
            to_c.push((from, o));
            continue;
        }
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let to = o.to;
        let r = net.node(&to).handle(from, wire).unwrap();
        for e in &r.events {
            if let GroupEvent::InviteRequested { group, peer, .. } = e {
                let reply = net.node(&to).accept_invite(group, *peer).unwrap();
                pending.extend(reply.send.into_iter().map(|x| (to, x)));
            }
        }
        pending.extend(r.send.into_iter().map(|x| (to, x)));
    }
    assert!(net.node(&a).members(&g).unwrap().contains(&n));
    assert!(!net.node(&c).members(&g).unwrap().contains(&n));
    // n writes in the new epoch.
    let out = net.node(&n).send_text(&g, "hello from n").unwrap();
    let hi = out.send.iter().find(|o| o.to == c).unwrap().wire.clone();
    // Strangers fill the unknown quota at c first, replaying bytes of
    // another later-epoch message (any later-epoch ciphertext will do).
    let out = net.node(&n).send_text(&g, "junk").unwrap();
    let junk = out.send.iter().find(|o| o.to == c).unwrap().wire.clone();
    for _ in 0..n_junk {
        let x = Identity::generate().public();
        let _ = net.node(&c).handle(x, junk.clone());
    }
    assert_eq!(net.node(&c).buffered(&g), n_junk);
    net.node(&c).handle(n, hi.clone()).unwrap();
    // Taken: with room, one more waits; at the unknown senders' cap, the
    // oldest of theirs made room for it.
    let kept = net.node(&c).buffered(&g) == (n_junk + 1).min(MAX_FUTURE_UNKNOWN);
    // More from strangers after it.
    for _ in 0..after {
        let x = Identity::generate().public();
        let _ = net.node(&c).handle(x, junk.clone());
    }
    // Now c gets the commit.
    let mut events = Vec::new();
    for (from, o) in to_c {
        if let Ok(r) = net.node(&c).handle(from, o.wire) {
            events.extend(r.events);
        }
    }
    let got = events
        .iter()
        .any(|e| matches!(e, GroupEvent::Text { text, .. } if text == "hello from n"));
    (kept, got)
}

/// A coordinator upgraded from a version that kept repairs in pending_adds
/// (key 5): the resync and the removal happened before the upgrade. The
/// state an older version wrote has key 5 = [[g, m]] and no keys 8/9.
#[test]
fn legacy_key5_repair_becomes_invitation() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    assert!(!early_resync(&mut net, a, m, g).send.is_empty());
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    settle(&mut net, &p);
    let mut state = net.node(&a).export().unwrap();
    assert_eq!(state[0], 0xa9, "no chains");
    // Tail is 08 80 09 80 (both lists empty after the removal).
    let n = state.len();
    assert_eq!(&state[n - 4..], &[0x08, 0x80, 0x09, 0x80]);
    state.truncate(n - 4);
    state[0] = 0xa7;
    // Key 5 (empty: 05 80) followed by key 6: find "05 80 06" scanning back.
    let i = (0..state.len() - 2)
        .rev()
        .find(|&i| state[i] == 0x05 && state[i + 1] == 0x80 && state[i + 2] == 0x06)
        .unwrap();
    let mut entry = vec![0x81, 0x82, 0x50];
    entry.extend_from_slice(&g);
    entry.extend_from_slice(&[0x58, 0x20]);
    entry.extend_from_slice(m.as_bytes());
    state.splice(i + 1..i + 2, entry.clone());
    // And key 6 holds the repair record an older version never cleared
    // but with the group: [[g, m, term 0]].
    let j = i + 1 + entry.len();
    assert_eq!(&state[j..j + 2], &[0x06, 0x80]);
    let mut repair = vec![0x81, 0x83, 0x50];
    repair.extend_from_slice(&g);
    repair.extend_from_slice(&[0x58, 0x20]);
    repair.extend_from_slice(m.as_bytes());
    repair.push(0x00);
    state.splice(j + 1..j + 2, repair);
    net.nodes
        .insert(a, Groups::restore(&ids[0], &state).unwrap());
    kp_to(&mut net, m, a, g);
    nowhere(&mut net, &p, m, g);
}

#[test]
fn seven_junk_after_is_survived() {
    assert!(quota2(MAX_FUTURE_UNKNOWN, MAX_FUTURE_UNKNOWN - 1).1);
    assert!(quota2(0, MAX_FUTURE_UNKNOWN - 1).1);
}

/// A legitimate invitation pending in an older version's state (key 5
/// only) still completes after the upgrade. Built by truncating the new
/// export (keys 8 and 9).
#[test]
fn legacy_legit_invitation_after_upgrade() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids[..3]);
    let x_id = &ids[3];
    net.nodes.insert(x_id.public(), Groups::new(x_id));
    let x = x_id.public();
    let a = p[0];
    let out = net.node(&a).promote(&g, p[1]).unwrap();
    net.deliver(a, out);
    settle(&mut net, &p);
    let inv = net.node(&a).invite(&g, x).unwrap();
    let mut state = net.node(&a).export().unwrap();
    assert_eq!(state[0], 0xa9);
    let pat = [0x08, 0x80, 0x09, 0x81, 0x83];
    let i = (0..state.len() - pat.len())
        .rev()
        .find(|&i| state[i..i + 5] == pat)
        .unwrap();
    state.truncate(i);
    state[0] = 0xa7;
    net.nodes
        .insert(a, Groups::restore(&ids[0], &state).unwrap());
    for o in inv.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let r = net.node(&x).handle(a, wire).unwrap();
        for e in &r.events {
            if let GroupEvent::InviteRequested { group, peer, .. } = e {
                let reply = net.node(&x).accept_invite(group, *peer).unwrap();
                for o in reply.send {
                    let w = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
                    match net.node(&a).handle(x, w) {
                        Ok(out) => net.deliver(a, out),
                        Err(e) => eprintln!("inviter: {e}"),
                    }
                }
            }
        }
    }
    assert!(
        net.node(&a).members(&g).unwrap().contains(&x),
        "pre-upgrade invitation silently lost"
    );
}
