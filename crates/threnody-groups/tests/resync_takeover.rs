//! A device's request to be brought back in step is spent once the group
//! moves on, by a takeover or a successor's claim as much as by its
//! coordinator's commit, while genuine forks are still repaired.

use std::collections::HashMap;

use threnody_core::{Identity, PublicIdentity};
use threnody_groups::{
    GroupEvent, GroupId, GroupWire, Groups, Outgoing, Output, RosterChange, SyncHint,
};

type Signed = (SyncHint, Option<[u8; 64]>);

struct Net {
    nodes: HashMap<PublicIdentity, Groups>,
    events: HashMap<PublicIdentity, Vec<GroupEvent>>,
    offline: Vec<PublicIdentity>,
    /// Invitations left to the user: (who, group, from whom).
    prompts: Vec<(PublicIdentity, GroupId, PublicIdentity)>,
}

impl Net {
    fn new(ids: &[&Identity]) -> Self {
        Self {
            nodes: ids.iter().map(|i| (i.public(), Groups::new(i))).collect(),
            events: HashMap::new(),
            prompts: Vec::new(),
            offline: Vec::new(),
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
        if !self.nodes.contains_key(&o.to) || self.offline.contains(&o.to) {
            return;
        }
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let Ok(res) = self.node(&o.to).handle(from, wire) else {
            return;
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

/// c's signed request, made once d's hint (not matching the group's
/// state) has stood for the grace.
fn signed_request(net: &mut Net, g: GroupId, c: PublicIdentity, d: PublicIdentity) -> Signed {
    let mut out = net.node(&d).send_text(&g, "hi").unwrap();
    out.send.retain(|o| o.to == c);
    for o in &mut out.send {
        if let GroupWire::Message { sync: Some(h), .. } = &mut o.wire {
            h.term += 7;
            h.auth = [0x55; 8];
        }
    }
    let mut answered = None;
    let capture = |res: Output, answered: &mut Option<Signed>| {
        for s in res.send {
            if let (
                true,
                GroupWire::Resync {
                    sync, signature, ..
                },
            ) = (s.to == d, s.wire)
            {
                *answered = Some((sync, signature));
            }
        }
    };
    for o in out.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let res = net.node(&c).handle(d, wire).unwrap();
        capture(res, &mut answered);
    }
    net.node(&c).set_fork_grace(std::time::Duration::ZERO);
    let res = net.node(&c).check_forks();
    capture(res, &mut answered);
    let a = answered.expect("c signed a request once the grace passed");
    assert!(a.1.is_some(), "signed");
    a
}

fn pass_on(
    net: &mut Net,
    d: PublicIdentity,
    to: PublicIdentity,
    g: GroupId,
    c: PublicIdentity,
    a: Signed,
) {
    let out = Output {
        send: vec![Outgoing {
            to,
            wire: GroupWire::Resync {
                group: g,
                member: Some(*c.as_bytes()),
                sync: a.0,
                signature: a.1,
            },
        }],
        events: vec![],
    };
    net.deliver(d, out);
}

#[test]
fn a_takeover_spends_an_earlier_request() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, a2, c, d) = (p[0], p[1], p[2], p[3]);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    let signed = signed_request(&mut net, g, c, d);
    // The coordinator is gone; an owner device takes over.
    net.offline.push(a);
    let out = net.node(&a2).take_over(&g).unwrap();
    net.deliver(a2, out);
    for q in &p {
        net.take(q);
    }
    let before = net.node(&c).epoch_state(&g).unwrap();
    assert_eq!(
        before.0,
        net.node(&a2).epoch_state(&g).unwrap().0,
        "c in step"
    );
    pass_on(&mut net, d, a2, g, c, signed);
    assert_eq!(
        before,
        net.node(&c).epoch_state(&g).unwrap(),
        "c, in step after a takeover, was brought back again"
    );
}

#[test]
fn a_claim_spends_an_earlier_request() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, b, c, d) = (p[0], p[1], p[2], p[3]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::Successor(vec![b])])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    let signed = signed_request(&mut net, g, c, d);
    net.offline.push(a);
    let out = net.node(&b).claim(&g).unwrap();
    net.deliver(b, out);
    for q in &p {
        net.take(q);
    }
    let before = net.node(&c).epoch_state(&g).unwrap();
    pass_on(&mut net, d, b, g, c, signed);
    assert_eq!(
        before,
        net.node(&c).epoch_state(&g).unwrap(),
        "c, in step after a claim, was brought back again"
    );
}

/// A genuine fork (two sides of a partition, each with a coordinator):
/// when they meet, the winning side's text brings c over at once.
#[test]
fn a_genuine_fork_is_repaired() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, a2, c, e) = (p[0], p[1], p[2], p[4]);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    net.offline = vec![a, c];
    let out = net.node(&a2).take_over(&g).unwrap();
    net.deliver(a2, out);
    net.offline = vec![p[1], p[3], e];
    let out = net.node(&a).promote(&g, c).unwrap();
    net.deliver(a, out);
    net.offline.clear();
    for q in &p {
        net.take(q);
    }
    assert_ne!(net.node(&c).epoch_state(&g), net.node(&a2).epoch_state(&g));
    let mut out = net.node(&a2).send_text(&g, "hello").unwrap();
    out.send.retain(|o| o.to == c);
    net.deliver(a2, out);
    assert_eq!(
        net.node(&c).epoch_state(&g),
        net.node(&a2).epoch_state(&g),
        "c on the losing side wasn't brought over"
    );
}

/// c asks; the coordinator's key-package request is held up; c's old
/// coordinator commits on the losing side (c no longer counts as having
/// asked) and the late request is ignored. The winning side's next text
/// has c ask again, and the coordinator, still waiting, asks again.
#[test]
fn a_repair_survives_a_late_request() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, a2, c, e) = (p[0], p[1], p[2], p[4]);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    net.offline = vec![a, c];
    let out = net.node(&a2).take_over(&g).unwrap();
    net.deliver(a2, out);
    net.offline = vec![p[1], p[3], e];
    let out = net.node(&a).promote(&g, c).unwrap();
    net.deliver(a, out);
    net.offline.clear();
    for q in &p {
        net.take(q);
    }
    let mut out = net.node(&a2).send_text(&g, "hello").unwrap();
    out.send.retain(|o| o.to == c);
    let wire = GroupWire::decode(&out.send[0].wire.encode().unwrap()).unwrap();
    let res = net.node(&c).handle(a2, wire).unwrap();
    assert!(net.node(&c).out_of_step(&g));
    let mut held = Vec::new();
    for o in res.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        held.extend(net.node(&o.to).handle(c, wire).unwrap().send);
    }
    assert!(
        held.iter()
            .any(|o| o.to == c && matches!(o.wire, GroupWire::KeyPackageRequest { .. }))
    );
    net.offline = vec![p[1], p[3], e];
    let out = net.node(&a).promote(&g, p[3]).unwrap();
    net.deliver(a, out);
    net.offline.clear();
    assert!(
        !net.node(&c).out_of_step(&g),
        "the commit put c in step on its side"
    );
    for o in held {
        net.send(a2, o);
    }
    assert_ne!(
        net.node(&c).epoch_state(&g),
        net.node(&a2).epoch_state(&g),
        "the late request was ignored"
    );
    net.offline = vec![a];
    let mut out = net.node(&a2).send_text(&g, "again").unwrap();
    out.send.retain(|o| o.to == c);
    let wire = GroupWire::decode(&out.send[0].wire.encode().unwrap()).unwrap();
    let res = net.node(&c).handle(a2, wire).unwrap();
    for o in res.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let r = net.node(&o.to).handle(c, wire).unwrap();
        net.deliver(o.to, r);
    }
    assert_eq!(
        net.node(&c).epoch_state(&g),
        net.node(&a2).epoch_state(&g),
        "c wasn't repaired"
    );
}

/// A device removed while offline (it missed its removal and still holds
/// the group) can be invited again: the invitation is the user's to accept.
#[test]
fn a_device_removed_while_offline_can_be_invited_again() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, b, c) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    net.offline.push(c);
    let out = net.node(&a).remove(&g, &c).unwrap();
    net.deliver(a, out);
    net.offline.clear();
    for q in &p {
        net.take(q);
    }
    assert!(
        net.node(&c).epoch_state(&g).is_some(),
        "c missed its removal"
    );
    let out = net.node(&a).invite(&g, c).unwrap();
    net.deliver(a, out);
    assert!(
        net.prompts
            .iter()
            .any(|(who, grp, from)| *who == c && *grp == g && *from == a),
        "the invitation didn't reach c's user"
    );
}
