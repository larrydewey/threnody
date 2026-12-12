//! Who can have the coordinator bring a device back in step (Appendix F,
//! *Resync*): the device itself, or a member that could remove and re-add
//! it anyway (an owner device, or an admin about a plain member). A device
//! answers a member's unconfirmed hint with no signed request.

use std::collections::HashMap;

use threnody_core::{Identity, PublicIdentity};
use threnody_groups::{
    GroupEvent, GroupId, GroupWire, Groups, Outgoing, Output, RosterChange, SyncHint,
};

type Answer = Option<(SyncHint, Option<[u8; 64]>)>;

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

fn passed_on(to: PublicIdentity, g: GroupId, member: &PublicIdentity) -> Output {
    Output {
        send: vec![Outgoing {
            to,
            wire: GroupWire::Resync {
                group: g,
                member: Some(*member.as_bytes()),
                sync: BEHIND,
                signature: None,
            },
        }],
        events: vec![],
    }
}

#[test]
fn an_admin_cannot_have_another_admin_brought_back() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, b, c) = (p[0], p[1], p[2]);
    for who in [b, c] {
        let out = net.node(&a).promote(&g, who).unwrap();
        net.deliver(a, out);
    }
    assert!(
        net.node(&b).remove(&g, &c).is_err(),
        "admins can't remove admins"
    );
    for q in &p {
        net.take(q);
    }
    let before = net.node(&c).epoch_state(&g).unwrap();
    net.deliver(b, passed_on(a, g, &c));
    assert_eq!(
        before,
        net.node(&c).epoch_state(&g).unwrap(),
        "an admin's word brought admin c back"
    );
    assert!(
        net.take(&c)
            .iter()
            .all(|e| !matches!(e, GroupEvent::Left { .. })),
        "admin c left"
    );
}

#[test]
fn an_admin_may_still_pass_on_a_plain_members_request() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, b, c) = (p[0], p[1], p[2]);
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    // The coordinator takes the admin's word and asks c for a key package
    // (which c answers once it has asked to be brought back itself).
    let wire = passed_on(a, g, &c).send.remove(0).wire;
    let out = net.node(&a).handle(b, wire).unwrap();
    assert!(
        matches!(&out.send[..], [o] if o.to == c
            && matches!(o.wire, GroupWire::KeyPackageRequest { .. })),
        "an admin passing on a member's request is taken"
    );
}

#[test]
fn a_members_unconfirmed_hint_gets_no_signed_request() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, a2, c, d) = (p[0], p[1], p[2], p[3]);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    let out = net.node(&a).promote(&g, c).unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    // d's text to c carries a hint that doesn't match the group's state.
    let mut out = net.node(&d).send_text(&g, "hi").unwrap();
    out.send.retain(|o| o.to == c);
    let mut hint = None;
    for o in &mut out.send {
        if let GroupWire::Message { sync: Some(h), .. } = &mut o.wire {
            h.term += 7;
            h.auth = [0x55; 8];
            hint = Some(*h);
        }
    }
    let mut answered = None;
    for o in out.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let res = net.node(&c).handle(d, wire).unwrap();
        for s in res.send {
            if let (
                true,
                GroupWire::Resync {
                    sync, signature, ..
                },
            ) = (s.to == d, s.wire)
            {
                answered = Some((sync, signature));
            }
        }
    }
    // Nothing yet (it waits for confirmation); whatever d holds, it can't
    // have c brought back after the coordinator changes.
    let (sync, signature) = answered.unwrap_or((hint.expect("a hint"), None));
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::Lead(a2)])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    let before = net.node(&c).epoch_state(&g).unwrap();
    let out = Output {
        send: vec![Outgoing {
            to: a2,
            wire: GroupWire::Resync {
                group: g,
                member: Some(*c.as_bytes()),
                sync,
                signature,
            },
        }],
        events: vec![],
    };
    net.deliver(d, out);
    assert_eq!(
        before,
        net.node(&c).epoch_state(&g).unwrap(),
        "c, in step, was brought back on d's word"
    );
}

/// Even once a member's hint has stood for the grace (nothing but a commit
/// clears it), the request a device then signs can't have it, in step,
/// brought back after the coordinator changes.
#[test]
fn a_hint_that_stood_for_the_grace_gets_no_re_add_later() {
    let ids = people(5);
    let (mut net, p, g) = team(&ids);
    let (a, a2, c, d) = (p[0], p[1], p[2], p[3]);
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::AddOwners(vec![a2])])
        .unwrap();
    net.deliver(a, out);
    let out = net.node(&a).promote(&g, c).unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    // d's text to c carries a hint that doesn't match the group's state.
    let mut out = net.node(&d).send_text(&g, "hi").unwrap();
    out.send.retain(|o| o.to == c);
    let mut hint = None;
    for o in &mut out.send {
        if let GroupWire::Message { sync: Some(h), .. } = &mut o.wire {
            h.term += 7;
            h.auth = [0x55; 8];
            hint = Some(*h);
        }
    }
    let capture = |res: Output, answered: &mut Answer| {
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
    let mut answered = None;
    for o in out.send {
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        let res = net.node(&c).handle(d, wire).unwrap();
        capture(res, &mut answered);
    }
    // No commit comes; the grace passes and a peer connects.
    net.node(&c).set_fork_grace(std::time::Duration::ZERO);
    let res = net.node(&c).check_forks();
    capture(res, &mut answered);
    let (sync, signature) = answered.unwrap_or((hint.expect("a hint"), None));
    let out = net
        .node(&a)
        .change_roster(&g, &[RosterChange::Lead(a2)])
        .unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    let before = net.node(&c).epoch_state(&g).unwrap();
    let out = Output {
        send: vec![Outgoing {
            to: a2,
            wire: GroupWire::Resync {
                group: g,
                member: Some(*c.as_bytes()),
                sync,
                signature,
            },
        }],
        events: vec![],
    };
    net.deliver(d, out);
    assert_eq!(
        before,
        net.node(&c).epoch_state(&g).unwrap(),
        "c, in step, was brought back on a request it signed after the grace"
    );
    // At most it asks c's user to accept being added again.
    assert!(net.prompts.iter().all(|(who, ..)| *who == c));
}
