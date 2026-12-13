//! A device removed from a group stays out: a request to be brought back
//! in step (Appendix F, *Resync*) it made while still a member adds no one
//! once it is removed, and what a member has the coordinator forward
//! carries no word of the coordinator's.

use std::collections::HashMap;

use threnody_core::{Identity, PublicIdentity};
use threnody_groups::{GroupEvent, GroupId, GroupWire, Groups, Outgoing, Output, SyncHint};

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

/// A removed member must not get back in through a self-Resync it
/// sent while still a member (whose KeyPackageRequest it ignored).
#[test]
fn a_removed_member_cannot_readd_itself_through_an_earlier_resync() {
    let ids = people(3);
    let (mut net, p, g) = team(&ids);
    let (a, b, m) = (p[0], p[1], p[2]);
    // Any role change installs the roster; b becomes an admin.
    let out = net.node(&a).promote(&g, b).unwrap();
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    assert_eq!(net.node(&a).roster(&g).unwrap().lead, a, "a coordinates");
    // While still a plain member, m asks the coordinator to bring her back
    // in step (unsigned self-Resync, "behind" hint of her own) and ignores
    // the KeyPackageRequest she gets back.
    let wire = GroupWire::Resync {
        group: g,
        member: None,
        sync: BEHIND,
        signature: None,
    };
    let out = net.node(&a).handle(m, wire).unwrap();
    assert!(
        matches!(&out.send[..], [o] if o.to == m
            && matches!(o.wire, GroupWire::KeyPackageRequest { .. })),
        "the coordinator asks m for a key package"
    );
    // The admin removes her; every remaining member applies the commit.
    let out = net.node(&b).remove(&g, &m).unwrap();
    net.deliver(b, out);
    for q in &p {
        net.take(q);
    }
    assert!(!net.node(&a).members(&g).unwrap().contains(&m));
    assert!(!net.node(&b).members(&g).unwrap().contains(&m));
    // Later m answers the old request with a fresh key package. Whatever
    // the coordinator answers (an error, or nothing) is fine as long as it
    // doesn't add her back.
    let kp = net.node(&m).accept_invite(&g, a).unwrap();
    for o in kp.send {
        assert_eq!(o.to, a);
        let wire = GroupWire::decode(&o.wire.encode().unwrap()).unwrap();
        if let Ok(out) = net.node(&a).handle(m, wire) {
            net.deliver(a, out);
        }
    }
    assert!(
        !net.node(&a).members(&g).unwrap().contains(&m),
        "removed member re-added at the coordinator"
    );
    assert!(
        !net.node(&b).members(&g).unwrap().contains(&m),
        "removed member re-added at the admin"
    );
    // And she reads nothing sent after her removal.
    net.take(&m);
    let out = net.node(&b).send_text(&g, "after m was removed").unwrap();
    net.deliver(b, out);
    assert!(
        !net.take(&m)
            .iter()
            .any(|e| matches!(e, GroupEvent::Text { .. })),
        "the removed member read a message sent after her removal"
    );
}

/// A hint a plain member puts on a message it has the coordinator
/// forward is still that member's word, not the coordinator's: the
/// recipient waits out FORK_GRACE rather than declaring itself out of step
/// at once.
#[test]
fn a_forwarded_hint_is_not_the_coordinators_word() {
    let ids = people(4);
    let (mut net, p, g) = team(&ids);
    let (a, b, v, d) = (p[0], p[1], p[2], p[3]);
    let out = net.node(&a).promote(&g, b).unwrap(); // installs the roster
    net.deliver(a, out);
    for q in &p {
        net.take(q);
    }
    assert_eq!(net.node(&a).roster(&g).unwrap().lead, a);
    // d's text for v, with a hint of its own (same epoch, next term, other
    // secrets), handed to the coordinator to forward.
    let mut out = net.node(&d).send_text(&g, "hi").unwrap();
    out.send.retain(|o| o.to == v);
    let Some(Outgoing {
        wire:
            GroupWire::Message {
                message,
                proposals,
                sync: Some(mut h),
                chain,
                ..
            },
        ..
    }) = out.send.pop()
    else {
        panic!("a message with a hint for v");
    };
    h.term += 1;
    h.auth = [0x5a; 8];
    let fwd = Output {
        send: vec![Outgoing {
            to: a,
            wire: GroupWire::Forward {
                group: g,
                to: *v.as_bytes(),
                message,
                reference: 0,
                proposals,
                sync: Some(h),
                chain,
            },
        }],
        events: vec![],
    };
    net.deliver(d, fwd);
    assert!(
        !net.take(&v)
            .iter()
            .any(|e| matches!(e, GroupEvent::OutOfStep { .. })),
        "v took a plain member's forwarded hint as the coordinator's"
    );
    assert!(!net.node(&v).out_of_step(&g), "v is out of step at once");
}
