//! Groups across the devices of one account, on running nodes.

#![cfg(feature = "node")]

use std::time::Duration;

use threnody_core::history::ConversationId;
use threnody_core::store::Home;
use threnody_core::{AppMessage, PublicIdentity};
use threnody_groups::GroupWire;
use threnody_groups::node::{GroupNode, Update};
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

struct N {
    node: Node,
    rx: UnboundedReceiver<Event>,
    addr: String,
    groups: GroupNode,
    /// What incoming group traffic produced, for the app to show.
    updates: Vec<Update>,
    /// Every group message that arrived, as sent.
    wires: Vec<(PublicIdentity, GroupWire)>,
    /// Acts as 0.19.0 and earlier did: ignores, without answering, its
    /// own device's offer of a group it left.
    old: bool,
}

async fn spawn(dir: &tempfile::TempDir, name: &str) -> N {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    start(home, identity).await
}

/// Starts `name` again from what it saved.
async fn restart(dir: &tempfile::TempDir, name: &str) -> N {
    let home = Home::new(dir.path().join(name));
    let identity = home.load_identity(None).unwrap();
    start(home, identity).await
}

async fn start(home: Home, identity: threnody_core::Identity) -> N {
    let groups = GroupNode::load(&home, &identity).unwrap();
    let (node, rx) = Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap();
    let addr = node.listen("127.0.0.1:0").await.unwrap().to_string();
    N {
        node,
        rx,
        addr,
        groups,
        updates: Vec::new(),
        wires: Vec::new(),
        old: false,
    }
}

impl N {
    /// Handles waiting events as an app would.
    fn pump(&mut self) {
        while let Ok(e) = self.rx.try_recv() {
            match e {
                Event::Message {
                    peer,
                    msg: AppMessage::Group(b),
                }
                | Event::OfflineMessage {
                    from: peer,
                    msg: AppMessage::Group(b),
                    ..
                } => {
                    if let Ok(w) = GroupWire::decode(&b) {
                        let me = self.node.identity();
                        let ignored = self.old
                            && matches!(&w, GroupWire::AddDevice { device, .. } if device == me.as_bytes());
                        self.wires.push((peer, w));
                        if ignored {
                            continue;
                        }
                    }
                    if let Ok(u) = self.groups.incoming(&self.node, peer, &b) {
                        self.updates.extend(u);
                    }
                }
                Event::Connected { peer, .. } => self.groups.connected(&self.node, &peer),
                Event::DeviceLinked { device } => self.groups.linked(&self.node, &device),
                Event::AccountChanged { removed, .. } => {
                    let u = self.groups.revoked(&self.node, &removed);
                    self.updates.extend(u);
                }
                _ => {}
            }
        }
    }

    fn texts(&self, group: &threnody_groups::GroupId) -> Vec<String> {
        self.node
            .history(ConversationId::Group(*group))
            // The messages, not notices of who joined.
            .map(|h| {
                h.entries()
                    .iter()
                    .filter(|e| e.notice.is_none())
                    .map(|e| e.text.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn in_group(&self, group: &threnody_groups::GroupId) -> bool {
        self.groups.list().iter().any(|(g, ..)| g == group)
    }
}

/// Pumps every node until `cond` holds.
async fn until(ns: &mut [&mut N], cond: impl Fn(&[&mut N]) -> bool) {
    timeout(Duration::from_secs(20), async {
        loop {
            for n in ns.iter_mut() {
                n.pump();
            }
            if cond(ns) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition not reached");
}

/// Appendix C, *Backups*: "A backup restored
/// later must not send old messages". A group text held for a member who
/// was away (`group-held`) goes into a backup, and the restored device
/// sends it when that member connects.
#[tokio::test]
async fn a_restored_backup_does_not_send_held_group_messages() {
    let dir = tempfile::tempdir().unwrap();
    let mut alice = spawn(&dir, "alice").await;
    let mut dave = spawn(&dir, "dave").await;
    // Dave isn't Alice's contact: she has no mailbox route to him.
    let aid = dave.node.connect(&alice.addr, None).await.unwrap();
    let did = dave.node.identity();
    let g = alice.groups.create("team").unwrap();
    alice.groups.invite(&alice.node, &g, &did).unwrap();
    until(&mut [&mut alice, &mut dave], |ns| {
        !ns[1].groups.invites().is_empty()
    })
    .await;
    dave.groups.accept_from(&dave.node, &g, &aid).unwrap();
    until(&mut [&mut alice, &mut dave], |ns| ns[1].in_group(&g)).await;

    dave.node.shutdown();
    drop(dave);
    alice.node.disconnect(&did);
    tokio::time::sleep(Duration::from_millis(300)).await;
    alice
        .groups
        .send_text(&alice.node, &g, "old: meet at the north gate")
        .unwrap();
    assert_eq!(alice.groups.held_for(&did), 1, "the text waits for Dave");

    let pass = "correct horse battery staple";
    let backup = alice.node.export_backup(pass).unwrap();
    alice.node.shutdown();
    drop(alice);

    // Months later the backup is restored on another device.
    let home = Home::new(dir.path().join("alice2"));
    let restored = home.restore_backup(&backup, pass, None).unwrap();
    let mut alice2 = start(home, restored.identity).await;
    let mut dave = restart(&dir, "dave").await;
    dave.node.connect(&alice2.addr, None).await.unwrap();
    // Give the restored device every chance to send what it held.
    let _ = timeout(Duration::from_secs(5), async {
        loop {
            alice2.pump();
            dave.pump();
            if !dave.texts(&g).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        !dave.texts(&g).iter().any(|t| t.starts_with("old:")),
        "the restored backup sent an old group message: {:?}",
        dave.texts(&g)
    );
}
