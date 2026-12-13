//! The iOS duress path erases under the running nodes and then only shuts
//! them down, never erasing a second time. A download still running at
//! that moment (pieces still arriving), and a new offer from a contact
//! arriving after the erase, must not bring `transfers/` (or the data
//! directory) back.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use threnody_core::store::Home;
use threnody_core::transfer::PIECE;
use threnody_net::{AcceptPolicy, Event, LargeFileStore, Node, NodeConfig, SendOptions};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

const SIZE: usize = 12 * PIECE + 1;

/// Serves pieces slowly once `slow` is set, so the download is still
/// running when the erase comes.
struct Slow {
    data: Vec<u8>,
    slow: AtomicBool,
}

impl LargeFileStore for Slow {
    fn size(&self, _: &str) -> Option<u64> {
        Some(self.data.len() as u64)
    }
    fn read_at(&self, _: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        if self.slow.load(Ordering::SeqCst) && offset as usize >= PIECE {
            std::thread::sleep(Duration::from_millis(150));
        }
        let off = offset as usize;
        let end = (off + len).min(self.data.len());
        Some(self.data.get(off..end)?.to_vec())
    }
    fn keep_stream(&self, _: &str, _: bool, r: &mut dyn std::io::Read) -> Option<String> {
        let mut v = Vec::new();
        r.read_to_end(&mut v).ok()?;
        Some("kept".into())
    }
    fn free_space(&self) -> Option<u64> {
        Some(1 << 40)
    }
}

async fn spawn(
    dir: &tempfile::TempDir,
    name: &str,
    store: Arc<dyn LargeFileStore>,
) -> (Node, UnboundedReceiver<Event>, String) {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    let (node, rx) = Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap();
    node.set_large_file_store(store);
    let addr = node.listen("127.0.0.1:0").await.unwrap().to_string();
    (node, rx, addr)
}

fn part_len(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir.join("transfers"))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

async fn drain_for(rx: &mut UnboundedReceiver<Event>, secs: u64) -> Vec<String> {
    let mut seen = Vec::new();
    let _ = timeout(Duration::from_secs(secs), async {
        while let Some(e) = rx.recv().await {
            if let Event::Transfer { state, .. } = &e {
                seen.push(format!("{state:?}"));
            }
        }
    })
    .await;
    seen
}

fn walk(p: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            out.push(e.path().display().to_string());
            out.extend(walk(&e.path()));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erase_under_a_running_download_without_a_second_erase() {
    let dir = tempfile::tempdir().unwrap();
    let sender = Arc::new(Slow {
        data: (0..SIZE).map(|i| (i % 251) as u8).collect(),
        slow: AtomicBool::new(false),
    });
    let receiver = Arc::new(Slow {
        data: Vec::new(),
        slow: AtomicBool::new(false),
    });
    let (a, _arx, _) = spawn(&dir, "a", sender.clone()).await;
    let (b, mut brx, baddr) = spawn(&dir, "b", receiver).await;
    a.set_large_threshold(1024);
    let bid = a.connect(&baddr, None).await.unwrap();
    timeout(Duration::from_secs(30), async {
        while let Some(e) = brx.recv().await {
            if matches!(e, Event::Connected { .. }) {
                break;
            }
        }
    })
    .await
    .unwrap();
    b.accept_contact(&a.identity());

    let start = std::time::Instant::now();
    while let Err(e) = a.send_file_at(&bid, "photo.jpg".into(), "f".into(), SendOptions::default())
    {
        assert!(start.elapsed() < Duration::from_secs(60), "{e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sender.slow.store(true, Ordering::SeqCst);
    let bdir = dir.path().join("b");
    // Wait for the first piece on disk: the download runs.
    let t = std::time::Instant::now();
    while part_len(&bdir) == 0 {
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "download never started"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // iOS duress: the core erase under the running node, then shutdown
    // only (`wipe(alreadyErased: true)`).
    let first = Home::new(&bdir).erase().unwrap();
    assert!(first.left.is_empty(), "left {:?}", first.left);
    assert!(!bdir.exists(), "erase left the directory");

    // Pieces keep arriving meanwhile; then a new offer from the contact.
    let mid = drain_for(&mut brx, 4).await;
    let _ = a.send_file_at(
        &bid,
        "second.jpg".into(),
        "f".into(),
        SendOptions::default(),
    );
    let after = drain_for(&mut brx, 4).await;
    eprintln!("mid {mid:?}\nafter {after:?}");
    b.shutdown();
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(
        !bdir.exists(),
        "data directory came back after the erase: {:?}; transfer events {mid:?} / {after:?}",
        walk(&bdir)
    );
}
