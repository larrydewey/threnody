//! The duress PIN (or 10 wrong PINs) erases the data
//! directory while the node still runs, then the app stops the node and
//! erases again. A partial large-file download, `transfers/<root>.part`,
//! must not survive that: its name is the first 16 bytes of the offer's
//! root, which the sender knows.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use threnody_core::store::Home;
use threnody_core::transfer::PIECE;
use threnody_net::{
    AcceptPolicy, Event, LargeFileStore, Node, NodeConfig, SendOptions, TransferState,
};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

const SIZE: usize = 3 * PIECE + 1;

/// One file, "f". Once read to its end (the sender preparing the offer),
/// everything past the first piece becomes unreadable, so the receiver
/// gets piece 0 and then `Missing`: the download stops *unavailable*,
/// its partial file kept, with no timing involved.
struct Sender {
    data: Vec<u8>,
    broken: AtomicBool,
}

impl LargeFileStore for Sender {
    fn size(&self, _: &str) -> Option<u64> {
        Some(self.data.len() as u64)
    }
    fn read_at(&self, _: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        let off = offset as usize;
        if self.broken.load(Ordering::SeqCst) && off >= PIECE {
            return None;
        }
        let end = (off + len).min(self.data.len());
        if end == self.data.len() {
            self.broken.store(true, Ordering::SeqCst);
        }
        Some(self.data.get(off..end)?.to_vec())
    }
    fn keep_stream(&self, _: &str, _: bool, _: &mut dyn std::io::Read) -> Option<String> {
        None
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

async fn next(rx: &mut UnboundedReceiver<Event>, pred: impl Fn(&Event) -> bool) -> Event {
    timeout(Duration::from_secs(60), async {
        loop {
            let e = rx.recv().await.expect("event stream open");
            if pred(&e) {
                return e;
            }
        }
    })
    .await
    .expect("expected event did not arrive")
}

fn parts(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir.join("transfers"))
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn erase_removes_partial_downloads() {
    let dir = tempfile::tempdir().unwrap();
    let sender = Arc::new(Sender {
        data: (0..SIZE).map(|i| (i % 251) as u8).collect(),
        broken: AtomicBool::new(false),
    });
    let receiver = Arc::new(Sender {
        data: Vec::new(),
        broken: AtomicBool::new(true),
    });
    let (a, _arx, _) = spawn(&dir, "a", sender).await;
    let (b, mut brx, baddr) = spawn(&dir, "b", receiver).await;
    a.set_large_threshold(1024);
    let bid = a.connect(&baddr, None).await.unwrap();
    next(&mut brx, |e| matches!(e, Event::Connected { .. })).await;
    b.accept_contact(&a.identity());

    // A photo from a contact downloads by itself.
    // (Once A has B's Hello, saying it takes large files.)
    let start = std::time::Instant::now();
    while let Err(e) = a.send_file_at(&bid, "photo.jpg".into(), "f".into(), SendOptions::default())
    {
        assert!(start.elapsed() < Duration::from_secs(60), "{e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    next(&mut brx, |e| {
        matches!(
            e,
            Event::Transfer {
                state: TransferState::Unavailable,
                ..
            }
        )
    })
    .await;
    let bdir = dir.path().join("b");
    let before = parts(&bdir);
    assert_eq!(before.len(), 1, "control: a partial download is on disk");

    // The duress PIN: erase under the running node, stop it, erase again.
    let bhome = Home::new(&bdir);
    let first = bhome.erase().unwrap();
    b.shutdown();
    let second = bhome.erase().unwrap();
    assert!(
        parts(&bdir).is_empty(),
        "partial download survives the erase: {before:?}; left {:?} / {:?}",
        first.left,
        second.left
    );
    assert!(!bdir.exists(), "data directory survives the erase");
}
