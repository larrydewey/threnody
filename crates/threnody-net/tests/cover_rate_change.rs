//! A change of the cover rate (on Android, the main identity's screen going
//! on or off) takes effect at the session's next tick: after a change part
//! way through a period, nothing goes on the wire before the old grid's
//! next tick, whether or not that tick carries a new `Paths`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{Instant, timeout};

fn node(dir: &tempfile::TempDir, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap()
}

async fn next(rx: &mut UnboundedReceiver<Event>, secs: u64, pred: impl Fn(&Event) -> bool) {
    timeout(Duration::from_secs(secs), async {
        loop {
            if pred(&rx.recv().await.expect("events")) {
                return;
            }
        }
    })
    .await
    .expect("event did not arrive");
}

/// A TCP proxy recording when bursts of bytes go from the dialer to `to`.
async fn proxy(to: String, t0: Instant, log: Arc<Mutex<Vec<f64>>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (a, _) = l.accept().await.unwrap();
        let b = TcpStream::connect(&to).await.unwrap();
        a.set_nodelay(true).unwrap();
        b.set_nodelay(true).unwrap();
        let (mut ar, mut aw) = a.into_split();
        let (mut br, mut bw) = b.into_split();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match br.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if aw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut buf = vec![0u8; 65536];
        let mut last = -1.0f64;
        loop {
            match ar.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let t = t0.elapsed().as_secs_f64();
                    if t - last > 0.03 {
                        log.lock().unwrap().push(t);
                    }
                    last = t;
                    if bw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    addr
}

async fn change_waits_for_the_next_tick(reach: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice");
    let (bob, mut brx) = node(&dir, "bob");
    alice.set_reach(reach);
    const SLOW: f64 = 3.0;
    alice.set_constant_rate(Some(Duration::from_secs_f64(SLOW)));
    let t0 = Instant::now();
    let log = Arc::new(Mutex::new(vec![]));
    let ab = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    let pb = proxy(ab, t0, log.clone()).await;
    let bob_id = alice
        .connect(&pb, Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    for rx in [&mut arx, &mut brx] {
        next(rx, 10, |e| {
            matches!(e, Event::ApprovalChanged { mutual: true, .. })
        })
        .await;
    }
    // Let the session settle onto its grid.
    tokio::time::sleep(Duration::from_secs_f64(3.0 * SLOW)).await;
    // Wait for a tick, then change part way through the period.
    let n = log.lock().unwrap().len();
    while log.lock().unwrap().len() == n {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let last_tick = *log.lock().unwrap().last().unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let t_change = t0.elapsed().as_secs_f64();
    alice.set_constant_rate(Some(Duration::from_millis(400)));
    tokio::time::sleep(Duration::from_secs_f64(SLOW)).await;
    let v = log.lock().unwrap().clone();
    let first = *v
        .iter()
        .find(|t| **t > t_change)
        .expect("a frame after the change");
    let next_old = last_tick + SLOW;
    assert!(
        first >= next_old - 0.15,
        "a frame went {:.3}s after the change, before the next tick ({:.3}s after it)",
        first - t_change,
        next_old - t_change
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_change_waits_for_the_next_tick_with_paths() {
    change_waits_for_the_next_tick(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_change_waits_for_the_next_tick_without_paths() {
    change_waits_for_the_next_tick(false).await;
}
