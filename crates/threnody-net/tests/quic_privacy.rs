//! Nothing at the QUIC layer is the same from one connection to the next:
//! the TLS certificate is fresh for every connection, and a NEW_TOKEN one
//! server hands out is never carried on a later dial.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(dir: &std::path::Path, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.join(name));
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

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn raw_client() -> quinn::Endpoint {
    let p = provider();
    let mut c = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p)))
        .with_no_client_auth();
    c.alpn_protocols = vec![b"threnody/1".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(c).unwrap(),
    )));
    ep
}

async fn server_cert(ep: &quinn::Endpoint, addr: SocketAddr) -> Vec<u8> {
    let conn = ep.connect(addr, "x").unwrap().await.unwrap();
    let certs = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .unwrap();
    let der = certs[0].as_ref().to_vec();
    conn.close(0u8.into(), b"");
    der
}

#[tokio::test]
async fn the_quic_certificate_is_fresh_for_every_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    n.treat_loopback_as_local(true);
    let addr = n.listen("127.0.0.1:0").await.unwrap();
    n.listen_quic(&addr.to_string()).await.unwrap();
    let c1 = server_cert(&raw_client(), addr).await;
    let c2 = server_cert(&raw_client(), addr).await;
    assert_ne!(c1, c2, "two connections got the same certificate");
}

/// The token field of a client Initial (long header, version 1).
fn token_in_initial(d: &[u8]) -> Vec<u8> {
    assert!(d[0] & 0x80 != 0, "long header");
    let mut i = 5;
    i += 1 + d[i] as usize;
    i += 1 + d[i] as usize;
    let b = d[i];
    let (len, n) = match b >> 6 {
        0 => ((b & 0x3f) as usize, 1),
        1 => ((((b & 0x3f) as usize) << 8) | d[i + 1] as usize, 2),
        _ => panic!("long token"),
    };
    i += n;
    d[i..i + len].to_vec()
}

async fn first_initial_token(dialer: &Node) -> Vec<u8> {
    let obs = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let oaddr = obs.local_addr().unwrap();
    let v = dialer.clone();
    let h = tokio::spawn(async move {
        let _ = timeout(Duration::from_secs(3), v.connect_quic(oaddr, None)).await;
    });
    let mut buf = [0u8; 2000];
    let (n, _) = timeout(Duration::from_secs(5), obs.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    h.abort();
    token_in_initial(&buf[..n])
}

#[tokio::test]
async fn later_dials_carry_no_token() {
    let dir = tempfile::tempdir().unwrap();
    // A plain QUIC server that hands out NEW_TOKEN frames.
    let cert = rcgen::generate_simple_self_signed(vec!["x".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut s = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    s.alpn_protocols = vec![b"threnody/1".to_vec()];
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(s).unwrap(),
    ));
    let mut vt = quinn::ValidationTokenConfig::default();
    vt.sent(2);
    sc.validation_token_config(vt);
    let server = quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
    let saddr = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(inc) = server.accept().await {
            tokio::spawn(async move {
                if let Ok(c) = inc.await {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(c);
                }
            });
        }
    });
    let (dialer, _rx) = node(dir.path(), "dialer");
    dialer.listen_quic("127.0.0.1:0").await.unwrap();
    let _ = timeout(Duration::from_secs(20), dialer.connect_quic(saddr, None)).await;
    for _ in 0..2 {
        let t = first_initial_token(&dialer).await;
        assert!(
            t.is_empty(),
            "a later dial carried a {}-byte token",
            t.len()
        );
    }
}
