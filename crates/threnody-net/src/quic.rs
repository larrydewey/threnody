//! Sessions over QUIC on UDP (Appendix N §1).
//!
//! One QUIC endpoint per node, on one UDP socket with the same port number
//! as the TCP listener. Every probe and connection leaves from that socket,
//! so a NAT gives all of them the same outside port. QUIC only carries
//! bytes: each session is one bidirectional stream running the Threnody
//! handshake and ratchet, exactly as over TCP. TLS is a wrapper with a
//! throwaway certificate that nobody checks; the handshake inside
//! authenticates both identities. The certificate and its key are fresh
//! for every connection, and no address-validation tokens are kept or
//! handed out, so nothing at the TLS or QUIC layer is the same from one
//! connection to the next.
//!
//! The socket also carries datagrams that aren't QUIC: hole-punching probes
//! and DHT pings (for our outside address). [`Demux`] takes those out
//! before the endpoint sees them.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use socket2::{Domain, Protocol, Socket, Type};
use threnody_core::{Fingerprint, PublicIdentity};
use tokio::sync::mpsc;

use crate::error::{NetError, Result};
use crate::gate::{Gate, Pass, Source};
use crate::handshake;
use crate::node::{Event, Node, Route, lock};

const ALPN: &[u8] = b"threnody/1";
/// QUIC keepalive, for sessions without cover traffic: NAT mappings for
/// UDP often expire within 30 s.
/// Under the 30 s many NATs keep a UDP mapping, but no more often than
/// that calls for: each one wakes a sleeping phone.
const KEEPALIVE: Duration = Duration::from_secs(25);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a QUIC dial may take before it counts as failed.
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
/// Inbound connections from the first packet until their Threnody
/// handshake is done, at once and from one source. Each holds some 40 KB.
pub(crate) const MAX_HANDSHAKING: usize = 256;
pub(crate) const MAX_HANDSHAKING_PER_SOURCE: usize = 16;
/// With this many in progress, a new one must first show that it gets
/// packets at its address (a Retry round trip, which costs us nothing to
/// send): a spoofed source can't pin memory with one packet.
const RETRY_ABOVE: usize = 16;

/// What becomes of a new inbound connection.
enum Admit {
    /// Ask it to show it gets packets at its address first.
    Retry,
    Refuse,
    Enter(Pass),
}

/// Whether a new connection from `source` gets a place. One whose address
/// isn't shown yet (`validated`) takes a place only as its source's first,
/// and only while few are in progress: anyone can claim an address, and
/// Initials claiming someone else's mustn't use up that one's places.
fn admit(gate: &Gate, source: Source, validated: bool) -> Admit {
    if !validated && (gate.len() >= RETRY_ABOVE || gate.held(source) > 0) {
        return Admit::Retry;
    }
    gate.enter(source).map_or(Admit::Refuse, Admit::Enter)
}

/// A datagram that isn't QUIC: a probe or a DHT reply.
pub(crate) type Foreign = (SocketAddr, Vec<u8>);
/// Non-QUIC datagrams waiting to be looked at. Anyone can send them, so a
/// flood beyond this is dropped, as the socket's own buffer would.
const FOREIGN_QUEUE: usize = 256;

/// Whether a datagram is something other than QUIC. Probes have the QUIC
/// fixed bit clear (grease is off, so no QUIC peer clears it); DHT replies
/// are bencoded dictionaries that say they are replies.
fn is_foreign(data: &[u8]) -> bool {
    threnody_core::rendezvous::looks_like_probe(data) || crate::reach::is_krpc_reply(data)
}

/// Wraps the endpoint's socket, diverting non-QUIC datagrams.
#[derive(Debug)]
struct Demux {
    inner: Arc<dyn AsyncUdpSocket>,
    foreign: mpsc::Sender<Foreign>,
}

impl AsyncUdpSocket for Demux {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut kept = 0;
            for i in 0..n {
                let m = meta[i];
                // Coalesced (GRO) batches are QUIC: probes and DHT replies
                // are never the same size as their neighbours.
                if m.len == m.stride && is_foreign(&bufs[i][..m.len]) {
                    let src = SocketAddr::new(m.addr.ip().to_canonical(), m.addr.port());
                    let _ = self.foreign.try_send((src, bufs[i][..m.len].to_vec()));
                    continue;
                }
                if kept != i {
                    let (head, tail) = bufs.split_at_mut(i);
                    head[kept][..m.len].copy_from_slice(&tail[0][..m.len]);
                    meta[kept] = m;
                }
                kept += 1;
            }
            if kept > 0 {
                return Poll::Ready(Ok(kept));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A node's QUIC endpoint.
pub(crate) struct Quic {
    pub(crate) endpoint: quinn::Endpoint,
    socket: Arc<dyn AsyncUdpSocket>,
    client: quinn::ClientConfig,
    /// The socket is IPv6 (dual-stack when bound to `[::]`).
    ipv6: bool,
    pub(crate) local: SocketAddr,
}

impl Quic {
    /// Sends one raw datagram (a probe or DHT ping) from the endpoint's socket.
    pub(crate) fn send_raw(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        let destination = match (self.ipv6, to.ip()) {
            (true, IpAddr::V4(v4)) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), to.port()),
            (false, IpAddr::V6(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "IPv4-only socket",
                ));
            }
            _ => to,
        };
        self.socket.try_send(&Transmit {
            destination,
            ecn: None,
            contents: data,
            segment_size: None,
            src_ip: None,
        })
    }

    /// Waits until the socket takes a datagram: a socket just opened
    /// refuses [`Quic::send_raw`] until the runtime has seen it writable.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        let mut poller = self.socket.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await
    }

    /// Whether this socket can reach `ip` at all.
    pub(crate) fn can_reach(&self, ip: IpAddr) -> bool {
        self.ipv6 || ip.is_ipv4()
    }
}

/// Accepts any certificate: the Threnody handshake inside the stream is
/// what authenticates the peer. Signatures are still checked, so the TLS
/// layer is at least internally consistent.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A fresh self-signed certificate and key for every TLS handshake, so
/// the certificate a node shows can't link its connections to each other.
#[derive(Debug)]
struct FreshCertificate(Arc<CryptoProvider>);

impl FreshCertificate {
    fn generate(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let cert = rcgen::generate_simple_self_signed(vec!["threnody".to_owned()]).ok()?;
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let signer = self.0.key_provider.load_private_key(key.into()).ok()?;
        Some(Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert.cert.der().clone()],
            signer,
        )))
    }
}

impl rustls::server::ResolvesServerCert for FreshCertificate {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.generate()
    }
}

fn tls_error(e: impl std::fmt::Display) -> NetError {
    NetError::Io(io::Error::other(format!("QUIC setup: {e}")))
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(KEEPALIVE));
    t.max_idle_timeout(Some(
        IDLE_TIMEOUT.try_into().unwrap_or(quinn::VarInt::MAX.into()),
    ));
    // One stream per connection, from the dialer.
    t.max_concurrent_uni_streams(0u8.into());
    t.max_concurrent_bidi_streams(1u8.into());
    // Call media datagrams (see `call`): a small send buffer, so that
    // under congestion old media is dropped rather than queued.
    t.datagram_receive_buffer_size(Some(256 * 1024));
    t.datagram_send_buffer_size(64 * 1024);
    Arc::new(t)
}

fn configs() -> Result<(quinn::ServerConfig, quinn::ClientConfig)> {
    // rustls 0.23.48 deprecates the ring provider because it has no
    // post-quantum key exchange. Here TLS only carries the session: its
    // certificate is a throwaway and is never checked (`AnyCertificate`),
    // and every connection runs Threnody's own handshake inside it, with
    // X-Wing (ML-KEM-768 and X25519) keys (Appendix A). So ring stays,
    // rather than aws-lc-rs and the C build it needs on every platform.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let fresh = FreshCertificate(provider.clone());
    // Fails here, at setup, rather than on every connection.
    fresh
        .generate()
        .ok_or_else(|| tls_error("no certificate"))?;
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(fresh));
    // No session tickets or resumption either: each connection stands alone.
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server).map_err(tls_error)?,
    ));
    server.transport_config(transport());
    // No NEW_TOKEN frames: a token would let a later connection be tied
    // to this one. Retry (see `admit`) still validates addresses.
    let mut tokens = quinn::ValidationTokenConfig::default();
    tokens.sent(0);
    server.validation_token_config(tokens);
    let mut client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client).map_err(tls_error)?,
    ));
    client.transport_config(transport());
    client.token_store(Arc::new(quinn::NoneTokenStore));
    Ok((server, client))
}

pub(crate) fn bind(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        // Dual-stack: IPv4 peers arrive as mapped addresses.
        sock.set_only_v6(false)?;
    }
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// An address as a peer should see it: IPv4-mapped IPv6 back to IPv4.
pub(crate) fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl Node {
    pub(crate) fn quic(&self) -> Option<Arc<Quic>> {
        lock(&self.shared.quic).clone()
    }

    /// The local address of the QUIC endpoint, if one is running.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic().map(|q| q.local)
    }

    /// Opens the QUIC endpoint on `addr` (UDP) and accepts sessions over it
    /// in the background. Bind `[::]:port` for IPv4 and IPv6 together. An
    /// anonymous identity may listen only on loopback, as for
    /// [`Node::listen`].
    pub async fn listen_quic(&self, addr: &str) -> Result<SocketAddr> {
        self.may_listen(addr).await?;
        let addr: SocketAddr = tokio::net::lookup_host(addr)
            .await?
            .next()
            .ok_or_else(|| NetError::Io(io::Error::other("no address to bind")))?;
        let std_sock = bind(addr)?;
        let quic = self.open_endpoint(std_sock, addr.is_ipv6(), false)?;
        let local = quic.local;
        *lock(&self.shared.quic) = Some(quic);
        Ok(local)
    }

    /// Runs a QUIC endpoint on `std_sock`: accepts sessions and hands
    /// non-QUIC datagrams to rendezvous. `standby` marks the endpoint on a
    /// second network (see `recover`).
    pub(crate) fn open_endpoint(
        &self,
        std_sock: std::net::UdpSocket,
        ipv6: bool,
        standby: bool,
    ) -> Result<Arc<Quic>> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| NetError::Io(io::Error::other("no async runtime")))?;
        let socket = runtime.wrap_udp_socket(std_sock)?;
        let (ftx, mut frx) = mpsc::channel(FOREIGN_QUEUE);
        let demux = Arc::new(Demux {
            inner: socket.clone(),
            foreign: ftx,
        });
        let (server, client) = configs()?;
        let mut ec = quinn::EndpointConfig::default();
        // Peers must keep the QUIC fixed bit set, so probes stay recognisable.
        ec.grease_quic_bit(false);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(ec, Some(server), demux, runtime)?;
        let local = endpoint.local_addr()?;
        let quic = Arc::new(Quic {
            endpoint: endpoint.clone(),
            socket,
            client,
            ipv6,
            local,
        });

        let node = self.clone();
        tokio::spawn(async move {
            let closed = node.closed();
            tokio::pin!(closed);
            loop {
                let incoming = tokio::select! {
                    i = endpoint.accept() => i,
                    () = &mut closed => break,
                };
                let Some(incoming) = incoming else { break };
                let source = Source::ip(incoming.remote_address().ip());
                // One that already answered a Retry is never asked again.
                let validated = incoming.remote_address_validated() || !incoming.may_retry();
                let pass = match admit(&node.shared.quic_inbound, source, validated) {
                    Admit::Retry => {
                        let _ = incoming.retry();
                        continue;
                    }
                    Admit::Refuse => {
                        incoming.refuse();
                        continue;
                    }
                    Admit::Enter(pass) => pass,
                };
                let node = node.clone();
                tokio::spawn(async move {
                    let _pass = pass;
                    let addr = canonical(incoming.remote_address());
                    if let Err(e) = node.run_quic_inbound(incoming).await {
                        node.emit(Event::Rejected {
                            addr,
                            reason: e.to_string(),
                        });
                    }
                });
            }
            endpoint.close(0u8.into(), b"bye");
        });

        let node = self.clone();
        tokio::spawn(async move {
            let closed = node.closed();
            tokio::pin!(closed);
            loop {
                let got = tokio::select! {
                    f = frx.recv() => f,
                    () = &mut closed => break,
                };
                let Some((src, data)) = got else { break };
                node.on_foreign(src, &data, standby);
            }
        });
        Ok(quic)
    }

    async fn run_quic_inbound(&self, incoming: quinn::Incoming) -> Result<()> {
        // The idle timeout (60 s) would otherwise bound a handshake that
        // never finishes.
        let conn = tokio::time::timeout(DIAL_TIMEOUT, incoming)
            .await
            .map_err(|_| NetError::Io(io::ErrorKind::TimedOut.into()))?
            .map_err(quic_error)?;
        let addr = canonical(conn.remote_address());
        let (send, recv) = tokio::time::timeout(DIAL_TIMEOUT, conn.accept_bi())
            .await
            .map_err(|_| NetError::Io(io::ErrorKind::TimedOut.into()))?
            .map_err(quic_error)?;
        let mut stream = tokio::io::join(recv, send);
        let first =
            tokio::time::timeout(handshake::HANDSHAKE_TIMEOUT, handshake::next(&mut stream))
                .await
                .map_err(|_| NetError::Timeout)??;
        let (hs1, claimed) = self.listener_admission(&mut stream, addr, first).await?;
        let chan = handshake::accept_first(&mut stream, self.identity_ref(), &hs1).await?;
        if claimed.is_some_and(|c| c != *chan.peer()) {
            return Err(NetError::Refused("not the contact admitted".into()));
        }
        let pass = self.admit(chan.peer(), Source::ip(addr.ip()))?;
        self.start_session(stream, chan, addr, false, Route::Quic(conn), pass);
        Ok(())
    }

    /// Opens a QUIC connection to `addr`, without a session yet.
    pub(crate) async fn quic_dial(&self, addr: SocketAddr) -> Result<quinn::Connection> {
        let quic = self.quic().ok_or(NetError::Closed)?;
        self.quic_dial_via(&quic, addr).await
    }

    /// Opens a QUIC connection to `addr` from the endpoint `quic`.
    pub(crate) async fn quic_dial_via(
        &self,
        quic: &Quic,
        addr: SocketAddr,
    ) -> Result<quinn::Connection> {
        if !quic.can_reach(addr.ip()) {
            return Err(NetError::Io(io::ErrorKind::Unsupported.into()));
        }
        let connecting = quic
            .endpoint
            .connect_with(quic.client.clone(), addr, "threnody")
            .map_err(|e| NetError::Io(io::Error::other(e.to_string())))?;
        tokio::time::timeout(DIAL_TIMEOUT, connecting)
            .await
            .map_err(|_| NetError::Io(io::ErrorKind::TimedOut.into()))?
            .map_err(quic_error)
    }

    /// Runs the handshake over a QUIC connection we opened and starts the
    /// session. With `expect`, the peer must present that fingerprint.
    pub(crate) async fn quic_session(
        &self,
        conn: quinn::Connection,
        expect: Option<Fingerprint>,
        standby: bool,
    ) -> Result<PublicIdentity> {
        let addr = canonical(conn.remote_address());
        let (send, recv) = conn.open_bi().await.map_err(quic_error)?;
        let mut stream = tokio::io::join(recv, send);
        // A contact at a local address gets our admission frame first.
        let admit = self.lan_admission_for(addr, expect);
        let chan =
            handshake::initiate_admitted(&mut stream, self.identity_ref(), expect, admit).await?;
        let peer = *chan.peer();
        let route = if standby {
            Route::QuicStandby(conn)
        } else {
            Route::Quic(conn)
        };
        self.spawn_session(stream, chan, addr, true, route);
        Ok(peer)
    }

    /// Dials `addr` over QUIC, authenticates and starts a session.
    pub async fn connect_quic(
        &self,
        addr: SocketAddr,
        expect: Option<Fingerprint>,
    ) -> Result<PublicIdentity> {
        let conn = self.quic_dial(addr).await?;
        self.quic_session(conn, expect, false).await
    }
}

fn quic_error(e: impl std::fmt::Display) -> NetError {
    NetError::Io(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        e.to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{AcceptPolicy, NodeConfig};
    use threnody_core::store::Home;

    /// QUIC handshakes that never get to the Threnody one each hold a
    /// place; past the limit from one address, new ones are refused (after
    /// a Retry: the limit for all has load enough by then).
    #[tokio::test]
    async fn quic_handshakes_past_the_limit_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("n"));
        let identity = home.create_identity(None).unwrap();
        let (node, _rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        let addr = node.listen_quic("127.0.0.1:0").await.unwrap();
        let (_, client) = configs().unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(client);
        let dial = || async {
            tokio::time::timeout(
                Duration::from_secs(5),
                ep.connect(addr, "threnody").unwrap(),
            )
            .await
            .expect("answered")
        };
        let mut held = Vec::new();
        for _ in 0..MAX_HANDSHAKING_PER_SOURCE {
            held.push(dial().await.unwrap());
        }
        assert!(dial().await.is_err(), "past the limit: refused");
        assert_eq!(node.shared.quic_inbound.len(), MAX_HANDSHAKING_PER_SOURCE);
        // Closing them gives the places back.
        for c in held {
            c.close(0u8.into(), b"");
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while node.shared.quic_inbound.len() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("places given back");
        assert!(dial().await.is_ok());
        node.shutdown();
    }

    /// Initials that claim someone's address, but never answer what is
    /// sent there, hold at most one of its places: that one still gets in.
    #[test]
    fn spoofed_initials_do_not_use_up_a_sources_places() {
        let gate = Gate::new(MAX_HANDSHAKING, MAX_HANDSHAKING_PER_SOURCE);
        let victim = Source::ip("192.0.2.7".parse().unwrap());
        let mut held = Vec::new();
        for _ in 0..MAX_HANDSHAKING_PER_SOURCE {
            match admit(&gate, victim, false) {
                Admit::Enter(pass) => held.push(pass),
                Admit::Retry => {}
                Admit::Refuse => panic!("refused below the limit"),
            }
        }
        assert_eq!(held.len(), 1, "the rest were asked to retry");
        // The real owner answers the Retry and comes back validated.
        for _ in 1..MAX_HANDSHAKING_PER_SOURCE {
            match admit(&gate, victim, true) {
                Admit::Enter(pass) => held.push(pass),
                _ => panic!("the source's own connections get in"),
            }
        }
        assert!(matches!(admit(&gate, victim, true), Admit::Refuse));
        // Other sources: unvalidated ones take a first place while few are
        // in progress, then must retry too.
        let other = Source::ip("198.51.100.1".parse().unwrap());
        assert!(matches!(admit(&gate, other, false), Admit::Retry));
        let gate = Gate::new(MAX_HANDSHAKING, MAX_HANDSHAKING_PER_SOURCE);
        assert!(matches!(admit(&gate, other, false), Admit::Enter(_)));
    }

    /// A flood of datagrams shaped like DHT replies fills the queue to its
    /// bound and no further, and QUIC behind it still gets through.
    #[tokio::test]
    async fn foreign_datagrams_beyond_the_queue_are_dropped() {
        let runtime = quinn::default_runtime().unwrap();
        let sock = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = sock.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let demux = Demux {
            inner: runtime.wrap_udp_socket(sock).unwrap(),
            foreign: tx,
        };
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 4..24 {
            // Each a different size, so the kernel never coalesces them.
            let mut d = b"d1:y1:r".to_vec();
            d.extend(std::iter::repeat_n(b'x', i));
            d.push(b'e');
            sender.send_to(&d, addr).unwrap();
        }
        // The QUIC fixed bit set: not foreign.
        sender.send_to(&[0x40; 100], addr).unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        let n = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| {
                let mut bufs = [io::IoSliceMut::new(&mut buf)];
                demux.poll_recv(cx, &mut bufs, &mut meta)
            }),
        )
        .await
        .expect("QUIC behind the flood is received")
        .unwrap();
        assert_eq!((n, meta[0].len), (1, 100));
        let mut queued = 0;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, 4, "the queue holds its bound, the rest is dropped");
    }
}
