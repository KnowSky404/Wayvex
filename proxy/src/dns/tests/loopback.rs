use super::*;
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

const LIMIT: Duration = Duration::from_secs(3);

struct Peer {
    udp: UdpSocket,
    tcp: TcpListener,
    resolver: Resolver,
}

impl Peer {
    async fn bind(ip: IpAddr) -> Self {
        let tcp = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).await.unwrap();
        Self {
            udp,
            tcp,
            resolver: Resolver::new(addr).unwrap(),
        }
    }

    async fn receive(&self, name: &[u8], kind: u16) -> (Vec<u8>, SocketAddr) {
        let mut buf = [0; 513];
        let (n, client) = self.udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(client.ip(), self.resolver.0.ip());
        assert_ne!(client.port(), 0);
        let query = question(u16::from_be_bytes([buf[0], buf[1]]), name, kind);
        assert_eq!(&buf[..n], query);
        (query, client)
    }

    async fn fallback(&self, kind: u16) -> (TcpStream, Vec<u8>) {
        let (query, client) = self.receive(ORIGIN, kind).await;
        self.udp
            .send_to(&reply(&query, 0x8200), client)
            .await
            .unwrap();
        let (mut stream, addr) = self.tcp.accept().await.unwrap();
        assert_eq!(addr.ip(), client.ip());
        assert_eq!(stream.read_u16().await.unwrap() as usize, query.len());
        let mut tcp = vec![0; query.len()];
        stream.read_exact(&mut tcp).await.unwrap();
        assert_ne!(tcp[..2], query[..2]);
        assert_eq!(tcp[2..], query[2..]);
        // UDP was released before the TCP exchange.
        UdpSocket::bind(client).await.unwrap();
        (stream, tcp)
    }

    async fn quiet(&self) {
        let mut buf = [0; 1];
        assert!(
            timeout(Duration::from_millis(10), async {
                tokio::select! {
                    _ = self.udp.recv_from(&mut buf) => panic!("extra UDP"),
                    _ = self.tcp.accept() => panic!("extra TCP"),
                }
            })
            .await
            .is_err()
        );
    }

    async fn run(&self, grant: &Grant, peer: impl Future<Output = ()>) -> Result<Answer, Error> {
        let (result, ()) = timeout(LIMIT, async {
            tokio::join!(self.resolver.lookup(grant, Instant::now() + LIMIT), peer)
        })
        .await
        .unwrap();
        self.quiet().await;
        result.map(|(answer, _)| answer)
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "owned loopback only"]
async fn both_families_connected_udp_and_fragmented_tcp() {
    for ip in [LOCAL, V6] {
        let peer = Peer::bind(ip).await;
        for (kind, family, target) in [(1, Family::A, LOCAL), (28, Family::Aaaa, V6)] {
            let ips = [target];
            let grant = Grant::new("origin.test", family, &ips).unwrap();
            let expected = Ok(Answer {
                addresses: vec![target],
                ttl: 60,
            });
            let result = peer
                .run(&grant, async {
                    let (q, client) = peer.receive(ORIGIN, kind).await;
                    let wrong = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
                    wrong.send_to(&reply(&q, 0x8200), client).await.unwrap();
                    if ip == LOCAL {
                        let other = SocketAddr::new(OTHER, peer.resolver.0.port());
                        let wrong_ip = UdpSocket::bind(other).await.unwrap();
                        wrong_ip.send_to(&reply(&q, 0x8003), client).await.unwrap();
                    }
                    peer.udp.send_to(&answer(&q, target), client).await.unwrap();
                })
                .await;
            assert_eq!(result, expected);
            let result = peer
                .run(&grant, async {
                    let (mut stream, q) = peer.fallback(kind).await;
                    let msg = answer(&q, target);
                    for byte in (msg.len() as u16).to_be_bytes().into_iter().chain(msg) {
                        stream.write_u8(byte).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                })
                .await;
            assert_eq!(result, expected);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "owned loopback only"]
async fn datagram_boundary_and_invalid_tc_never_retry() {
    let peer = Peer::bind(LOCAL).await;
    let label = "a".repeat(56);
    let name = [b"\x38", label.as_bytes(), b"\x04test\0"].concat();
    let ips = (1..=8)
        .map(|n| IpAddr::from([127, 0, 0, n]))
        .collect::<Vec<_>>();
    let grant = Grant::new(&format!("{label}.test"), Family::A, &ips).unwrap();
    for len in [512, 513, 2048] {
        let result = peer
            .run(&grant, async {
                let (q, client) = peer.receive(&name, 1).await;
                let mut msg = reply(&q, 0x8000);
                for (i, ip) in ips.iter().enumerate() {
                    append(&mut msg, if i < 5 { &name } else { PTR }, 19, *ip);
                }
                assert_eq!(msg.len(), 512);
                msg.resize(len, 0);
                peer.udp.send_to(&msg, client).await.unwrap();
            })
            .await;
        if len == 512 {
            assert_eq!(
                result,
                Ok(Answer {
                    addresses: ips.clone(),
                    ttl: 19
                })
            );
        } else {
            assert_eq!(result, Err(Error::Invalid));
        }
    }
    for pos in [0, 3, 7, 13, name.len() + 16] {
        let result = peer
            .run(&grant, async {
                let (q, client) = peer.receive(&name, 1).await;
                let mut tc = reply(&q, 0x8200);
                if pos == tc.len() {
                    tc.push(0)
                } else {
                    tc[pos] ^= 1
                }
                peer.udp.send_to(&tc, client).await.unwrap();
            })
            .await;
        assert_eq!(result, Err(Error::Invalid));
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "owned loopback only"]
async fn no_retry_after_tcp_length_eof_tc_or_mismatch() {
    let peer = Peer::bind(LOCAL).await;
    let grant = grant();
    for (len, error) in [
        (0, Error::Invalid),
        (11, Error::Invalid),
        (4097, Error::Invalid),
        (4096, Error::Io),
    ] {
        let result = peer
            .run(&grant, async {
                let (mut stream, _) = peer.fallback(1).await;
                stream.write_u16(len).await.unwrap();
                stream.shutdown().await.unwrap();
            })
            .await;
        assert_eq!(result, Err(error));
    }
    for bytes in [&[0u8][..], &[0, 12, 1, 2]] {
        let result = peer
            .run(&grant, async {
                let (mut stream, _) = peer.fallback(1).await;
                stream.write_all(bytes).await.unwrap();
                stream.shutdown().await.unwrap();
            })
            .await;
        assert_eq!(result, Err(Error::Io));
    }
    for pos in [0, 2, 13] {
        let result = peer
            .run(&grant, async {
                let (mut stream, q) = peer.fallback(1).await;
                let mut msg = reply(&q, 0x8200);
                if pos != 2 {
                    msg = answer(&q, LOCAL);
                    msg[pos] ^= 1;
                }
                stream.write_u16(msg.len() as u16).await.unwrap();
                stream.write_all(&msg).await.unwrap();
            })
            .await;
        assert_eq!(result, Err(Error::Invalid));
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "owned loopback only"]
async fn expiry_and_cancellation_release_sockets() {
    let peer = Peer::bind(LOCAL).await;
    let grant = grant();
    let lookup = |until| peer.resolver.lookup(&grant, until);
    assert_eq!(lookup(Instant::now()).await, Err(Error::Timeout));
    peer.quiet().await;
    let start = Instant::now();
    let result = peer
        .run(&grant, async {
            peer.receive(ORIGIN, 1).await;
        })
        .await;
    assert_eq!(result, Err(Error::Timeout));
    assert!((Duration::from_secs(1)..Duration::from_secs(2)).contains(&start.elapsed()));

    timeout(LIMIT, async {
        let (_, client) = tokio::select! {
            packet = peer.receive(ORIGIN, 1) => packet,
            result = lookup(Instant::now() + LIMIT) => panic!("{result:?}"),
        };
        UdpSocket::bind(client).await.unwrap();
        let (mut stream, _) = tokio::select! {
            packet = peer.fallback(1) => packet,
            result = lookup(Instant::now() + LIMIT) => panic!("{result:?}"),
        };
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        let start = Instant::now();
        let (result, ()) = tokio::join!(lookup(start + Duration::from_millis(300)), async {
            sleep(Duration::from_millis(100)).await;
            let (mut stream, _) = peer.fallback(1).await;
            stream.write_u8(0).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        assert_eq!(result, Err(Error::Timeout));
        assert!(
            (Duration::from_millis(300)..Duration::from_millis(800)).contains(&start.elapsed())
        );
    })
    .await
    .unwrap();
    peer.quiet().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "owned loopback only"]
async fn cancelled_query_unlocks_the_next_lookup() {
    let peer = Peer::bind(LOCAL).await;
    let cache = Lookup::new(grant(), peer.resolver);
    timeout(LIMIT, async {
        let (_, source) = tokio::select! {
            packet = peer.receive(ORIGIN, 1) => packet,
            result = cache.select(Instant::now() + LIMIT) => panic!("{result:?}"),
        };
        let _released = UdpSocket::bind(source).await.unwrap();
        let (result, ()) = tokio::join!(cache.select(Instant::now() + LIMIT), async {
            let (q, client) = peer.receive(ORIGIN, 1).await;
            peer.udp.send_to(&answer(&q, OTHER), client).await.unwrap();
        });
        assert_eq!(result, Ok(1));
        assert_eq!(cache.select(Instant::now() + LIMIT).await, Ok(1));
    })
    .await
    .unwrap();
    peer.quiet().await;
}
