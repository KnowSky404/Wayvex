//! Opt-in Linux acceptance of the actual listener loop on owned loopback sockets.
use super::*;
use tokio::{io::AsyncReadExt, runtime::Handle, sync::oneshot};

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated loopback TCP"]
async fn session_tasks_are_joined() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let config = Config::parse(
        &format!("proxy 1\nlisten http {address}\nallow {target}\ndefault direct"),
        |_| None,
    )
    .unwrap();
    let metrics = Handle::current().metrics();
    assert_eq!(metrics.num_alive_tasks(), 0);
    let (stop, stopped) = oneshot::channel();
    let server = serve_on(listener, config, async { stopped.await.unwrap() });
    // Join both drivers in the root future. Only actual session tasks
    // contribute to the runtime count, including pending handshakes.
    let driver = async {
        let mut active = TcpStream::connect(address).await.unwrap();
        let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        active.write_all(head.as_bytes()).await.unwrap();
        let (mut peer, _) = origin.accept().await.unwrap();
        let mut reply = vec![0; http::OK.len()];
        active.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, http::OK);
        assert_eq!(metrics.num_alive_tasks(), 1);
        let mut pending = Vec::new();
        for _ in 0..31 {
            pending.push(TcpStream::connect(address).await.unwrap());
        }
        let mut excess = TcpStream::connect(address).await.unwrap();
        assert_eq!(excess.read(&mut reply).await.unwrap(), 0);
        assert_eq!(metrics.num_alive_tasks(), 32);

        stop.send(()).unwrap();
        for mut socket in pending {
            assert_eq!(socket.read(&mut reply).await.unwrap(), 0);
        }
        assert_eq!(metrics.num_alive_tasks(), 1);
        active.write_all(b"x").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'x');
        // Keep the active session open until the grace deadline forces abort.
        assert_eq!(peer.read(&mut reply).await.unwrap(), 0);
        assert_eq!(active.read(&mut reply).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(8), async {
        tokio::try_join!(server, async {
            driver.await;
            Ok(())
        })
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(metrics.num_alive_tasks(), 0);
    TcpListener::bind(address).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated loopback DNS and TCP"]
async fn dns_waiters_share_the_session_cap_and_cancel_on_stop() {
    use tokio::net::UdpSocket;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(resolver).await.unwrap();
    let name = format!("origin.test:{}", target.port());
    let settings = format!(
        "proxy 1\nlisten http {address}\nresolver {resolver}\n\
         allow {name} dns A 127.0.0.1\ndefault direct"
    );
    let config = Config::parse(&settings, |_| None).unwrap();
    let metrics = Handle::current().metrics();
    assert_eq!(metrics.num_alive_tasks(), 0);
    let (stop, stopped) = oneshot::channel();
    let server = serve_on(listener, config, async { stopped.await.unwrap() });
    let driver = async {
        let head = format!("CONNECT {name} HTTP/1.1\r\nHost: {name}\r\n\r\n");
        let mut pending = Vec::new();
        for _ in 0..32 {
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(head.as_bytes()).await.unwrap();
            pending.push(client);
        }
        let mut packet = [0; 513];
        let (size, source) = udp.recv_from(&mut packet).await.unwrap();
        assert_eq!(size, 29);
        assert!(source.ip().is_loopback());
        let mut excess = TcpStream::connect(address).await.unwrap();
        assert_eq!(excess.read(&mut packet).await.unwrap(), 0);
        assert_eq!(metrics.num_alive_tasks(), 32);
        stop.send(()).unwrap();
        for mut client in pending {
            assert_eq!(client.read(&mut packet).await.unwrap(), 0);
        }
        // A single outstanding query owned by a session. No queued retry,
        // fallback or target connection can survive cancellation.
        UdpSocket::bind(source).await.unwrap();
        let unexpected = async {
            tokio::select! {
                _ = udp.recv_from(&mut packet) => panic!("extra query"),
                _ = tcp.accept() => panic!("unexpected TCP fallback"),
                _ = origin.accept() => panic!("premature dial"),
            }
        };
        assert!(
            timeout(Duration::from_millis(20), unexpected)
                .await
                .is_err()
        );
    };
    timeout(Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(server, driver);
        result.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(metrics.num_alive_tasks(), 0);
    TcpListener::bind(address).await.unwrap();
}
