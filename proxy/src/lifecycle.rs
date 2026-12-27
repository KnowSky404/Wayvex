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
