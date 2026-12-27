use std::{io, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep_until},
};

const IDLE: Duration = Duration::from_secs(30);

async fn pump(
    mut source: impl AsyncReadExt + Unpin,
    mut sink: impl AsyncWriteExt + Unpin,
    mut buffer: Vec<u8>,
    deadline: &Mutex<Instant>,
) -> io::Result<()> {
    // Flush any bytes read alongside the CONNECT head before reading again.
    loop {
        let mut pending = buffer.as_slice();
        while !pending.is_empty() {
            if Instant::now() >= *deadline.lock().unwrap() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let written = sink.write(pending).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending = &pending[written..];
            *deadline.lock().unwrap() = Instant::now() + IDLE;
        }
        buffer.resize(16 * 1024, 0);
        let n = source.read(&mut buffer).await?;
        if n == 0 {
            return sink.shutdown().await;
        }
        buffer.truncate(n);
    }
}

pub async fn tunnel(mut client: TcpStream, mut peer: TcpStream, early: Vec<u8>) {
    let (cr, cw) = client.split();
    let (pr, pw) = peer.split();
    let deadline = Mutex::new(Instant::now() + IDLE);
    let transfer = async {
        tokio::try_join!(
            pump(cr, pw, early, &deadline),
            pump(pr, cw, Vec::new(), &deadline)
        )
    };
    let idle = async {
        loop {
            let at = *deadline.lock().unwrap();
            if Instant::now() >= at {
                break;
            }
            sleep_until(at).await;
        }
    };
    tokio::select! {
        biased;
        _ = idle => (),
        _ = transfer => (),
    }
}
