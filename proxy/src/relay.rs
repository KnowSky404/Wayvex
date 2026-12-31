use crate::stats::Stats;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, sleep_until},
};

const IDLE: Duration = Duration::from_secs(30);
pub const BUFFER: usize = 16 * 1024;

// Both directions share one deadline. Only positive payload writes extend it.
pub struct Idle {
    deadline: Mutex<Instant>,
    limit: Option<Instant>,
    stats: Arc<Stats>,
}

impl Idle {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::with_stats(Arc::default())
    }

    pub fn with_stats(stats: Arc<Stats>) -> Self {
        Self {
            deadline: Mutex::new(Instant::now() + IDLE),
            limit: None,
            stats,
        }
    }

    pub fn with_limit(mut self, limit: Instant) -> Self {
        self.limit = Some(limit);
        self
    }

    // Apply the non-renewable cap both to the wakeup and to every
    // payload write, even if the sink stays ready across expiry.
    fn expires_at(&self) -> Instant {
        let idle = *self.deadline.lock().unwrap();
        self.limit.map_or(idle, |limit| idle.min(limit))
    }

    pub async fn expired(&self) {
        loop {
            let at = self.expires_at();
            if Instant::now() >= at {
                return;
            }
            sleep_until(at).await;
        }
    }

    pub async fn send(
        &self,
        sink: &mut (impl AsyncWrite + Unpin),
        mut pending: &[u8],
    ) -> io::Result<()> {
        while !pending.is_empty() {
            let written = poll_fn(|cx| {
                let at = self.expires_at();
                if Instant::now() >= at {
                    return std::task::Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                Pin::new(&mut *sink).poll_write(cx, pending)
            })
            .await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending = &pending[written..];
            *self.deadline.lock().unwrap() = Instant::now() + IDLE;
            self.stats.written(written);
        }
        sink.flush().await
    }
}

async fn pump(
    mut source: impl AsyncReadExt + Unpin,
    mut sink: impl AsyncWriteExt + Unpin,
    mut buffer: Vec<u8>,
    idle: &Idle,
) -> io::Result<()> {
    idle.send(&mut sink, &buffer).await?;
    buffer.resize(BUFFER, 0);
    loop {
        let n = source.read(&mut buffer).await?;
        if n == 0 {
            return sink.shutdown().await;
        }
        idle.send(&mut sink, &buffer[..n]).await?;
    }
}

pub async fn tunnel(
    mut client: crate::Stream,
    mut peer: crate::Stream,
    early: Vec<u8>,
    peer_early: Vec<u8>,
    idle: &Idle,
) -> io::Result<()> {
    let result = {
        let (cr, cw) = tokio::io::split(&mut client);
        let (pr, pw) = tokio::io::split(&mut peer);
        tokio::try_join!(pump(cr, pw, early, idle), pump(pr, cw, peer_early, idle))
    };
    // On TLS truncation the opposite hop must not receive a clean EOF.
    // Dropping TLS omits close_notify. Abort a plaintext tunnel with RST.
    if result.is_err()
        && let Some(tcp) = client.plain().xor(peer.plain())
    {
        let _ = tcp.set_zero_linger();
    }
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn stalled_sink_limits_read_ahead_to_one_payload_buffer() {
        let limit = 16 * 1024;
        let (mut input, source) = tokio::io::duplex(2 * limit);
        let (sink, mut output) = tokio::io::duplex(1);
        let bytes = vec![0x55; 2 * limit];
        input.write_all(&bytes).await.unwrap();
        let idle = Idle::new();
        let copy = pump(source, sink, Vec::new(), &idle);
        tokio::pin!(copy);
        // The sink accepts just one byte. Poll until blocked, then measure
        // how much room the pump freed in the full input pipe.
        tokio::select! {
            biased;
            _ = &mut copy => panic!("pump returned before EOF"),
            _ = std::future::ready(()) => (),
        }
        let extra = vec![0xaa; 2 * limit];
        assert_eq!(input.write(&extra).await.unwrap(), limit);
        input.shutdown().await.unwrap();
        let mut received = Vec::new();
        let (sent, read) = tokio::join!(copy, output.read_to_end(&mut received));
        sent.unwrap();
        assert_eq!(read.unwrap(), 3 * limit);
        assert_eq!(received, [bytes.as_slice(), &extra[..limit]].concat());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn active_stream_cannot_write_past_its_absolute_limit() {
        let idle = Idle::new();
        let mut sink = Vec::new();
        idle.send(&mut sink, b"before").await.unwrap();
        let limit = Instant::now();
        let idle = idle.with_limit(limit);
        assert!(*idle.deadline.lock().unwrap() > limit);
        assert_eq!(idle.expires_at(), limit);
        let error = idle.send(&mut sink, b"late").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(sink, b"before");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_before_ready_write() {
        let idle = Idle::new();
        *idle.deadline.lock().unwrap() = Instant::now();
        let mut sink = Vec::new();
        let err = idle.send(&mut sink, b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(sink.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn write_ready_after_expiry_does_not_revive_a_stalled_stream() {
        let idle = Idle::new();
        let (mut writer, mut reader) = tokio::io::duplex(1);
        writer.write_all(b"a").await.unwrap();
        {
            let send = idle.send(&mut writer, b"b");
            tokio::pin!(send);
            tokio::select! {
                biased;
                _ = &mut send => panic!("write must wait for capacity"),
                _ = std::future::ready(()) => (),
            }
            *idle.deadline.lock().unwrap() = Instant::now();
            assert_eq!(reader.read_u8().await.unwrap(), b'a');
            assert_eq!(send.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
        drop(writer);
        assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
