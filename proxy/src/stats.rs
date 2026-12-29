//! Process-wide totals. Keep each transition atomic with respect to a snapshot.
use crate::relay::Idle;
use std::sync::{Arc, Mutex};

#[derive(Default, Clone, Copy)]
struct Counts {
    admitted: u64,
    pending: u64,
    active: u64,
    closed: u64,
    overflow: u64,
    payload_bytes: u64,
}

#[derive(Default)]
pub struct Stats(Mutex<Counts>);

impl Stats {
    // Acquire before spawning so even an unpolled, aborted task closes its slot.
    pub fn admit(self: &Arc<Self>) -> Session {
        let mut counts = self.0.lock().unwrap();
        counts.admitted = counts.admitted.saturating_add(1);
        counts.pending = counts.pending.saturating_add(1);
        Session {
            stats: self.clone(),
            active: false,
        }
    }

    pub fn overflow(&self) {
        let mut counts = self.0.lock().unwrap();
        counts.overflow = counts.overflow.saturating_add(1);
    }

    pub fn written(&self, bytes: usize) {
        let mut counts = self.0.lock().unwrap();
        counts.payload_bytes = counts.payload_bytes.saturating_add(bytes as u64);
    }

    pub fn line(&self, generation: u64) -> String {
        let Counts {
            admitted,
            pending,
            active,
            closed,
            overflow,
            payload_bytes,
        } = *self.0.lock().unwrap();
        format!(
            "proxy stats generation={generation} admitted={admitted} pending={pending} \
             active={active} closed={closed} overflow={overflow} payload_bytes={payload_bytes}"
        )
    }
}

pub struct Session {
    stats: Arc<Stats>,
    active: bool,
}

impl Session {
    pub fn activate(&mut self) {
        if !self.active {
            let mut counts = self.stats.0.lock().unwrap();
            counts.pending = counts.pending.saturating_sub(1);
            counts.active = counts.active.saturating_add(1);
            self.active = true;
        }
    }

    pub fn idle(&self) -> Idle {
        Idle::with_stats(self.stats.clone())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut counts = self.stats.0.lock().unwrap();
        if self.active {
            counts.active = counts.active.saturating_sub(1);
        } else {
            counts.pending = counts.pending.saturating_sub(1);
        }
        counts.closed = counts.closed.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_and_active_guards_close_once_across_generations() {
        let stats = Arc::new(Stats::default());
        assert_eq!(
            stats.line(1),
            "proxy stats generation=1 admitted=0 pending=0 active=0 closed=0 overflow=0 payload_bytes=0"
        );
        let pending = stats.admit();
        let mut active = stats.admit();
        active.activate();
        active.activate();
        stats.overflow();
        assert_eq!(
            stats.line(1),
            "proxy stats generation=1 admitted=2 pending=1 active=1 closed=0 overflow=1 payload_bytes=0"
        );
        drop(pending);
        drop(active);
        assert_eq!(
            stats.line(2),
            "proxy stats generation=2 admitted=2 pending=0 active=0 closed=2 overflow=1 payload_bytes=0"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abort_before_first_poll_releases_pending_slot() {
        let stats = Arc::new(Stats::default());
        let mut sessions = tokio::task::JoinSet::new();
        let guard = stats.admit();
        sessions.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        sessions.abort_all();
        assert!(
            sessions
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        assert_eq!(
            stats.line(2),
            "proxy stats generation=2 admitted=1 pending=0 active=0 closed=1 overflow=0 payload_bytes=0"
        );
    }

    #[test]
    fn cumulative_counters_saturate_without_losing_live_counts() {
        let stats = Arc::new(Stats(Mutex::new(Counts {
            admitted: u64::MAX,
            closed: u64::MAX,
            overflow: u64::MAX,
            payload_bytes: u64::MAX - 1,
            ..Counts::default()
        })));
        let mut session = stats.admit();
        session.activate();
        stats.overflow();
        stats.written(2);
        drop(session);
        let counts = *stats.0.lock().unwrap();
        assert_eq!(counts.admitted, u64::MAX);
        assert_eq!(counts.closed, u64::MAX);
        assert_eq!(counts.overflow, u64::MAX);
        assert_eq!(counts.payload_bytes, u64::MAX);
        assert_eq!((counts.pending, counts.active), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn count_both_directions_including_partial_writes_before_failure() {
        let stats = Arc::new(Stats::default());
        let mut session = stats.admit();
        session.activate();
        let idle = session.idle();
        idle.send(&mut Vec::new(), b"abc").await.unwrap();
        let (mut writer, reader) = tokio::io::duplex(1);
        let send = idle.send(&mut writer, b"de");
        tokio::pin!(send);
        tokio::select! {
            biased;
            _ = &mut send => panic!("second byte should wait for capacity"),
            _ = std::future::ready(()) => (),
        }
        assert_eq!(stats.0.lock().unwrap().payload_bytes, 4);
        drop(reader);
        assert!(send.await.is_err());
        assert_eq!(stats.0.lock().unwrap().payload_bytes, 4);
    }
}
