//! Local control only. No listener, network requests or configuration text in replies.
use crate::config::{Config, Listener};
use std::{io, path::Path, sync::Arc};
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};

pub enum Event {
    Stats,
    Replacement(Option<Config>),
}

fn compatible(old: &Config, new: &Config) -> bool {
    #[cfg(feature = "network-pilot")]
    if old.pilot != new.pilot {
        return false;
    }
    old.listen == new.listen
        && match (&old.listener, &new.listener) {
            (Listener::Http, Listener::Http) | (Listener::Mixed, Listener::Mixed) => true,
            (Listener::Socks(a), Listener::Socks(b)) => a.is_some() == b.is_some(),
            (Listener::Https(_, a), Listener::Https(_, b)) => a.is_some() == b.is_some(),
            _ => false,
        }
}

struct Load {
    result: oneshot::Receiver<Option<Config>>,
    deadline: Instant,
    worker: std::thread::JoinHandle<()>,
}

impl Load {
    fn start(path: Arc<Path>, load: fn(&Path) -> Option<Config>) -> io::Result<Self> {
        let (tx, result) = oneshot::channel();
        let deadline = Instant::now() + crate::SETUP;
        // A stuck filesystem read must not block the executor or delay process
        // shutdown. Keep this single slot occupied even after a timeout.
        let worker = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(load(&path));
        })?;
        Ok(Self {
            result,
            deadline,
            worker,
        })
    }

    async fn finish(&mut self) -> Result<Option<Config>, tokio::time::error::Elapsed> {
        let result = timeout_at(self.deadline, &mut self.result).await?;
        Ok(if Instant::now() < self.deadline {
            result.unwrap_or(None)
        } else {
            None
        })
    }
}

pub struct Control {
    path: Arc<Path>,
    #[cfg(unix)]
    reload: tokio::signal::unix::Signal,
    #[cfg(unix)]
    stats: tokio::signal::unix::Signal,
    load: Option<Load>,
    timed_out: Option<std::thread::JoinHandle<()>>,
}

impl Control {
    pub fn new(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            path: path.into(),
            #[cfg(unix)]
            reload: signal(SignalKind::hangup())?,
            #[cfg(unix)]
            stats: signal(SignalKind::user_defined1())?,
            load: None,
            timed_out: None,
        })
    }

    #[cfg(unix)]
    async fn signal(&mut self) -> bool {
        tokio::select! {
            _ = self.stats.recv() => false,
            _ = self.reload.recv() => true,
        }
    }

    #[cfg(not(unix))]
    async fn signal(&mut self) -> bool {
        std::future::pending().await
    }

    // Cancellation-safe across accepts, task completions and shutdown.
    pub async fn next(&mut self, current: &Config) -> Event {
        if self.load.is_none() {
            if !self.signal().await {
                return Event::Stats;
            }
            if self
                .timed_out
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
            {
                return Event::Replacement(None);
            }
            self.timed_out = None;
            let Ok(load) = Load::start(self.path.clone(), current.loader()) else {
                return Event::Replacement(None);
            };
            self.load = Some(load);
        }
        let result = self.load.as_mut().unwrap().finish().await;
        let load = self.load.take().unwrap();
        match result {
            Ok(candidate) => Event::Replacement(candidate.filter(|new| compatible(current, new))),
            Err(_) => {
                // Drop the receiver, so a late result can never be installed.
                self.timed_out = Some(load.worker);
                Event::Replacement(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config::parse(
            "proxy 1\nlisten http [::1]:1\nallow [::1]:2\ndefault direct",
            |_| None,
        )
        .unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn late_or_disconnected_worker_cannot_activate() {
        let (tx, result) = oneshot::channel();
        let mut load = Load {
            result,
            deadline: Instant::now(),
            worker: std::thread::spawn(|| {}),
        };
        assert!(load.finish().await.is_err());
        drop(load);
        assert!(tx.send(Some(sample())).is_err());

        let (tx, result) = oneshot::channel();
        drop(tx);
        let mut load = Load {
            result,
            deadline: Instant::now() + crate::SETUP,
            worker: std::thread::spawn(|| {}),
        };
        assert!(load.finish().await.unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires isolated loopback TCP"]
    async fn shutdown_during_load_drops_the_result_without_waiting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut control = Control::new(Path::new("unused")).unwrap();
        let (tx, result) = oneshot::channel();
        control.load = Some(Load {
            result,
            deadline: Instant::now() + crate::SETUP,
            worker: std::thread::spawn(|| {}),
        });
        // Yield once to let the control branch start waiting for its result.
        let run = crate::run(listener, sample(), tokio::task::yield_now(), Some(control));
        tokio::time::timeout(std::time::Duration::from_secs(1), run)
            .await
            .unwrap()
            .unwrap();
        assert!(tx.send(Some(sample())).is_err());
    }
}
