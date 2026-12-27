//! One cache slot per authorized name, port and family in this snapshot.
use super::{Answer, Error, Grant, Resolver, check};
use std::time::Duration;
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};

struct Cached {
    answer: Answer,
    expires: Instant,
}

impl Cached {
    fn new(answer: Answer, received: Instant) -> Option<Self> {
        let ttl = Duration::from_secs(answer.ttl.into());
        (!ttl.is_zero()).then(|| Self {
            answer,
            expires: received + ttl,
        })
    }

    fn fresh(&self, now: Instant) -> bool {
        now < self.expires
    }
}

pub struct Lookup {
    grant: Grant,
    resolver: Resolver,
    slot: Mutex<Option<Cached>>,
}

impl Lookup {
    pub fn new(grant: Grant, resolver: Resolver) -> Self {
        Self {
            grant,
            resolver,
            slot: Mutex::new(None),
        }
    }

    // Only an index into this grant's prevalidated routes may leave the cache.
    fn index(&self, answer: &Answer) -> Result<usize, Error> {
        if answer
            .addresses
            .iter()
            .any(|ip| !self.grant.allowed.contains(ip))
        {
            return Err(Error::Denied);
        }
        self.grant
            .allowed
            .iter()
            .position(|ip| answer.addresses.contains(ip))
            .ok_or(Error::Invalid)
    }

    pub async fn select(&self, setup: Instant) -> Result<usize, Error> {
        let until = super::deadline(setup);
        // The same budget covers waiting, UDP and TCP. Only this grant waits
        // on its in-flight query. Cancellation drops the guard and sockets.
        let mut slot = timeout_at(until, self.slot.lock())
            .await
            .map_err(|_| Error::Timeout)?;
        check(until)?;
        if let Some(entry) = slot.as_ref().filter(|entry| entry.fresh(Instant::now())) {
            return self.index(&entry.answer);
        }
        *slot = None;
        let (answer, received) = self.resolver.lookup(&self.grant, until).await?;
        let index = self.index(&answer)?;
        check(until)?;
        *slot = Cached::new(answer, received);
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Family;
    use std::net::IpAddr;

    #[test]
    fn receipt_expiry_boundary_and_zero_bypass() {
        let received = Instant::now();
        let answer = |ttl| Answer {
            addresses: vec![IpAddr::from([127, 0, 0, 1])],
            ttl,
        };
        assert!(Cached::new(answer(0), received).is_none());
        let cached = Cached::new(answer(60), received).unwrap();
        let expires = received + Duration::from_secs(60);
        assert!(cached.fresh(expires - Duration::from_nanos(1)));
        assert!(!cached.fresh(expires));
        assert!(!cached.fresh(expires + Duration::from_nanos(1)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hit_rechecks_membership_order_and_waiters_keep_their_deadlines() {
        let ips = [IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2])];
        let lookup = Lookup::new(
            Grant::new("origin.test", Family::A, &ips).unwrap(),
            Resolver::new("127.0.0.1:2".parse().unwrap()).unwrap(),
        );
        let mut locked = lookup.slot.lock().await;
        let fill = |addresses| Cached::new(Answer { addresses, ttl: 60 }, Instant::now());
        *locked = fill(vec![ips[1], ips[0]]);
        let budget = || Instant::now() + Duration::from_secs(1);
        assert_eq!(
            lookup
                .select(Instant::now() + Duration::from_millis(10))
                .await,
            Err(Error::Timeout)
        );
        drop(locked);
        assert_eq!(lookup.select(budget()).await, Ok(0));
        *lookup.slot.lock().await = fill(vec![ips[1]]);
        assert_eq!(lookup.select(budget()).await, Ok(1));
        *lookup.slot.lock().await = fill(vec![ips[0], IpAddr::from([127, 0, 0, 3])]);
        assert_eq!(lookup.select(budget()).await, Err(Error::Denied));
        assert_eq!(lookup.select(Instant::now()).await, Err(Error::Timeout));
    }
}
