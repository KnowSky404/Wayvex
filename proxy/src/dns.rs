//! One bounded DNS transaction against an explicitly configured loopback resolver.
mod cache;
mod wire;
pub use cache::Lookup;

use crate::config::Destination;
use domain::base::Name;
use octseq::Array;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, sleep_until},
};
use wire::{Query, Response};

const UDP_LIMIT: usize = 512;
const TCP_LIMIT: usize = 4096;
pub const MAX_ADDRESSES: usize = 8;

#[derive(Clone, Copy)]
pub enum Family {
    A,
    Aaaa,
}

pub struct Grant {
    name: Name<Array<255>>,
    family: Family,
    allowed: Vec<IpAddr>,
    #[cfg(feature = "network-pilot")]
    recursion_desired: bool,
}

impl Grant {
    pub fn new(host: &str, family: Family, allowed: &[IpAddr]) -> Option<Self> {
        let host = Destination::dns_name(host)?;
        if !host.ends_with(".test") || !(1..=MAX_ADDRESSES).contains(&allowed.len()) {
            return None;
        }
        for (i, ip) in allowed.iter().enumerate() {
            if !ip.is_loopback()
                || ip.is_ipv4() != matches!(family, Family::A)
                || allowed[..i].contains(ip)
            {
                return None;
            }
        }
        Some(Self {
            name: host.parse().ok()?,
            family,
            allowed: allowed.to_vec(),
            #[cfg(feature = "network-pilot")]
            recursion_desired: false,
        })
    }

    // The caller validates the origin scope. DNS can only confirm that one
    // preapproved address. It cannot supply an alternative destination.
    #[cfg(feature = "network-pilot")]
    pub fn new_pilot(host: &str, address: Ipv4Addr) -> Option<Self> {
        let host = crate::config::pilot::name(host)?;
        Some(Self {
            name: host.parse().ok()?,
            family: Family::A,
            allowed: vec![IpAddr::V4(address)],
            recursion_desired: true,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub addresses: Vec<IpAddr>,
    pub ttl: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    NxDomain,
    NoData,
    ServFail,
    Timeout,
    Entropy,
    Io,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

fn deadline(setup: Instant) -> Instant {
    setup.min(Instant::now() + Duration::from_secs(1))
}

fn check(until: Instant) -> Result<(), Error> {
    if Instant::now() >= until {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Resolver(SocketAddr);

impl Resolver {
    pub fn new(peer: SocketAddr) -> Option<Self> {
        if !peer.ip().is_loopback()
            || peer.port() == 0
            || matches!(peer, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        {
            return None;
        }
        Some(Self(peer))
    }

    async fn lookup(&self, grant: &Grant, setup: Instant) -> Result<(Answer, Instant), Error> {
        let until = deadline(setup);
        check(until)?;
        // Both sockets are owned by this future. Dropping it cancels all I/O.
        tokio::select! {
            biased;
            _ = sleep_until(until) => Err(Error::Timeout),
            result = self.exchange(grant, until) => {
                check(until)?;
                result
            }
        }
    }

    async fn exchange(&self, grant: &Grant, until: Instant) -> Result<(Answer, Instant), Error> {
        let query = Query::new(grant, None)?;
        let local = if self.0.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        check(until)?;
        let socket = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
        check(until)?;
        socket.connect(self.0).await?;
        check(until)?;
        if socket.send(query.bytes()).await? != query.bytes().len() {
            return Err(Error::Io);
        }
        let mut buf = [0; UDP_LIMIT + 1];
        check(until)?;
        let len = socket.recv(&mut buf).await?;
        let received = Instant::now();
        drop(socket);
        check(until)?;
        if len > UDP_LIMIT {
            return Err(Error::Invalid);
        }
        match query.decode(&buf[..len])? {
            Response::Complete(answer) => Ok((answer, received)),
            Response::Truncated => self.tcp(grant, query.id(), until).await,
        }
    }

    async fn tcp(
        &self,
        grant: &Grant,
        previous: u16,
        until: Instant,
    ) -> Result<(Answer, Instant), Error> {
        let query = Query::new(grant, Some(previous))?;
        check(until)?;
        let mut stream = TcpStream::connect(self.0).await?;
        check(until)?;
        stream.write_u16(query.bytes().len() as u16).await?;
        check(until)?;
        stream.write_all(query.bytes()).await?;
        check(until)?;
        let len = usize::from(stream.read_u16().await?);
        if !(12..=TCP_LIMIT).contains(&len) {
            return Err(Error::Invalid);
        }
        let mut frame = vec![0; len];
        check(until)?;
        stream.read_exact(&mut frame).await?;
        let received = Instant::now();
        check(until)?;
        match query.decode(&frame)? {
            Response::Complete(answer) => Ok((answer, received)),
            Response::Truncated => Err(Error::Invalid),
        }
    }
}

#[cfg(test)]
mod tests;
