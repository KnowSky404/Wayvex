//! RFC 1928 CONNECT for explicitly trusted, no-auth loopback clients.
use crate::config::Destination;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;

pub fn failure(status: u8) -> Vec<u8> {
    vec![VERSION, status, 0, 1, 0, 0, 0, 0, 0, 0]
}

pub fn connected(bound: SocketAddr) -> Vec<u8> {
    let mut reply = vec![VERSION, 0, 0];
    match bound.ip() {
        IpAddr::V4(ip) => {
            reply.push(1);
            reply.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(4);
            reply.extend(ip.octets());
        }
    }
    reply.extend(bound.port().to_be_bytes());
    reply
}

// Read exact fields so bytes coalesced with the request stay in the stream.
pub async fn receive(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<Destination, Vec<u8>> {
    let silent = |_: io::Error| Vec::new();
    if stream.read_u8().await.map_err(silent)? != VERSION {
        return Err(Vec::new());
    }
    let count = stream.read_u8().await.map_err(silent)? as usize;
    let mut methods = [0; 255];
    stream
        .read_exact(&mut methods[..count])
        .await
        .map_err(silent)?;
    // This listener supports only no-auth. Inspect only the advertised bytes.
    if !methods[..count].contains(&0) {
        return Err(vec![VERSION, 0xff]);
    }
    stream.write_all(&[VERSION, 0]).await.map_err(silent)?;

    let malformed = |_: io::Error| failure(1);
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.map_err(malformed)?;
    let [version, command, reserved, kind] = header;
    if version != VERSION || reserved != 0 {
        return Err(failure(1));
    }
    if command != 1 {
        return Err(failure(7));
    }
    let ip = match kind {
        1 => IpAddr::V4(Ipv4Addr::from(stream.read_u32().await.map_err(malformed)?)),
        4 => IpAddr::V6(Ipv6Addr::from(stream.read_u128().await.map_err(malformed)?)),
        3 => {
            let size = stream.read_u8().await.map_err(malformed)? as usize;
            let mut address = [0; 255];
            stream
                .read_exact(&mut address[..size])
                .await
                .map_err(malformed)?;
            let port = stream.read_u16().await.map_err(malformed)?;
            if port == 0 {
                return Err(failure(1));
            }
            return std::str::from_utf8(&address[..size])
                .ok()
                .and_then(|name| Destination::name(name, port))
                .ok_or_else(|| failure(8));
        }
        _ => return Err(failure(8)),
    };
    let port = stream.read_u16().await.map_err(malformed)?;
    if port == 0 {
        return Err(failure(1));
    }
    Ok(Destination::Address(SocketAddr::new(ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn fragmented_name_and_coalesced_tail() {
        let (mut client, mut server) = tokio::io::duplex(1);
        let writer = async {
            client.write_all(&[5, 2, 1, 0]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0500);
            client.write_all(&[5, 1, 0, 3, 6]).await.unwrap();
            client.write_all(b"A.Test").await.unwrap();
            client.write_all(&[0x12, 0x34, 0xff]).await.unwrap();
        };
        let reader = async {
            assert_eq!(
                receive(&mut server).await,
                Ok(Destination::Name("a.test".into(), 0x1234))
            );
            assert_eq!(server.read_u8().await.unwrap(), 0xff);
        };
        tokio::join!(writer, reader);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_second_negotiation_or_method_fallback() {
        for greeting in [
            &[4, 1, 0][..],
            &[5],
            &[5, 2, 0],
            &[5, 2, 1, 2],
            &[5, 2, 2, 1],
        ] {
            let (mut client, mut server) = tokio::io::duplex(32);
            client.write_all(greeting).await.unwrap();
            client.shutdown().await.unwrap();
            let expected = if greeting.len() == 4 {
                vec![5, 255]
            } else {
                Vec::new()
            };
            assert_eq!(receive(&mut server).await, Err(expected));
            drop(server);
            let mut extra = Vec::new();
            assert_eq!(client.read_to_end(&mut extra).await.unwrap(), 0);
        }
    }
}
