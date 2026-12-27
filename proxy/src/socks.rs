//! RFC 1928 CONNECT for explicitly trusted, loopback clients.
use crate::auth::{PACKET, Password};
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
    packet(0, &Destination::Address(bound))
}

// CONNECT requests and successful downstream replies share the address encoding.
fn packet(code: u8, address: &Destination) -> Vec<u8> {
    let mut bytes = vec![VERSION, code, 0];
    let port = match address {
        Destination::Address(addr) => {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    bytes.push(1);
                    bytes.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    bytes.push(4);
                    bytes.extend(ip.octets());
                }
            }
            addr.port()
        }
        Destination::Name(name, port) => {
            bytes.extend([3, name.len() as u8]); // Validated LDH name, at most 253 bytes.
            bytes.extend(name.as_bytes());
            *port
        }
    };
    bytes.extend(port.to_be_bytes());
    bytes
}

pub async fn connect(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    target: &Destination,
    auth: Option<&Password>,
) -> io::Result<()> {
    let invalid = io::ErrorKind::InvalidData;
    let method = if auth.is_some() { 2 } else { 0 };
    stream.write_all(&[VERSION, 1, method]).await?;
    if stream.read_u16().await?.to_be_bytes() != [VERSION, method] {
        return Err(invalid.into());
    }
    if let Some(auth) = auth {
        stream.write_all(auth.request()).await?;
        if stream.read_u16().await?.to_be_bytes() != [1, 0] {
            return Err(invalid.into());
        }
    }
    stream.write_all(&packet(1, target)).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let [VERSION, status, 0, kind] = header else {
        return Err(invalid.into());
    };
    // BND.ADDR is never a new destination. Consume it without resolving it
    // or reading any following payload, including on a failure reply.
    read_address(stream, kind).await.map_err(|_| invalid)?;
    if status != 0 {
        return Err(invalid.into());
    }
    Ok(())
}

// RFC 1929 lengths are single octets. Read exactly one packet, including
// both length fields in the comparison, without consuming any CONNECT bytes.
async fn verify(stream: &mut (impl AsyncRead + Unpin), auth: &Password) -> io::Result<bool> {
    let mut packet = zeroize::Zeroizing::new([0; PACKET]);
    stream.read_exact(&mut packet[..2]).await?;
    if packet[0] != 1 || packet[1] == 0 {
        return Ok(false);
    }
    let split = 2 + usize::from(packet[1]);
    stream.read_exact(&mut packet[2..=split]).await?;
    let length = usize::from(packet[split]);
    if length == 0 {
        return Ok(false);
    }
    stream
        .read_exact(&mut packet[split + 1..=split + length])
        .await?;
    Ok(auth.accepts(&packet))
}

// Read exact fields so bytes coalesced with the request stay in the stream.
pub async fn receive(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: Option<&Password>,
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
    let method = if auth.is_some() { 2 } else { 0 };
    if !methods[..count].contains(&method) {
        return Err(vec![VERSION, 0xff]);
    }
    stream.write_all(&[VERSION, method]).await.map_err(silent)?;
    if let Some(auth) = auth {
        if !verify(stream, auth).await.unwrap_or(false) {
            return Err(vec![1, 1]);
        }
        stream.write_all(&[1, 0]).await.map_err(silent)?;
    }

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
    let target = read_address(stream, kind).await.map_err(failure)?;
    let port = match &target {
        Destination::Address(addr) => addr.port(),
        Destination::Name(_, port) => *port,
    };
    if port == 0 {
        return Err(failure(1));
    }
    Ok(target)
}

// Errors carry only local REP codes. An upstream reply may have a zero port.
async fn read_address(stream: &mut (impl AsyncRead + Unpin), kind: u8) -> Result<Destination, u8> {
    let malformed = |_: io::Error| 1u8;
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
            return std::str::from_utf8(&address[..size])
                .ok()
                .and_then(|name| Destination::name(name, port))
                .ok_or(8);
        }
        _ => return Err(8),
    };
    let port = stream.read_u16().await.map_err(malformed)?;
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
                receive(&mut server, None).await,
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
            assert_eq!(receive(&mut server, None).await, Err(expected));
            drop(server);
            let mut extra = Vec::new();
            assert_eq!(client.read_to_end(&mut extra).await.unwrap(), 0);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn complete_bound_address_required_before_relay() {
        let target = Destination::authority("a.test:443").unwrap();
        for reply in [
            &[5, 0, 0, 1, 127, 0, 0, 1, 0, 0][..],
            &[
                5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
            ],
            b"\x05\x00\x00\x03\x06b.test\x00\x00",
        ] {
            for end in 0..=reply.len() {
                let (mut client, mut server) = tokio::io::duplex(1);
                let upstream = async {
                    let mut greeting = [0; 3];
                    server.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    server.write_all(&[5, 0]).await.unwrap();
                    let mut req = [0; 13];
                    server.read_exact(&mut req).await.unwrap();
                    assert_eq!(&req, b"\x05\x01\x00\x03\x06a.test\x01\xbb");
                    server.write_all(&reply[..end]).await.unwrap();
                    if end == reply.len() {
                        server.write_u8(0xff).await.unwrap();
                    }
                    server.shutdown().await.unwrap();
                };
                let downstream = async {
                    assert_eq!(
                        connect(&mut client, &target, None).await.is_ok(),
                        end == reply.len()
                    );
                    if end == reply.len() {
                        assert_eq!(client.read_u8().await.unwrap(), 0xff);
                    }
                };
                tokio::join!(upstream, downstream);
            }
        }
    }
}
