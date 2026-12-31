//! Precompute only the wire form for the configured hop. No Debug or Display.
use crate::config::material;
use base64ct::{Base64, Encoding};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn pair(base: &Path, file: &str) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    parse_pair(Zeroizing::new(material(base, file, true, 512)?))
}

fn parse_pair(mut data: Zeroizing<Vec<u8>>) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    if data.last() == Some(&b'\n') {
        data.pop();
    }
    let split = data.iter().position(|&b| b == b':')?;
    if !(1..=255).contains(&split)
        || !(1..=255).contains(&(data.len() - split - 1))
        || !data.iter().all(|b| matches!(b, b' '..=b'~'))
    {
        return None;
    }
    Some((data, split))
}

// Fixed-size padded comparisons avoid early exits on a secret length or prefix.
pub struct Basic {
    token: Zeroizing<Vec<u8>>,
    len: usize,
}

impl Basic {
    pub fn load(base: &Path, file: &str) -> Option<Self> {
        let (data, _) = pair(base, file)?;
        Self::encode(&data)
    }

    fn encode(data: &[u8]) -> Option<Self> {
        let mut token = Zeroizing::new(vec![0; 684]); // base64 of up to 511 bytes
        let len = Base64::encode(data, &mut token).ok()?.len();
        Some(Self { token, len })
    }

    #[cfg(feature = "network-pilot")]
    pub fn load_distinct(base: &Path, file: &str, client: &Password) -> Option<Self> {
        let (data, split) = pair(base, file)?;
        Self::encode_distinct(&data, split, client)
    }

    #[cfg(feature = "network-pilot")]
    fn encode_distinct(data: &[u8], split: usize, client: &Password) -> Option<Self> {
        // Compare the entire padded RFC 1929 packet, including both lengths.
        // Its temporary Zeroizing buffer drops before we encode Basic.
        let same = client
            .packet
            .ct_eq(&Password::encode(data, split).packet[..]);
        if bool::from(same) {
            return None;
        }
        Self::encode(data)
    }

    #[cfg(feature = "network-pilot")]
    pub fn same_credential(&self, other: &Self) -> bool {
        (self.token.ct_eq(&other.token[..]) & self.len.ct_eq(&other.len)).into()
    }

    pub fn accepts(&self, value: &[u8]) -> bool {
        let Some(space) = value.iter().position(|&b| b == b' ') else {
            return false;
        };
        let supplied = value[space..].trim_ascii_start();
        if !value[..space].eq_ignore_ascii_case(b"basic") || supplied.len() > self.token.len() {
            return false;
        }
        let mut padded = Zeroizing::new([0u8; 684]);
        padded[..supplied.len()].copy_from_slice(supplied);
        (self.token.ct_eq(&padded[..]) & self.len.ct_eq(&supplied.len())).into()
    }

    pub fn append(&self, head: &mut String) {
        head.push_str("Proxy-Authorization: Basic ");
        head.push_str(std::str::from_utf8(&self.token[..self.len]).expect("base64 is ASCII"));
        head.push_str("\r\n");
    }
}

pub const PACKET: usize = 3 + 2 * 255;

pub struct Password {
    packet: Zeroizing<Vec<u8>>,
    len: usize,
}

impl Password {
    pub fn load(base: &Path, file: &str) -> Option<Self> {
        let (data, split) = pair(base, file)?;
        Some(Self::encode(&data, split))
    }

    fn encode(data: &[u8], split: usize) -> Self {
        let mut packet = Zeroizing::new(Vec::with_capacity(PACKET));
        packet.extend([1, split as u8]);
        packet.extend_from_slice(&data[..split]);
        packet.push((data.len() - split - 1) as u8);
        packet.extend_from_slice(&data[split + 1..]);
        let len = packet.len();
        packet.resize(PACKET, 0);
        Self { packet, len }
    }

    pub fn accepts(&self, packet: &[u8; PACKET]) -> bool {
        self.packet.ct_eq(packet).into()
    }

    pub fn request(&self) -> &[u8] {
        &self.packet[..self.len]
    }
}

#[cfg(all(test, feature = "network-pilot"))]
#[test]
fn pilot_compares_the_parsed_basic_pair() {
    let parse = |bytes: &[u8]| {
        let (data, _) = parse_pair(Zeroizing::new(bytes.to_vec())).unwrap();
        Basic::encode(&data).unwrap()
    };
    let first = parse(b"a:b:c");
    assert!(first.same_credential(&parse(b"a:b:c\n")));
    for different in [b"x:b:c".as_slice(), b"a:b:d", b"a:b", b"a:b:c "] {
        assert!(!first.same_credential(&parse(different)));
    }
}

#[cfg(all(test, feature = "network-pilot"))]
#[test]
fn pilot_requires_distinct_socks_and_basic_pairs() {
    let parse = |bytes: &[u8]| parse_pair(Zeroizing::new(bytes.to_vec())).unwrap();
    for local in [b"a:b:c".as_slice(), b"a:b:c\n"] {
        let (data, split) = parse(local);
        let client = Password::encode(&data, split);
        assert!(client.request() == b"\x01\x01a\x03b:c");
        for same in [b"a:b:c".as_slice(), b"a:b:c\n"] {
            let (data, split) = parse(same);
            assert!(Basic::encode_distinct(&data, split, &client).is_none());
        }
        for different in [b"x:b:c".as_slice(), b"a:b:d", b"a:b", b"a:b:c ", b"ab::c\n"] {
            let (data, split) = parse(different);
            let upstream = Basic::encode_distinct(&data, split, &client).unwrap();
            assert!(upstream.same_credential(&Basic::encode(&data).unwrap()));
        }
    }
}
