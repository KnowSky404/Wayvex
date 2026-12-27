// Synthetic peer bytes independent of the codec under test.
mod loopback;
use super::*;
use crate::config::Config;

const ORIGIN: &[u8] = b"\x06origin\x04test\0";
const PTR: &[u8] = b"\xc0\x0c";
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn question(id: u16, name: &[u8], kind: u16) -> Vec<u8> {
    let mut msg = id.to_be_bytes().to_vec();
    msg.extend(b"\0\0\0\x01\0\0\0\0\0\0");
    msg.extend(name);
    msg.extend(kind.to_be_bytes());
    msg.extend([0, 1]);
    msg
}

fn reply(query: &[u8], flags: u16) -> Vec<u8> {
    let mut msg = query.to_vec();
    msg[2..4].copy_from_slice(&flags.to_be_bytes());
    msg
}

fn append(msg: &mut Vec<u8>, owner: &[u8], ttl: u32, ip: IpAddr) {
    msg[7] += 1;
    msg.extend(owner);
    let (kind, bytes) = match ip {
        IpAddr::V4(addr) => (1u8, addr.octets().to_vec()),
        IpAddr::V6(addr) => (28, addr.octets().to_vec()),
    };
    msg.extend([0, kind, 0, 1]);
    msg.extend(ttl.to_be_bytes());
    msg.extend((bytes.len() as u16).to_be_bytes());
    msg.extend(bytes);
}

fn answer(query: &[u8], ip: IpAddr) -> Vec<u8> {
    let mut msg = reply(query, 0x8400);
    append(&mut msg, PTR, 123, ip);
    msg
}

fn grant() -> Grant<'static> {
    Grant::new("OrIgIn.TEST", Family::A, &[LOCAL, OTHER]).unwrap()
}

#[test]
fn settings_remain_disabled() {
    for lines in [
        "resolver 127.0.0.1:15353\nallow 127.0.0.1:80",
        "allow origin.test:80 dns A 127.0.0.1",
        "resolver 127.0.0.1:15353\nallow origin.test:80 dns A 127.0.0.1",
    ] {
        let text = format!("proxy 1\nlisten mixed 127.0.0.1:1080\n{lines}\ndefault direct\n");
        assert!(Config::parse(&text, |_| None).is_none());
    }
}

#[test]
fn only_scoped_grants_and_literal_loopback_peers() {
    for peer in [
        "0.0.0.0:53",
        "[::]:53",
        "127.0.0.1:0",
        "[::1%4]:53",
        "[::ffff:127.0.0.1]:53",
        "192.0.2.1:53",
    ] {
        assert!(Resolver::new(peer.parse().unwrap()).is_none());
    }
    for name in [
        "test",
        "*.test",
        "x.test.",
        "x..test",
        "-x.test",
        "127.1",
        "x.example",
        r"x\046y.test",
    ] {
        assert!(Grant::new(name, Family::A, &[LOCAL]).is_none(), "{name}");
    }
    for ips in [
        &[][..],
        &[V6],
        &[LOCAL, V6],
        &[LOCAL, LOCAL],
        &["192.0.2.1".parse().unwrap()],
    ] {
        assert!(Grant::new("x.test", Family::A, ips).is_none());
    }
    let ips = (1..=9)
        .map(|n| IpAddr::from([127, 0, 0, n]))
        .collect::<Vec<_>>();
    assert!(Grant::new("x.test", Family::A, &ips).is_none());
    assert!(Grant::new("x.test", Family::Aaaa, &[LOCAL]).is_none());
}

#[test]
fn exact_question_case_compression_order_and_minimum_ttl() {
    let grant = grant();
    let q = Query::new(&grant, None).unwrap();
    assert_eq!(q.bytes(), question(q.id(), ORIGIN, 1));
    for (seconds, ttl) in [
        (120, 60),
        (60, 60),
        (7, 7),
        (0, 0),
        (0x80000001, 0),
        (u32::MAX, 0),
    ] {
        let mut msg = answer(q.bytes(), OTHER);
        msg[13] = b'O';
        append(&mut msg, b"\x06oRigin\xc0\x13", seconds, LOCAL);
        assert_eq!(
            q.decode(&msg),
            Ok(Response::Complete(Answer {
                addresses: vec![OTHER, LOCAL],
                ttl
            }))
        );
    }
    let v6 = Grant::new("origin.test", Family::Aaaa, &[V6]).unwrap();
    let q = Query::new(&v6, None).unwrap();
    assert_eq!(q.bytes(), question(q.id(), ORIGIN, 28));
    assert_eq!(
        q.decode(&answer(q.bytes(), V6)),
        Ok(Response::Complete(Answer {
            addresses: vec![V6],
            ttl: 60
        }))
    );
    assert_eq!(q.decode(&answer(q.bytes(), LOCAL)), Err(Error::Invalid));
}

#[test]
fn strict_negative_and_truncation_signals() {
    let grant = grant();
    let q = Query::new(&grant, None).unwrap();
    for (flags, expected) in [
        (0x8200, Ok(Response::Truncated)),
        (0x8000, Err(Error::NoData)),
        (0x8003, Err(Error::NxDomain)),
        (0x8002, Err(Error::ServFail)),
        (0x8005, Err(Error::Invalid)),
        (0x8203, Err(Error::Invalid)),
        (0x8202, Err(Error::Invalid)),
        (0x0200, Err(Error::Invalid)),
    ] {
        let msg = reply(q.bytes(), flags);
        assert_eq!(q.decode(&msg), expected);
        let mut bad = msg.clone();
        bad.push(0);
        assert_eq!(q.decode(&bad), Err(Error::Invalid));
        for pos in [0, 4, 7, 9, 11, 13, msg.len() - 1] {
            let mut bad = msg.clone();
            bad[pos] ^= 1;
            assert_eq!(q.decode(&bad), Err(Error::Invalid));
        }
    }
}

#[test]
fn reject_malformed_or_unapproved_entire_set() {
    let grant = grant();
    let q = Query::new(&grant, None).unwrap();
    let good = answer(q.bytes(), LOCAL);
    for n in 0..good.len() {
        assert_eq!(q.decode(&good[..n]), Err(Error::Invalid));
    }
    let rr = q.bytes().len();
    // ID, QR, opcode, TC, reserved bit, RCODE, section counts, question,
    // RR type (including CNAME and DNAME), class and RDLENGTH.
    for (pos, mask) in [
        (0, 1),
        (2, 128),
        (2, 8),
        (2, 2),
        (3, 64),
        (3, 3),
        (5, 1),
        (5, 3),
        (6, 255),
        (7, 8),
        (9, 1),
        (11, 1),
        (13, 1),
        (rr - 3, 1),
        (rr - 1, 1),
        (rr + 3, 4),
        (rr + 3, 38),
        (rr + 5, 2),
        (rr + 11, 7),
        (rr + 11, 1),
    ] {
        let mut msg = good.clone();
        msg[pos] ^= mask;
        assert_eq!(q.decode(&msg), Err(Error::Invalid), "{pos}/{mask}");
    }
    for owner in [
        b"\xc0\x2d".as_slice(),
        b"\xc0\x2f",
        b"\xff\xff",
        b"\x80",
        b"\x06origix\x04test\0",
    ] {
        let mut msg = good.clone();
        append(&mut msg, owner, 0, OTHER);
        assert_eq!(q.decode(&msg), Err(Error::Invalid));
    }
    for ip in [LOCAL, V6] {
        let mut msg = good.clone();
        append(&mut msg, PTR, 0, ip);
        assert_eq!(q.decode(&msg), Err(Error::Invalid));
    }
    for ip in [IpAddr::from([127, 0, 0, 3]), IpAddr::from([192, 0, 2, 1])] {
        let mut msg = good.clone();
        append(&mut msg, PTR, 0, ip);
        assert_eq!(q.decode(&msg), Err(Error::Denied));
    }
    let mut trailing = good;
    trailing.push(0);
    assert_eq!(q.decode(&trailing), Err(Error::Invalid));
}
