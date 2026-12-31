use super::{Answer, Error, Family, Grant, MAX_ADDRESSES, UDP_LIMIT};
use domain::{
    base::{
        Message, MessageBuilder, Rtype,
        iana::{Class, Opcode, Rcode},
    },
    rdata::{A, Aaaa},
};
use octseq::Array;
use std::net::IpAddr;

impl Family {
    fn rtype(self) -> Rtype {
        match self {
            Self::A => Rtype::A,
            Self::Aaaa => Rtype::AAAA,
        }
    }
}

pub(super) struct Query<'a> {
    grant: &'a Grant,
    id: u16,
    bytes: Array<UDP_LIMIT>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Response {
    Complete(Answer),
    Truncated,
}

impl<'a> Query<'a> {
    pub(super) fn new(grant: &'a Grant, previous: Option<u16>) -> Result<Self, Error> {
        // Bound collision handling. Never reuse the UDP ID on TCP.
        for _ in 0..3 {
            let mut bytes = [0; 2];
            getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
            let id = u16::from_be_bytes(bytes);
            if Some(id) != previous {
                let mut msg =
                    MessageBuilder::from_target(Array::default()).map_err(|_| Error::Invalid)?;
                msg.header_mut().set_id(id);
                #[cfg(feature = "network-pilot")]
                msg.header_mut().set_rd(grant.recursion_desired);
                let mut question = msg.question();
                question
                    .push((&grant.name, grant.family.rtype()))
                    .map_err(|_| Error::Invalid)?;
                return Ok(Self {
                    grant,
                    id,
                    bytes: question.finish(),
                });
            }
        }
        Err(Error::Entropy)
    }

    pub(super) fn bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    pub(super) fn id(&self) -> u16 {
        self.id
    }

    pub(super) fn decode(&self, bytes: &[u8]) -> Result<Response, Error> {
        use Error::Invalid;
        let message = Message::from_slice(bytes).map_err(|_| Invalid)?;
        let header = message.header();
        let counts = message.header_counts();
        if !header.qr()
            || header.id() != self.id
            || header.opcode() != Opcode::QUERY
            || header.z()
            || counts.qdcount() != 1
            || counts.nscount() != 0
            || counts.arcount() != 0
            || usize::from(counts.ancount()) > MAX_ADDRESSES
        {
            return Err(Invalid);
        }
        let question = message.sole_question().map_err(|_| Invalid)?;
        // No name can precede the sole question.
        if question.qname().is_compressed()
            || question.qname() != &self.grant.name
            || question.qtype() != self.grant.family.rtype()
            || question.qclass() != Class::IN
        {
            return Err(Invalid);
        }
        let mut answers = message.answer().map_err(|_| Invalid)?;
        if answers.pos() != self.bytes.len() {
            return Err(Invalid);
        }
        if counts.ancount() == 0 {
            if answers.pos() != bytes.len() {
                return Err(Invalid);
            }
            return match (header.tc(), header.rcode()) {
                (true, Rcode::NOERROR) => Ok(Response::Truncated),
                (false, Rcode::NOERROR) => Err(Error::NoData),
                (false, Rcode::NXDOMAIN) => Err(Error::NxDomain),
                (false, Rcode::SERVFAIL) => Err(Error::ServFail),
                _ => Err(Invalid),
            };
        }
        if header.tc() || header.rcode() != Rcode::NOERROR {
            return Err(Invalid);
        }

        // Walk every record, including unknown types. A filtering iterator
        // could silently drop an alias, a wrong class or a malformed record.
        let mut addresses = Vec::with_capacity(usize::from(counts.ancount()));
        let mut ttl = 60;
        for item in answers.by_ref() {
            let record = item.map_err(|_| Invalid)?;
            if record.owner() != self.grant.name
                || record.class() != Class::IN
                || record.rtype() != self.grant.family.rtype()
            {
                return Err(Invalid);
            }
            // RFC 2181 section 8 treats a high-bit TTL as zero.
            let seconds = record.ttl().as_secs();
            ttl = ttl.min(if seconds > i32::MAX as u32 {
                0
            } else {
                seconds
            });
            let ip = match (self.grant.family, record.rdlen()) {
                (Family::A, 4) => IpAddr::V4(
                    record
                        .into_record::<A>()
                        .map_err(|_| Invalid)?
                        .ok_or(Invalid)?
                        .data()
                        .addr(),
                ),
                (Family::Aaaa, 16) => IpAddr::V6(
                    record
                        .into_record::<Aaaa>()
                        .map_err(|_| Invalid)?
                        .ok_or(Invalid)?
                        .data()
                        .addr(),
                ),
                _ => return Err(Invalid),
            };
            if addresses.contains(&ip) {
                return Err(Invalid);
            }
            addresses.push(ip);
        }
        if answers.pos() != bytes.len() {
            return Err(Invalid);
        }
        if addresses.iter().any(|ip| !self.grant.allowed.contains(ip)) {
            return Err(Error::Denied);
        }
        Ok(Response::Complete(Answer { addresses, ttl }))
    }
}

#[cfg(all(test, feature = "network-pilot"))]
mod pilot_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn only_pilot_requests_recursion_on_udp_and_tcp() {
        let address = Ipv4Addr::LOCALHOST;
        let ordinary = Grant::new("origin.test", Family::A, &[address.into()]).unwrap();
        let pilot = Grant::new_pilot("Origin.TEST", address).unwrap();
        for (grant, flags) in [(&ordinary, 0), (&pilot, 1)] {
            let udp = Query::new(grant, None).unwrap();
            let tcp = Query::new(grant, Some(udp.id())).unwrap();
            assert_ne!(udp.id(), tcp.id());
            for query in [udp, tcp] {
                assert_eq!(&query.bytes()[2..4], &[flags, 0]);
                assert_eq!(&query.bytes()[12..], b"\x06origin\x04test\0\0\x01\0\x01");
            }
        }
    }

    #[test]
    fn pilot_accepts_only_the_single_configured_a_record() {
        let address = Ipv4Addr::new(10, 0, 0, 1);
        assert!(Grant::new_pilot("x.localhost", address).is_none());
        let grant = Grant::new_pilot("origin.example", address).unwrap();
        let query = Query::new(&grant, None).unwrap();
        let mut reply = query.bytes().to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[7] = 1;
        // Compressed owner, IN A, seven-second TTL.
        let record = b"\xc0\x0c\0\x01\0\x01\0\0\0\x07\0\x04\x0a\0\0\x01";
        reply.extend(record);
        assert_eq!(
            query.decode(&reply),
            Ok(Response::Complete(Answer {
                addresses: vec![address.into()],
                ttl: 7,
            }))
        );
        *reply.last_mut().unwrap() = 2;
        assert_eq!(query.decode(&reply), Err(Error::Denied));
        *reply.last_mut().unwrap() = 1;
        reply[7] = 2;
        reply.extend(record);
        assert_eq!(query.decode(&reply), Err(Error::Invalid));
        *reply.last_mut().unwrap() = 2;
        assert_eq!(query.decode(&reply), Err(Error::Denied));
    }
}
