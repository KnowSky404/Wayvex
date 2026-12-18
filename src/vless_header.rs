//! Offline milestone only. This module is not linked into a release build.

use std::num::NonZeroU16;

const MAX_DOMAIN: usize = 253;
const MAX_HEADER: usize = 22 + 1 + MAX_DOMAIN;
const MAX_INPUT: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
enum Field {
    Version,
    Identifier,
    AddonsLength,
    Operation,
    Port,
    AddressTag,
    DomainLength,
    Address,
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    InputTooLarge,
    Truncated(Field),
    Unsupported(Field),
    Invalid(Field),
}

#[derive(PartialEq, Eq)]
struct Domain<'a>(&'a [u8]);

impl<'a> Domain<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_DOMAIN {
            return Err(Error::Invalid(Field::DomainLength));
        }
        for label in bytes.split(|byte| *byte == b'.') {
            if label.is_empty()
                || label.len() > 63
                || label.first() == Some(&b'-')
                || label.last() == Some(&b'-')
                || !label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            {
                return Err(Error::Invalid(Field::Address));
            }
        }
        Ok(Self(bytes))
    }
}

#[derive(PartialEq, Eq)]
enum Destination<'a> {
    Ipv4([u8; 4]),
    Domain(Domain<'a>),
    Ipv6([u8; 16]),
}

#[derive(PartialEq, Eq)]
struct UnverifiedHeader<'a> {
    identifier: [u8; 16],
    port: NonZeroU16,
    destination: Destination<'a>,
}

struct Cursor<'a> {
    remaining: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize, field: Field) -> Result<&'a [u8], Error> {
        let (chunk, rest) = self
            .remaining
            .split_at_checked(count)
            .ok_or(Error::Truncated(field))?;
        self.remaining = rest;
        Ok(chunk)
    }

    fn array<const N: usize>(&mut self, field: Field) -> Result<[u8; N], Error> {
        let (chunk, rest) = self
            .remaining
            .split_first_chunk::<N>()
            .ok_or(Error::Truncated(field))?;
        self.remaining = rest;
        Ok(*chunk)
    }
}

fn decode(input: &[u8]) -> Result<(UnverifiedHeader<'_>, usize), Error> {
    if input.len() > MAX_INPUT {
        return Err(Error::InputTooLarge);
    }
    let mut cursor = Cursor { remaining: input };
    if cursor.array(Field::Version)? != [0] {
        return Err(Error::Unsupported(Field::Version));
    }
    let identifier = cursor.array(Field::Identifier)?;
    if cursor.array(Field::AddonsLength)? != [0] {
        return Err(Error::Unsupported(Field::AddonsLength));
    }
    if cursor.array(Field::Operation)? != [1] {
        return Err(Error::Unsupported(Field::Operation));
    }
    let port = NonZeroU16::new(u16::from_be_bytes(cursor.array(Field::Port)?))
        .ok_or(Error::Invalid(Field::Port))?;
    let destination = match cursor.array(Field::AddressTag)? {
        [1] => Destination::Ipv4(cursor.array(Field::Address)?),
        [2] => {
            let [len] = cursor.array(Field::DomainLength)?;
            let len = usize::from(len);
            if !(1..=MAX_DOMAIN).contains(&len) {
                return Err(Error::Invalid(Field::DomainLength));
            }
            Destination::Domain(Domain::new(cursor.take(len, Field::Address)?)?)
        }
        [3] => Destination::Ipv6(cursor.array(Field::Address)?),
        _ => return Err(Error::Unsupported(Field::AddressTag)),
    };
    let consumed = input.len() - cursor.remaining.len();
    Ok((
        UnverifiedHeader {
            identifier,
            port,
            destination,
        },
        consumed,
    ))
}

fn encode(header: &UnverifiedHeader<'_>) -> Vec<u8> {
    let mut output = Vec::with_capacity(MAX_HEADER);
    output.push(0);
    output.extend_from_slice(&header.identifier);
    output.extend_from_slice(&[0, 1]);
    output.extend_from_slice(&header.port.get().to_be_bytes());
    match &header.destination {
        Destination::Ipv4(octets) => {
            output.push(1);
            output.extend_from_slice(octets);
        }
        Destination::Domain(domain) => {
            // The validated private type bounds the length to 253.
            output.extend_from_slice(&[2, domain.0.len() as u8]);
            output.extend_from_slice(domain.0);
        }
        Destination::Ipv6(octets) => {
            output.push(3);
            output.extend_from_slice(octets);
        }
    }
    output
}

#[cfg(test)]
mod tests;
