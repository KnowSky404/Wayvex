use super::*;

const IDENTIFIER: [u8; 16] = *b"offline-fixture!";
const IPV4: &[u8] = b"\x00offline-fixture!\x00\x01\x01\xbb\x01\xc0\x00\x02\x05";
const DOMAIN: &[u8] = b"\x00offline-fixture!\x00\x01\x01\xbb\x02\x0bDemo.test-X";
const IPV6: &[u8] =
    b"\x00offline-fixture!\x00\x01\x01\xbb\x03\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x09";

#[test]
fn golden_headers_and_trailing_bytes() {
    let variants = [
        (IPV4, Destination::Ipv4([192, 0, 2, 5])),
        (
            DOMAIN,
            Destination::Domain(Domain::new(b"Demo.test-X").unwrap()),
        ),
        (
            IPV6,
            Destination::Ipv6([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
        ),
    ];
    for (wire, destination) in variants {
        let expected = UnverifiedHeader {
            identifier: IDENTIFIER,
            port: NonZeroU16::new(443).unwrap(),
            destination,
        };
        let mut input = wire.to_vec();
        input.extend_from_slice(b"\x00\xffsentinel");
        let (header, consumed) = decode(&input).unwrap();
        assert!(header == expected);
        assert_eq!(consumed, wire.len());
        assert_eq!(&input[consumed..], b"\x00\xffsentinel");
        assert_eq!(encode(&expected), wire);
        assert_eq!(encode(&header), wire);
    }
}

#[test]
fn every_proper_prefix_of_each_golden_is_truncated() {
    for wire in [IPV4, DOMAIN, IPV6] {
        for length in 0..wire.len() {
            assert!(matches!(decode(&wire[..length]), Err(Error::Truncated(_))));
        }
    }
}

#[test]
fn unsupported_fields_and_zero_port_fail_closed() {
    let rejected = [
        (0, 1, Error::Unsupported(Field::Version)),
        (17, 1, Error::Unsupported(Field::AddonsLength)),
        (18, 2, Error::Unsupported(Field::Operation)),
        (18, 3, Error::Unsupported(Field::Operation)),
        (18, 4, Error::Unsupported(Field::Operation)),
        (18, 255, Error::Unsupported(Field::Operation)),
        (21, 0, Error::Unsupported(Field::AddressTag)),
        (21, 255, Error::Unsupported(Field::AddressTag)),
    ];
    for (offset, value, expected) in rejected {
        let mut input = IPV4.to_vec();
        input[offset] = value;
        assert_eq!(decode(&input).err(), Some(expected));
    }
    let mut without_addons_length = IPV4.to_vec();
    without_addons_length.remove(17);
    assert_eq!(
        decode(&without_addons_length).err(),
        Some(Error::Unsupported(Field::AddonsLength))
    );
    let mut zero_port = IPV4.to_vec();
    zero_port[19..21].fill(0);
    assert_eq!(decode(&zero_port).err(), Some(Error::Invalid(Field::Port)));
}

#[test]
fn domain_validation_applies_to_both_construction_and_decoding() {
    for domain in [
        &b""[..],
        b".x",
        b"x.",
        b"x..y",
        b"-x",
        b"x-",
        b"x_y",
        b"x\x00y",
        b"\xff",
        &[b'a'; 64],
        &[b'a'; 254],
        &[b'a'; 255],
    ] {
        let expected = Domain::new(domain).err().unwrap();
        let mut input = DOMAIN[..22].to_vec();
        input.push(domain.len() as u8);
        input.extend_from_slice(domain);
        assert_eq!(decode(&input).err(), Some(expected));
    }
}

#[test]
fn maximum_domain_header_and_input_are_distinct_caps() {
    let domain = [
        vec![b'a'; 63],
        vec![b'a'; 63],
        vec![b'a'; 63],
        vec![b'b'; 61],
    ]
    .join(&b'.');
    let mut input = DOMAIN[..22].to_vec();
    input.push(253);
    input.extend_from_slice(&domain);
    assert_eq!(input.len(), MAX_HEADER);
    let expected = input.clone();
    input.resize(MAX_INPUT, 0xff);
    let (header, consumed) = decode(&input).unwrap();
    assert_eq!(consumed, MAX_HEADER);
    assert_eq!(encode(&header), expected);
    input.push(0);
    assert_eq!(decode(&input).err(), Some(Error::InputTooLarge));
}

#[test]
fn every_unsupported_control_octet_is_rejected_at_its_field() {
    for (offset, admitted, field) in [
        (0, &[0][..], Field::Version),
        (17, &[0], Field::AddonsLength),
        (18, &[1], Field::Operation),
        (21, &[1, 2, 3], Field::AddressTag),
    ] {
        let mut wire = IPV4.to_vec();
        for value in u8::MIN..=u8::MAX {
            if !admitted.contains(&value) {
                wire[offset] = value;
                assert!(matches!(decode(&wire), Err(Error::Unsupported(f)) if f == field));
            }
        }
    }
}

#[test]
fn all_domain_lengths_have_exact_boundaries() {
    for length in 1..=253_u8 {
        // Use short labels and keep the final byte inside a label.
        let mut wire = DOMAIN[..22].to_vec();
        wire.push(length);
        for index in 0..length {
            let separator = index % 32 == 31 && index + 1 < length;
            wire.push(if separator { b'.' } else { b'X' });
        }
        assert_eq!(
            decode(&wire[..wire.len() - 1]).err(),
            Some(Error::Truncated(Field::Address))
        );
        let end = wire.len();
        wire.extend_from_slice(b"\x00\xff");
        let (header, consumed) = decode(&wire).unwrap();
        assert_eq!(consumed, 23 + usize::from(length));
        assert_eq!(encode(&header), wire[..end]);
    }
}

#[test]
fn nonzero_ports_preserve_both_network_order_octets() {
    for port in [1_u16, 255, 256, 257, 32768, u16::MAX] {
        let mut wire = IPV4.to_vec();
        wire[19] = (port >> 8) as u8;
        wire[20] = port as u8;
        let (header, consumed) = decode(&wire).unwrap();
        assert_eq!(header.port.get(), port);
        assert_eq!(consumed, 26);
        assert_eq!(encode(&header), wire);
    }
}
