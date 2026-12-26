//! Pure predicates for the offline rule and diagnostics modules.
//! Only validated targets enter the matcher. No v1 grammar changes.

use crate::{Target, config};
use std::net::IpAddr;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum MatchError {
    InvalidSuffix,
    InvalidCidr,
    HostBits,
}

pub(crate) struct Matcher(Kind);

enum Kind {
    Suffix(String),
    Cidr { network: IpAddr, prefix: u32 },
}

impl Matcher {
    pub(crate) fn suffix(value: &str) -> Result<Self, MatchError> {
        let Ok(Target(config::Target::Host(name))) = Target::parse("host", value) else {
            return Err(MatchError::InvalidSuffix);
        };
        Ok(Self(Kind::Suffix(name)))
    }

    pub(crate) fn cidr(value: &str) -> Result<Self, MatchError> {
        let (address, length) = value.split_once('/').ok_or(MatchError::InvalidCidr)?;
        if !length.bytes().all(|b| b.is_ascii_digit()) {
            return Err(MatchError::InvalidCidr);
        }
        let prefix = length.parse::<u32>().map_err(|_| MatchError::InvalidCidr)?;
        let network = address.parse().map_err(|_| MatchError::InvalidCidr)?;
        let (width, zeros) = match network {
            IpAddr::V4(ip) => (u32::BITS, ip.to_bits().trailing_zeros()),
            IpAddr::V6(ip) => (u128::BITS, ip.to_bits().trailing_zeros()),
        };
        let host_bits = width.checked_sub(prefix).ok_or(MatchError::InvalidCidr)?;
        if zeros < host_bits {
            return Err(MatchError::HostBits);
        }
        Ok(Self(Kind::Cidr { network, prefix }))
    }

    pub(crate) fn matches(&self, target: &Target) -> bool {
        match (&self.0, &target.0) {
            (Kind::Suffix(suffix), config::Target::Host(name)) => under(name, suffix),
            (Kind::Cidr { network, prefix }, config::Target::Ip(ip)) => {
                contains(*network, *prefix, *ip)
            }
            _ => false,
        }
    }

    /// An exact rule covers this predicate only if its single target is
    /// the entire matching set. Even the shortest sublabel needs two bytes.
    pub(crate) fn singleton_matches(&self, target: &Target) -> bool {
        let singleton = match &self.0 {
            Kind::Suffix(name) => name.len() > 251,
            Kind::Cidr {
                network: IpAddr::V4(_),
                prefix,
            } => *prefix == 32,
            Kind::Cidr {
                network: IpAddr::V6(_),
                prefix,
            } => *prefix == 128,
        };
        singleton && self.matches(target)
    }

    #[cfg(test)]
    /// Preserve declaration order even when a later rule is more specific.
    pub(crate) fn first_match(rules: &[Self], target: &Target) -> Option<usize> {
        rules.iter().position(|rule| rule.matches(target))
    }

    /// True only when every target of the later rule is also a target of this one.
    pub(crate) fn covers(&self, later: &Self) -> bool {
        match (&self.0, &later.0) {
            (Kind::Suffix(parent), Kind::Suffix(child)) => under(child, parent),
            (
                Kind::Cidr { network, prefix },
                Kind::Cidr {
                    network: child,
                    prefix: length,
                },
            ) => prefix <= length && contains(*network, *prefix, *child),
            _ => false,
        }
    }
}

// Both names were normalized by the same v1 parser.
fn under(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|left| left.is_empty() || left.ends_with('.'))
}

fn contains(network: IpAddr, prefix: u32, ip: IpAddr) -> bool {
    // Count equal high bits, including the all-equal and /0 cases without shifts.
    let shared = match (network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        _ => return false,
    };
    shared >= prefix
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn host(name: &str) -> Target {
        Target::parse("host", name).unwrap()
    }

    fn ip(address: &str) -> Target {
        Target::parse("ip", address).unwrap()
    }

    #[test]
    fn suffix_includes_apex_and_whole_labels_only() {
        let parent = Matcher::suffix("Office.Example").unwrap();
        for (name, expected) in [
            ("OFFICE.example", true),
            ("a.b.office.example", true),
            ("backoffice.example", false),
            ("office.example.test", false),
            ("example", false),
        ] {
            assert_eq!(parent.matches(&host(name)), expected);
            assert_eq!(parent.covers(&Matcher::suffix(name).unwrap()), expected);
        }
        let child = Matcher::suffix("b.office.example").unwrap();
        assert!(parent.covers(&child));
        assert!(!child.covers(&parent));
        let ordered = [parent, child];
        assert_eq!(
            Matcher::first_match(&ordered, &host("b.office.example")),
            Some(0)
        );
    }

    #[test]
    fn suffix_reuses_the_v1_hostname_limits() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(Matcher::suffix(&longest).unwrap().matches(&host(&longest)));
        for invalid in [
            "",
            ".example",
            "a..example",
            "a.",
            "*.example",
            "-x",
            "é",
            &format!("{label}b.example"),
            &format!("{longest}b"),
        ] {
            assert_eq!(
                Matcher::suffix(invalid).err(),
                Some(MatchError::InvalidSuffix)
            );
        }
    }

    #[test]
    fn host_v4_v6_and_mapped_addresses_remain_distinct() {
        let suffix = Matcher::suffix("192.0.2.1").unwrap();
        let v4 = Matcher::cidr("0.0.0.0/0").unwrap();
        let v6 = Matcher::cidr("::/0").unwrap();
        let targets = [host("192.0.2.1"), ip("192.0.2.1"), ip("::ffff:192.0.2.1")];
        let matchers = [suffix, v4, v6];
        for (i, rule) in matchers.iter().enumerate() {
            for (j, target) in targets.iter().enumerate() {
                assert_eq!(rule.matches(target), i == j);
                assert_eq!(rule.covers(&matchers[j]), i == j);
            }
        }
    }

    #[test]
    fn reject_invalid_prefixes_and_non_network_addresses() {
        for invalid in [
            "",
            "192.0.2.0",
            "bad/0",
            "192.0.2.0/",
            "192.0.2.0/+24",
            "192.0.2.0/24/0",
            "192.0.2.0/33",
            "192.0.2.0/２４",
            "::/-1",
            "::/129",
            "::/4294967296",
            "::/64 ",
            "fe80::%1/64",
        ] {
            assert_eq!(Matcher::cidr(invalid).err(), Some(MatchError::InvalidCidr));
        }
        for invalid in ["192.0.2.1/24", "192.0.2.0/0", "2001:db8::1/64", "::1/0"] {
            assert_eq!(Matcher::cidr(invalid).err(), Some(MatchError::HostBits));
        }
    }

    #[test]
    fn every_prefix_separates_network_and_host_bits() {
        for (zero, width) in [("0.0.0.0", 32), ("::", 128)] {
            for length in 0..=width {
                let rule = Matcher::cidr(&format!("{zero}/{length}")).unwrap();
                assert!(rule.matches(&ip(zero)));
                for bit in 0..width {
                    let address = if width == 32 {
                        Ipv4Addr::from_bits(1 << bit).to_string()
                    } else {
                        Ipv6Addr::from_bits(1 << bit).to_string()
                    };
                    let host_bit = bit < width - length;
                    assert_eq!(
                        rule.matches(&ip(&address)),
                        host_bit,
                        "{zero}/{length} bit {bit}"
                    );
                    let network = Matcher::cidr(&format!("{address}/{length}"));
                    assert_eq!(network.is_ok(), !host_bit, "{address}/{length}");
                }
            }
        }
    }

    #[test]
    fn coverage_requires_containment_and_first_match_preserves_order() {
        for (outer, inner, last, outside, peer) in [
            (
                "192.0.2.128/25",
                "192.0.2.192/26",
                "192.0.2.255",
                "192.0.2.127",
                "192.0.2.128/26",
            ),
            (
                "2001:db8::8/125",
                "2001:db8::c/126",
                "2001:db8::f",
                "2001:db8::7",
                "2001:db8::8/126",
            ),
        ] {
            let broad = Matcher::cidr(outer).unwrap();
            let narrow = Matcher::cidr(inner).unwrap();
            let sibling = Matcher::cidr(peer).unwrap();
            assert!(broad.covers(&narrow));
            assert!(!narrow.covers(&broad));
            assert!(!narrow.covers(&sibling));
            // Same start address: checking just the base would falsely imply coverage.
            assert!(broad.covers(&sibling));
            assert!(!sibling.covers(&broad));
            assert!(!broad.matches(&ip(outside)));
            assert!(narrow.matches(&ip(last)));
            let target = ip(last);
            let mut ordered = [sibling, broad, narrow];
            assert_eq!(Matcher::first_match(&ordered, &target), Some(1));
            ordered.swap(1, 2);
            assert_eq!(Matcher::first_match(&ordered, &target), Some(1));
            assert_eq!(Matcher::first_match(&ordered, &ip(outside)), None);
        }
    }
}
