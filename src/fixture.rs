//! Offline fixture grammar and policy check. No endpoint or slot has authority.
use crate::config::{self, Candidate, Config, Target};
use crate::policy::{Action, Policy};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAX_INPUT: usize = 65_536;
const INVALID: &str = "invalid_config";
const DENIED: &str = "policy_denied";

struct Fixture<'a> {
    listen: SocketAddr,
    peer: SocketAddr,
    destination: SocketAddr,
    route: &'a str,
    slot: &'a str,
    config: Config,
}

fn endpoint(value: &str) -> Option<SocketAddr> {
    // Match the two spellings before conversion so aliases cannot normalize.
    let (ip, port) = if let Some(port) = value.strip_prefix("127.0.0.1:") {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        (
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            value.strip_prefix("[::1]:")?,
        )
    };
    if port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(SocketAddr::new(ip, port.parse().ok()?))
}

fn parse(input: &[u8]) -> Option<Fixture<'_>> {
    if !(1..=MAX_INPUT).contains(&input.len()) {
        return None;
    }
    // Split on LF only. Leave all v1 whitespace and the last line intact.
    let mut lines = str::from_utf8(input).ok()?.splitn(10, '\n');
    if lines.next()? != "wayvex-fixture 1"
        || lines.next()? != "profile tcp vless reality"
        || lines.next()? != "flow \"\""
    {
        return None;
    }
    let listen = endpoint(lines.next()?.strip_prefix("listen ")?)?;
    let peer = endpoint(lines.next()?.strip_prefix("peer ")?)?;
    let destination = endpoint(lines.next()?.strip_prefix("destination ")?)?;
    if listen == peer || peer == destination || listen == destination {
        return None;
    }
    let route = lines.next()?.strip_prefix("route ")?;
    let slot = lines.next()?.strip_prefix("identity ")?;
    if !(1..=64).contains(&route.len())
        || !(1..=32).contains(&slot.len())
        || !slot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || lines.next()? != "policy"
    {
        return None;
    }
    let config = config::parse(lines.next()?).ok()?;
    // The v1 parser already checked the declaration's ID syntax.
    if !matches!(config.graph.candidates.get(route), Some(Candidate::Route)) {
        return None;
    }
    Some(Fixture {
        listen,
        peer,
        destination,
        route,
        slot,
        config,
    })
}

// Expose only fixed outcomes. Discard underlying errors, which can contain IDs.
fn check(input: &[u8]) -> Result<(), &'static str> {
    let fixture = parse(input).ok_or(INVALID)?;
    let config = fixture.config;
    let policy = Policy::compile(&config.graph).map_err(|_| INVALID)?;
    let snapshot = policy
        .runtime()
        .capture(config.health, || config.now)
        .map_err(|_| INVALID)?;
    let decision = snapshot.explain(&Target::Ip(fixture.destination.ip()));
    if matches!(decision.action, Action::Route) && decision.candidate == fixture.route {
        Ok(())
    } else {
        Err(DENIED)
    }
}

const EXAMPLE: &str = r#"wayvex-fixture 1
profile tcp vless reality
flow ""
listen 127.0.0.1:41001
peer 127.0.0.1:41002
destination 127.0.0.1:41003
route west
identity slot-1
policy
wayvex 1 100 10
candidate west route 90 up
candidate deny reject
group selected west
group safe deny
rule local ip 127.0.0.1 selected
default safe
"#;

#[test]
fn typed_roles_and_destination_only_selection() {
    assert_eq!(check(EXAMPLE.as_bytes()), Ok(()));
    let mixed = EXAMPLE
        .replace("41001", "1")
        .replace("41002", "65535")
        .replace("127.0.0.1:41003", "[::1]:1");
    // Both other roles still match the IPv4 rule. The destination does not.
    assert_eq!(check(mixed.as_bytes()), Err(DENIED));
    let v6 = mixed.replace("ip 127.0.0.1", "ip ::1");
    let fixture = parse(v6.as_bytes()).unwrap();
    assert_eq!(fixture.listen.port(), 1);
    assert_eq!(fixture.peer.port(), 65535);
    assert_eq!(fixture.destination.ip(), Ipv6Addr::LOCALHOST);
    assert_eq!(fixture.slot, "slot-1");
    assert_eq!(check(v6.as_bytes()), Ok(()));
    let all_v6 = v6
        .replace("127.0.0.1:1", "[::1]:2")
        .replace("127.0.0.1:65535", "[::1]:3");
    assert_eq!(check(all_v6.as_bytes()), Ok(()));
}

#[test]
fn complete_slice_and_v1_whitespace() {
    assert_eq!(check(&[]), Err(INVALID));
    let mut bytes = EXAMPLE.as_bytes().to_vec();
    bytes.resize(65_536, b' ');
    assert_eq!(check(&bytes), Ok(()));
    bytes.push(b' ');
    assert_eq!(check(&bytes), Err(INVALID));
    let mut bad = EXAMPLE.as_bytes().to_vec();
    bad.push(0xff);
    assert_eq!(check(&bad), Err(INVALID));
    let valid = EXAMPLE
        .trim_end()
        .replace("wayvex 1 100 10\n", "\r\nwayvex\t1  100 10\r\n");
    assert_eq!(check(valid.as_bytes()), Ok(()));
}

#[test]
fn exact_envelope_order_and_literals() {
    for (i, line) in EXAMPLE.split_inclusive('\n').take(9).enumerate() {
        for replacement in [
            String::new(),
            line.repeat(2),
            format!(" {line}"),
            line.replace('\n', "\r\n"),
        ] {
            assert_eq!(
                check(EXAMPLE.replacen(line, &replacement, 1).as_bytes()),
                Err(INVALID),
                "line {}",
                i + 1
            );
        }
    }
    for (field, value) in [
        ("fixture 1", "fixture 2"),
        ("tcp", "udp"),
        ("vless", "VLESS"),
        ("reality", "tls"),
        ("flow \"\"", "flow vision"),
        ("flow \"\"", "flow "),
        ("route west", "route  west"),
        ("identity", "unknown"),
        ("policy\n", "policy"),
    ] {
        assert_eq!(
            check(EXAMPLE.replacen(field, value, 1).as_bytes()),
            Err(INVALID)
        );
    }
}

#[test]
fn canonical_unique_loopback_pairs() {
    for bad in [
        "127.0.0.1:0",
        "127.0.0.1:01",
        "127.0.0.1:+1",
        "[::1]:-1",
        "[::1]:65536",
        "[::1]:",
        "[::1]:1 ",
        "[::1%1]:3",
        "[0:0:0:0:0:0:0:1]:3",
        "[::ffff:127.0.0.1]:3",
        "::1:3",
        "127.0.0.2:3",
        "0.0.0.0:3",
        "localhost:3",
    ] {
        assert_eq!(
            check(EXAMPLE.replace("127.0.0.1:41002", bad).as_bytes()),
            Err(INVALID)
        );
    }
    for (from, to) in [("41001", "41002"), ("41002", "41003"), ("41003", "41001")] {
        assert_eq!(check(EXAMPLE.replace(from, to).as_bytes()), Err(INVALID));
    }
}

#[test]
fn label_limits_and_declared_route_binding() {
    for (route, slot) in [
        ("a".to_owned(), "0".to_owned()),
        ("Z-9_".repeat(16), "s_2-".repeat(8)),
    ] {
        let input = EXAMPLE.replace("west", &route).replace("slot-1", &slot);
        assert_eq!(check(input.as_bytes()), Ok(()));
    }
    for bad in ["", "a b", "é", "slot.1", "slot/1", &"a".repeat(33)] {
        assert_eq!(
            check(EXAMPLE.replace("slot-1", bad).as_bytes()),
            Err(INVALID)
        );
    }
    assert_eq!(
        check(EXAMPLE.replace("west", &"a".repeat(65)).as_bytes()),
        Err(INVALID)
    );
    for bad in ["", "West", "selected", "deny", "missing"] {
        assert_eq!(
            check(EXAMPLE.replacen("west", bad, 1).as_bytes()),
            Err(INVALID)
        );
    }
}

#[test]
fn invalid_snapshot_precedes_a_healthy_match_and_hides_details() {
    for (field, replacement) in [
        ("default safe", "default unknown_marker"),
        ("group safe deny", "group safe safe"),
        ("candidate deny reject", "candidate deny route 1 up"),
        ("90 up", "101 up"),
        ("group safe deny", "group safe missing_marker"),
        ("candidate deny reject", "candidate deny malformed_marker"),
    ] {
        assert_eq!(
            check(EXAMPLE.replace(field, replacement).as_bytes()),
            Err("invalid_config")
        );
    }
}

#[test]
fn rule_and_default_require_the_exact_available_route() {
    let miss = EXAMPLE
        .replace("ip 127.0.0.1", "ip ::1")
        .replace("default safe", "default selected");
    assert_eq!(check(miss.as_bytes()), Ok(()));
    for input in [EXAMPLE, &miss] {
        for other in ["direct", "reject", "route 100 up"] {
            let different = input.replace(
                "group selected west",
                &format!("candidate other {other}\ngroup selected other west"),
            );
            assert_eq!(check(different.as_bytes()), Err("policy_denied"));
        }
    }
    for stale in ["route 89 up", "route 100 down", "route"] {
        let unavailable = EXAMPLE
            .replace("route 90 up", stale)
            .replace("default safe", "rule later ip 127.0.0.1 safe\ndefault safe");
        assert_eq!(check(unavailable.as_bytes()), Err(DENIED));
    }
}
