use super::*;

const START: &str = "proxy 1\nlisten http 127.0.0.1:1\n";
const DNS: &str = "resolver 127.0.0.1:2\n";
const GRANT: &str = "allow Origin.TEST:3 dns A 127.0.0.1 127.0.0.2\n";

#[test]
fn only_exact_opt_in_and_distinct_endpoints() {
    let valid = format!("{START}{DNS}{GRANT}default direct");
    for bad in [
        valid.replace(DNS, ""),
        valid.replace(DNS, &DNS.repeat(2)),
        valid.replace(GRANT, "allow 127.0.0.2:3\n"),
        format!("{START}{GRANT}{DNS}default direct"),
        format!("{START}{DNS}{GRANT}allow 127.0.0.1:2\ndefault direct"),
        format!("{START}{DNS}{GRANT}outlet unused http 127.0.0.1:2\ndefault direct"),
        format!("{START}{DNS}{GRANT}outlet unused socks5 127.0.0.2:3\ndefault direct"),
        valid.replace(":3 dns", ":1 dns"),
        valid.replace(":3 dns", ":2 dns"),
        valid.replace("127.0.0.1:2", "127.0.0.1:1"),
        valid.replace("127.0.0.1:2", "192.0.2.1:2"),
        valid.replace("127.0.0.1:2", "[::1%0]:2"),
        valid.replace("127.0.0.1:2", "localhost:2"),
        valid.replace("127.0.0.1:2", "127.0.0.1:02"),
        valid.replace("127.0.0.1:2", "127.0.0.1:0"),
        valid.replace("Origin.TEST", "*.test"),
        valid.replace("Origin.TEST", "origin.example"),
        valid.replace("Origin.TEST", "127.0.0.2"),
        valid.replace(":3 dns", ":03 dns"),
        valid.replace("dns A", "dns a"),
        valid.replace("dns A", "dns AAAA"),
        valid.replace("dns A", "dns MX"),
        valid.replace("dns A", "dns  A"),
        valid.replace("127.0.0.1 127.0.0.2", ""),
        valid.replace("127.0.0.2", "127.0.0.1"),
        valid.replace("127.0.0.2", "192.0.2.1"),
        valid.replace("127.0.0.2", "::1"),
        valid.replace("127.0.0.2", "127.0.0.2:4"),
    ] {
        assert!(Config::parse(&bad, |_| None).is_none(), "{bad}");
    }
    for suffix in ["", " ::1", " dns AAAA ::1", " dns A 127.0.0.2"] {
        let bad = format!("{START}{DNS}{GRANT}allow origin.test:3{suffix}\ndefault direct");
        assert!(Config::parse(&bad, |_| None).is_none());
    }
    for kind in [
        "http 127.0.0.1:4",
        "socks5h 127.0.0.1:4",
        "mixed 127.0.0.1:4 socks5h",
        "mixed 127.0.0.1:4 http",
    ] {
        let bad = format!("{START}{DNS}{GRANT}outlet a {kind}\ndefault via a");
        assert!(Config::parse(&bad, |_| None).is_none());
    }
}

#[test]
fn count_grants_not_addresses_and_never_grant_literals_implicitly() {
    let ips = (1..=8)
        .map(|i| format!("127.0.0.{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut text = format!("{START}resolver [::1]:2\n");
    for port in 3..=130 {
        text.push_str(&format!("allow origin.test:{port} dns A {ips}\n"));
    }
    let parse = |s: &str| Config::parse(&format!("{s}default direct"), |_| None);
    let config = parse(&text).unwrap();
    assert_eq!(config.routes.len(), 128);
    assert!(
        config
            .routes
            .keys()
            .all(|k| matches!(k, Destination::Name(..)))
    );
    assert!(parse(&text.replace(&ips, &format!("{ips} 127.0.0.9"))).is_none());
    text.push_str("allow origin.test:131 dns AAAA ::1\n");
    assert!(parse(&text).is_none());
}

#[test]
fn policy_must_approve_every_candidate_before_lookup() {
    let cfg = format!(
        "{START}{DNS}{GRANT}outlet a mixed [::1]:4 socks5\noutlet b socks5 [::1]:4\npolicy p"
    );
    for (action, other, expected) in [
        ("direct", "direct", true),
        ("direct", "reject", false),
        ("direct", "route 100 up", false),
        ("route 100 up", "route 100 up", false),
        ("route 100 up", "reject", false),
        ("route 100 up", "route 100 down", false),
        ("reject", "direct", false),
    ] {
        let policy = format!(
            "wayvex 1 100 10\ncandidate a {action}\ncandidate b {other}\ngroup x a\ngroup y b\nrule last ip 127.0.0.2 y\ndefault x"
        );
        let config = Config::parse(&cfg, |_| Some(policy)).unwrap();
        assert_eq!(!config.routes.is_empty(), expected);
    }
    for (kind, expected) in [
        ("mixed [::1]:4 socks5", true),
        ("socks5 [::1]:4", true),
        ("socks5h [::1]:4", false),
        ("http [::1]:4", false),
    ] {
        let text = cfg.replace("mixed [::1]:4 socks5", kind);
        for id in ["a", "missing"] {
            let policy =
                format!("wayvex 1 100 10\ncandidate {id} route 100 up\ngroup x {id}\ndefault x");
            let config = Config::parse(&text, |_| Some(policy)).unwrap();
            assert_eq!(!config.routes.is_empty(), expected && id == "a");
        }
    }
}
