//! A delegated site has no local DNS state and no Direct route.
use super::{Action, Destination, Document, Gateway, HashMap, Route, RoutePlan, name};

pub(super) const MAX_SITES: usize = 32;

#[derive(Eq, PartialEq)]
pub(super) struct Sites {
    gateway: Gateway,
    names: Vec<String>,
}

impl Sites {
    pub(super) fn parse(gateway: Gateway, rows: &[&str]) -> Option<Self> {
        let names = parse_names(rows, gateway.peer.ip().is_loopback())?;
        Some(Self { gateway, names })
    }

    pub(super) fn len(&self) -> usize {
        self.names.len()
    }

    pub(super) fn route(&self) -> Route {
        Route::Https(self.gateway.peer.into(), 0)
    }

    pub(super) fn contains(&self, destination: &Destination) -> bool {
        matches!(destination, Destination::Name(host, 443) if self.names.contains(host))
    }

    pub(super) fn routes(&self, policy: &str) -> Option<HashMap<Destination, RoutePlan>> {
        let doc = Document::parse(policy).ok()?;
        let snapshot = doc.snapshot().ok()?;
        let mut routes = HashMap::new();
        for host in &self.names {
            let key = Destination::Name(host.clone(), 443);
            let decision = snapshot.explain(&key.policy_target()?);
            if decision.action() == Action::Route && decision.candidate() == "gateway" {
                routes.insert(key, RoutePlan::Fixed(self.route()));
            }
        }
        Some(routes)
    }
}

fn parse_names(rows: &[&str], loopback: bool) -> Option<Vec<String>> {
    if !(1..=MAX_SITES).contains(&rows.len()) {
        return None;
    }
    let mut names = Vec::with_capacity(rows.len());
    for row in rows {
        let host = name(row.strip_prefix("site ")?.strip_suffix(":443")?)?;
        // Some URL parsers treat an empty hexadecimal component ("0x")
        // as zero. Refuse mixed numeric forms before delegating to a
        // possibly different parser. Leave pinned profiles unchanged.
        let numeric = host.split('.').all(|part| {
            part.bytes().all(|b| b.is_ascii_digit())
                || part
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if numeric
            || host.ends_with(".invalid")
            || host.ends_with(".onion")
            || (!loopback && host.ends_with(".test"))
            || names.contains(&host)
        {
            return None;
        }
        names.push(host);
    }
    Some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_has_no_numeric_wildcard_local_or_duplicate_targets() {
        for host in [
            "127.1",
            "127.0.0.1",
            "0x7f.1",
            "192.0x.2.1",
            "0X.0x01",
            "0x7f.0X",
            "0X.0x.00.1",
            "[::1]",
            "*.example",
            "example.",
            "host",
            "x.home.arpa",
            "x.local",
            "x.localhost",
            "x.OnIoN",
            "x.InVaLiD",
            "user@example.test",
            "host.test:443",
            "a..test",
            "a.test/",
            "a.test ",
            "a.test%00",
            "é.test",
        ] {
            assert!(parse_names(&[&format!("site {host}:443")], true).is_none());
        }
        assert!(parse_names(&["site a.test:443", "site A.TEST:443"], true).is_none());
        assert!(parse_names(&["site a.test:443"], false).is_none());
        assert!(parse_names(&["site a.example:0443"], false).is_none());
        assert!(parse_names(&["site a.example:8443"], true).is_none());
        assert!(parse_names(&[], true).is_none());
        assert_eq!(
            parse_names(&["site A.Example:443", "site 0x.b.example:443"], false).unwrap(),
            ["a.example", "0x.b.example"]
        );
    }
}
