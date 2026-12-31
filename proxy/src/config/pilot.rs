//! A pilot grant survives policy denial so a reload cannot silently change its scope.
use super::{
    Config, Destination, Listener, Route, RoutePlan, authority, basic, local, read, split_auth,
};
use crate::tls;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
};
use wayvex::{Action, Document};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Scope {
    Loopback,
    Private,
    Public,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub endpoint: SocketAddrV4,
    scope: Scope,
}

// Exclude entire special-purpose blocks, even globally reachable anycast
// entries. The trial host must independently exclude local and platform
// services and enforce the approved route to the exact endpoint.
fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..] // shared
                | [168, 63, 129, 16] // Azure platform
                | [192, 0, 0, _] // IETF protocol assignments
                | [192, 31, 196, _] // AS112
                | [192, 52, 193, _] // AMT
                | [192, 88, 99, _] // 6to4 relay
                | [192, 175, 48, _] // AS112 direct delegation
                | [198, 18..=19, ..] // benchmarking
        )
}

impl Grant {
    fn parse(line: &str, listen: SocketAddr) -> Option<Self> {
        let (scope, value) = line.strip_prefix("origin ")?.split_once(' ')?;
        let SocketAddr::V4(endpoint) = authority(value)? else {
            return None;
        };
        if SocketAddr::V4(endpoint) == listen || endpoint.to_string() != value {
            return None;
        }
        let scope = match scope {
            "loopback" if endpoint.ip().is_loopback() => Scope::Loopback,
            "private" if endpoint.port() == 443 && endpoint.ip().is_private() => Scope::Private,
            "public" if endpoint.port() == 443 && public(*endpoint.ip()) => Scope::Public,
            _ => return None,
        };
        Some(Self { endpoint, scope })
    }

    fn routes(self, policy: &str) -> Option<HashMap<Destination, RoutePlan>> {
        let doc = Document::parse(policy).ok()?;
        let snapshot = doc.snapshot().ok()?;
        let endpoint = SocketAddr::V4(self.endpoint);
        let requested = Destination::Address(endpoint);
        let mut routes = HashMap::new();
        if snapshot.explain(&requested.policy_target()?).action() == Action::Direct {
            routes.insert(requested, RoutePlan::Fixed(Route::Direct(endpoint)));
        }
        Some(routes)
    }
}

impl Config {
    pub fn load_pilot(path: &Path) -> Option<Self> {
        let base = path.parent()?;
        let text = read(path)?;
        let lines: Vec<_> = text.lines().take(5).collect();
        let ["pilot 1", listener, origin, policy] = lines.as_slice() else {
            return None;
        };
        let fields: Vec<_> = listener.split(' ').collect();
        let (fields, auth) = split_auth(&fields);
        let ["listen", "https", bind, material @ ..] = fields else {
            return None;
        };
        let listen = local(bind)?;
        let grant = Grant::parse(origin, listen)?;
        let file = policy.strip_prefix("policy ")?;
        if file.is_empty() || file.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let credential = basic(base, auth)??;
        let listener = Listener::Https(tls::listener(base, material)?, Some(credential));
        let routes = grant.routes(&read(&base.join(file))?)?;
        Some(Self {
            pilot: Some(grant),
            listener,
            listen,
            routes,
            profiles: Default::default(),
        })
    }

    pub fn pilot_report(&self) -> &'static str {
        if let Some(endpoint) = self.pilot.map(|g| SocketAddr::V4(g.endpoint))
            && self
                .routes
                .get(&Destination::Address(endpoint))
                .and_then(RoutePlan::fixed)
                == Some(Route::Direct(endpoint))
        {
            "grant=1 protocol=connect decision=direct dns=off runtime=unknown"
        } else {
            "grant=1 protocol=connect decision=deny dns=off runtime=unknown"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(value: &str) -> Option<Grant> {
        Grant::parse(
            &format!("origin {value}"),
            "127.0.0.1:1080".parse().unwrap(),
        )
    }

    #[test]
    fn scope_port_and_canonical_form_are_all_required() {
        for valid in [
            "loopback 127.0.0.1:1",
            "loopback 127.0.0.2:65535",
            "private 10.0.0.1:443",
            "private 172.16.0.1:443",
            "private 172.31.255.254:443",
            "private 192.168.0.1:443",
            "public 172.32.0.1:443",
        ] {
            assert!(origin(valid).is_some(), "{valid}");
        }
        for bad in [
            "loopback 127.0.0.1:1080",
            "loopback 127.0.0.1:0",
            "loopback 127.0.0.1:01",
            "loopback 127.0.0.1:65536",
            "loopback 127.0.0.01:1",
            "loopback 127.1:1",
            "loopback 2130706433:1",
            "loopback [::1]:1",
            "loopback [::ffff:127.0.0.1]:1",
            "loopback 10.0.0.1:443",
            "loopback localhost.test:443",
            "private 172.15.255.254:443",
            "private 172.32.0.1:443",
            "private 10.0.0.1:80",
            "private [::ffff:10.0.0.1]:443",
            "public 172.32.0.1:80",
            "public 172.32.0.1:0443",
            "public 172.32.0.1:443 extra",
            "public  172.32.0.1:443",
            "public [::ffff:172.32.0.1]:443",
            "unknown 127.0.0.1:443",
        ] {
            assert!(origin(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn public_rejects_special_purpose_and_platform_addresses() {
        for ip in [
            "0.0.0.0",
            "0.255.255.255",
            "10.1.2.3",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "168.63.129.16",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.9",
            "192.0.0.255",
            "192.0.2.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.2",
            "192.168.1.1",
            "192.175.48.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
        ] {
            assert!(origin(&format!("public {ip}:443")).is_none(), "{ip}");
        }
    }

    #[test]
    fn only_a_direct_ip_decision_creates_a_fixed_route() {
        let grant = origin("private 10.0.0.1:443").unwrap();
        for action in ["direct", "reject", "route 100 up", "route 100 down"] {
            let policy = format!(
                "wayvex 1 100 10\ncandidate a {action}\ncandidate b reject\n\
                 group match a\ngroup fallback b\nrule r ip 10.0.0.1 match\ndefault fallback"
            );
            let routes = grant.routes(&policy).unwrap();
            let endpoint = SocketAddr::V4(grant.endpoint);
            let expected = (action == "direct").then_some(Route::Direct(endpoint));
            assert_eq!(routes.len(), usize::from(expected.is_some()));
            assert_eq!(
                routes
                    .get(&Destination::Address(endpoint))
                    .and_then(RoutePlan::fixed),
                expected
            );
        }
        assert!(grant.routes("invalid").is_none());
    }
}
