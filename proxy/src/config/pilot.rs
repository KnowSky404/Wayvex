//! A pilot grant survives policy denial so a reload cannot silently change its scope.
mod sites;
use sites::Sites;

use super::{
    Basic, Config, Destination, Listener, Profiles, Route, RoutePlan, authority, basic, local,
    password, read, split_auth,
};
use crate::{dns, tls};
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

#[derive(Eq, PartialEq)]
struct Resolution {
    host: String,
    resolver: SocketAddr,
}

#[derive(Eq, PartialEq)]
struct Gateway {
    peer: SocketAddrV4,
    trust: tls::Trust,
}

#[derive(Eq, PartialEq)]
pub struct Grant(Mode);

#[derive(Eq, PartialEq)]
enum Mode {
    Pinned(Pinned),
    Delegated(Sites),
}

#[derive(Eq, PartialEq)]
struct Pinned {
    endpoint: SocketAddrV4,
    scope: Scope,
    dns: Option<Resolution>,
    gateway: Option<Gateway>,
}

pub fn name(host: &str) -> Option<String> {
    let host = Destination::dns_name(host)?;
    if !host.contains('.')
        || [
            "localhost",
            "local",
            "home.arpa",
            "in-addr.arpa",
            "ip6.arpa",
        ]
        .iter()
        .any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    {
        return None;
    }
    Some(host)
}

pub fn named_authority(value: &str) -> Option<Destination> {
    if let Some(ip) = authority(value) {
        return Some(Destination::Address(ip));
    }
    let (host, digits) = value.rsplit_once(':')?;
    Some(Destination::Name(name(host)?, super::port(digits)?))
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

impl Scope {
    fn parse(scope: &str) -> Option<Self> {
        match scope {
            "loopback" => Some(Self::Loopback),
            "private" => Some(Self::Private),
            "public" => Some(Self::Public),
            _ => None,
        }
    }

    fn endpoint(self, value: &str, listen: SocketAddr, delegated: bool) -> Option<SocketAddrV4> {
        let SocketAddr::V4(endpoint) = authority(value)? else {
            return None;
        };
        if SocketAddr::V4(endpoint) == listen || endpoint.to_string() != value {
            return None;
        }
        let port_allowed = endpoint.port() == 443 || (delegated && endpoint.port() >= 1024);
        match self {
            Self::Loopback if endpoint.ip().is_loopback() => Some(endpoint),
            Self::Private if port_allowed && endpoint.ip().is_private() => Some(endpoint),
            Self::Public if port_allowed && public(*endpoint.ip()) => Some(endpoint),
            _ => None,
        }
    }
}

enum GatewayMode {
    Pinned(Scope),
    Delegated,
}

impl Gateway {
    fn load(
        base: &Path,
        line: &str,
        mode: GatewayMode,
        listen: SocketAddr,
        listener: &Listener,
        profiles: &mut Profiles,
    ) -> Option<Self> {
        let fields: Vec<_> = line.split(' ').collect();
        let (fields, auth) = split_auth(&fields);
        let (peer, material) = match (mode, fields) {
            (GatewayMode::Pinned(scope), ["upstream", "https", addr, material @ ..]) => {
                (scope.endpoint(addr, listen, false)?, material)
            }
            (GatewayMode::Delegated, ["upstream", "https", scope, addr, material @ ..]) => {
                (Scope::parse(scope)?.endpoint(addr, listen, true)?, material)
            }
            _ => return None,
        };
        let ["auth", "basic", file] = auth else {
            return None;
        };
        let credential = match listener {
            Listener::Https(_, Some(client)) => {
                let upstream = Basic::load(base, file)?;
                if client.same_credential(&upstream) {
                    return None;
                }
                upstream
            }
            Listener::Socks(Some(client)) => Basic::load_distinct(base, file, client)?,
            _ => return None,
        };
        let (upstream, trust) = tls::Upstream::load_pilot(base, material)?;
        profiles.https.push((upstream, Some(credential)));
        Some(Self { peer, trust })
    }
}

impl Pinned {
    fn parse(line: &str, listen: SocketAddr) -> Option<Self> {
        let (scope, value) = line.strip_prefix("origin ")?.split_once(' ')?;
        let scope = Scope::parse(scope)?;
        Some(Self {
            endpoint: scope.endpoint(value, listen, false)?,
            scope,
            dns: None,
            gateway: None,
        })
    }

    fn with_dns(mut self, line: &str, listen: SocketAddr) -> Option<Self> {
        let (host, peer) = line.strip_prefix("dns ")?.split_once(' ')?;
        let resolver = local(peer)?;
        if resolver.to_string() != peer || resolver == listen || resolver == self.endpoint.into() {
            return None;
        }
        self.dns = Some(Resolution {
            host: name(host)?,
            resolver,
        });
        Some(self)
    }

    fn expected(&self) -> Route {
        match &self.gateway {
            Some(gateway) => Route::Https(gateway.peer.into(), 0),
            None => Route::Direct(self.endpoint.into()),
        }
    }

    fn tunnel_target(&self) -> Destination {
        Destination::Address(self.endpoint.into())
    }

    fn permits(&self, requested: &Destination, plan: &RoutePlan) -> bool {
        match (&self.dns, requested, plan) {
            (None, Destination::Address(ip), RoutePlan::Fixed(route)) => {
                *ip == SocketAddr::V4(self.endpoint) && *route == self.expected()
            }
            (Some(dns), Destination::Name(host, port), RoutePlan::Resolve { routes, .. }) => {
                host == &dns.host
                    && *port == self.endpoint.port()
                    && routes.as_slice() == [self.expected()]
            }
            _ => false,
        }
    }

    fn routes(&self, policy: &str) -> Option<HashMap<Destination, RoutePlan>> {
        let doc = Document::parse(policy).ok()?;
        let snapshot = doc.snapshot().ok()?;
        let allowed = |target: &Destination| -> Option<bool> {
            let decision = snapshot.explain(&target.policy_target()?);
            Some(if self.gateway.is_some() {
                decision.action() == Action::Route && decision.candidate() == "gateway"
            } else {
                decision.action() == Action::Direct
            })
        };
        let address = self.tunnel_target();
        let mut routes = HashMap::new();
        if let Some(dns) = &self.dns {
            // Validate the grant even when denied. Do not export the IP as a second key.
            let grant = dns::Grant::new_pilot(&dns.host, *self.endpoint.ip())?;
            let resolver = dns::Resolver::new(dns.resolver)?;
            let requested = Destination::Name(dns.host.clone(), self.endpoint.port());
            if allowed(&requested)? && allowed(&address)? {
                routes.insert(
                    requested,
                    RoutePlan::Resolve {
                        lookup: Box::new(dns::Lookup::new(grant, resolver)),
                        routes: vec![self.expected()],
                    },
                );
            }
        } else if allowed(&address)? {
            routes.insert(address, RoutePlan::Fixed(self.expected()));
        }
        Some(routes)
    }
}

impl Grant {
    pub fn named(&self) -> bool {
        match &self.0 {
            Mode::Pinned(pinned) => pinned.dns.is_some(),
            Mode::Delegated(_) => true,
        }
    }

    pub fn expected(&self) -> Route {
        match &self.0 {
            Mode::Pinned(pinned) => pinned.expected(),
            Mode::Delegated(sites) => sites.route(),
        }
    }

    pub fn permits(&self, requested: &Destination, plan: &RoutePlan) -> bool {
        match &self.0 {
            Mode::Pinned(pinned) => pinned.permits(requested, plan),
            Mode::Delegated(sites) => {
                sites.contains(requested) && plan.fixed() == Some(sites.route())
            }
        }
    }

    pub fn tunnel_target(&self, requested: Destination) -> Option<Destination> {
        match &self.0 {
            Mode::Pinned(pinned) => Some(pinned.tunnel_target()),
            Mode::Delegated(sites) => sites.contains(&requested).then_some(requested),
        }
    }

    fn routes(&self, policy: &str) -> Option<HashMap<Destination, RoutePlan>> {
        match &self.0 {
            Mode::Pinned(pinned) => pinned.routes(policy),
            Mode::Delegated(sites) => sites.routes(policy),
        }
    }
}

fn client_listener(base: &Path, line: &str) -> Option<(SocketAddr, Listener)> {
    let fields: Vec<_> = line.split(' ').collect();
    let (fields, auth) = split_auth(&fields);
    match fields {
        ["listen", "https", bind, material @ ..] => Some((
            local(bind)?,
            Listener::Https(tls::listener(base, material)?, Some(basic(base, auth)??)),
        )),
        ["listen", "socks5", bind] => {
            Some((local(bind)?, Listener::Socks(Some(password(base, auth)??))))
        }
        _ => None,
    }
}

impl Config {
    pub fn load_pilot(path: &Path) -> Option<Self> {
        let base = path.parent()?;
        let text = read(path)?;
        // Four framing rows, up to 32 site rows, plus one to catch overflow.
        let lines: Vec<_> = text.lines().take(sites::MAX_SITES + 5).collect();
        let [version, bind, target, options @ .., policy] = lines.as_slice() else {
            return None;
        };
        if !matches!(*version, "pilot 1" | "pilot 2" | "pilot 3" | "pilot 4") {
            return None;
        }
        let file = policy.strip_prefix("policy ")?;
        if file.is_empty() || file.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let (listen, listener) = client_listener(base, bind)?;
        let mut profiles = Profiles::default();
        let grant = Grant(if *version == "pilot 4" {
            let gateway = Gateway::load(
                base,
                target,
                GatewayMode::Delegated,
                listen,
                &listener,
                &mut profiles,
            )?;
            Mode::Delegated(Sites::parse(gateway, options)?)
        } else {
            let (dns, upstream) = match (*version, options) {
                ("pilot 1", []) if matches!(listener, Listener::Https(..)) => (None, None),
                ("pilot 2", []) if matches!(listener, Listener::Socks(_)) => (None, None),
                ("pilot 2", [dns]) => (Some(dns), None),
                ("pilot 3", [up]) => (None, Some(up)),
                ("pilot 3", [dns, up]) => (Some(dns), Some(up)),
                _ => return None,
            };
            let mut pinned = Pinned::parse(target, listen)?;
            if let Some(line) = dns {
                pinned = pinned.with_dns(line, listen)?;
            }
            if let Some(line) = upstream {
                let gateway = Gateway::load(
                    base,
                    line,
                    GatewayMode::Pinned(pinned.scope),
                    listen,
                    &listener,
                    &mut profiles,
                )?;
                if gateway.peer == pinned.endpoint
                    || pinned
                        .dns
                        .as_ref()
                        .is_some_and(|d| d.resolver == gateway.peer.into())
                {
                    return None;
                }
                pinned.gateway = Some(gateway);
            }
            Mode::Pinned(pinned)
        });
        let routes = grant.routes(&read(&base.join(file))?)?;
        Some(Self {
            pilot: Some(Box::new(grant)),
            listener,
            listen,
            routes,
            profiles,
        })
    }

    pub fn pilot_report(&self) -> String {
        let grant = self.pilot.as_deref().expect("pilot configuration");
        let protocol = if matches!(self.listener, Listener::Socks(_)) {
            "socks5"
        } else {
            "connect"
        };
        let allowed = self
            .routes
            .iter()
            .filter(|(key, plan)| grant.permits(key, plan))
            .count();
        let decision = if allowed == 0 {
            "deny"
        } else if matches!(grant.expected(), Route::Https(..)) {
            "https"
        } else {
            "direct"
        };
        match &grant.0 {
            Mode::Delegated(sites) => format!(
                "sites={} allowed={allowed} protocol={protocol} decision={decision} dns=delegated runtime=unknown",
                sites.len()
            ),
            Mode::Pinned(_) => {
                let dns = if grant.named() { "required" } else { "off" };
                format!("grant=1 protocol={protocol} decision={decision} dns={dns} runtime=unknown")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(value: &str) -> Option<Pinned> {
        Pinned::parse(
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
