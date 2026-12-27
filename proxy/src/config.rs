use crate::{
    auth::{Basic, Password},
    tls,
};
use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
};
use wayvex::{Action, Document, Target};

pub enum Listener {
    Https(tokio_rustls::TlsAcceptor, Option<Basic>),
    Http,
    Socks(Option<Password>),
    Mixed,
}

#[derive(Debug, Eq, Hash, PartialEq)]
pub enum Destination {
    Address(SocketAddr),
    Name(String, u16),
}

impl Destination {
    // The caller validates the port according to context. A SOCKS reply
    // may carry a zero bound port, but a destination never may.
    pub fn name(host: &str, port: u16) -> Option<Self> {
        Some(Self::Name(Self::dns_name(host)?, port))
    }

    pub fn dns_name(host: &str) -> Option<String> {
        Target::parse("host", host).ok()?;
        let host = host.to_ascii_lowercase();
        // Refuse numeric addresses in domain form, including shortened and hex forms.
        if host.split('.').all(|part| {
            part.bytes().all(|b| b.is_ascii_digit())
                || part.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
        }) {
            return None;
        }
        Some(host)
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(addr) => write!(f, "{addr}"),
            Self::Name(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl Destination {
    // A bare synthetic name delegates resolution to an owned upstream fixture.
    // A local pin is a separate grant and must never be exported as a name.
    pub fn authority(value: &str) -> Option<Self> {
        if let Some(addr) = authority(value) {
            return Some(Self::Address(addr));
        }
        let (host, digits) = value.rsplit_once(':')?;
        if !host.to_ascii_lowercase().ends_with(".test") {
            return None;
        }
        Self::name(host, port(digits)?)
    }

    fn policy_target(&self) -> Option<Target> {
        match self {
            Self::Address(addr) => Target::parse("ip", &addr.ip().to_string()).ok(),
            Self::Name(host, _) => Target::parse("host", host).ok(),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Route {
    Direct(SocketAddr),
    Http(SocketAddr),
    Https(SocketAddr, usize),
    Socks5 {
        proxy: SocketAddr,
        target: SocketAddr,
        auth: Option<usize>,
    },
    Socks5h(SocketAddr, Option<usize>),
}

impl Route {
    pub fn endpoint(self) -> SocketAddr {
        match self {
            Self::Direct(addr)
            | Self::Http(addr)
            | Self::Https(addr, _)
            | Self::Socks5h(addr, _) => addr,
            Self::Socks5 { proxy, .. } => proxy,
        }
    }
}

#[derive(Default)]
pub struct Profiles {
    pub https: Vec<(tls::Upstream, Option<Basic>)>,
    pub passwords: Vec<Password>,
}

pub struct Config {
    pub listener: Listener,
    pub listen: SocketAddr,
    pub routes: HashMap<Destination, Route>,
    pub profiles: Profiles,
}

fn read(path: &Path) -> Option<String> {
    const LIMIT: u64 = 65536;
    let mut text = String::new();
    regular(path, false)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= LIMIT as usize).then_some(text)
}

fn regular(path: &Path, no_follow: bool) -> Option<File> {
    let meta = if no_follow {
        path.symlink_metadata()
    } else {
        path.metadata()
    }
    .ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Do not block if the path becomes a FIFO between metadata and open.
        options.custom_flags(libc::O_NONBLOCK | if no_follow { libc::O_NOFOLLOW } else { 0 });
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    Some(file)
}

pub fn material(base: &Path, name: &str, private: bool, limit: u64) -> Option<Vec<u8>> {
    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let file = regular(&base.join(name), true)?;
    let meta = file.metadata().ok()?;
    if private {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let owner = std::fs::metadata("/proc/self").ok()?.uid();
            if meta.uid() != owner
                || meta.nlink() != 1
                || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            {
                return None;
            }
        }
        #[cfg(not(target_os = "linux"))]
        return None;
    }
    let size = meta.len();
    if !(1..=limit).contains(&size) {
        return None;
    }
    let mut bytes = Vec::with_capacity(size as usize + 1);
    file.take(size + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() == size as usize).then_some(bytes)
}

fn port(digits: &str) -> Option<u16> {
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn authority(value: &str) -> Option<SocketAddr> {
    let (_, digits) = value.rsplit_once(':')?;
    port(digits)?;
    if value.contains('%') {
        return None;
    }
    value.parse().ok()
}

fn local(value: &str) -> Option<SocketAddr> {
    authority(value).filter(|a| a.ip().is_loopback())
}

// Numeric entries have a local endpoint. A name is either pinned or remote.
fn parse_allow(entry: &str) -> Option<(Destination, Option<SocketAddr>)> {
    let Some((name, pin)) = entry.split_once(' ') else {
        let target = Destination::authority(entry)?;
        let endpoint = match &target {
            Destination::Address(addr) if addr.ip().is_loopback() => Some(*addr),
            Destination::Address(_) => return None,
            Destination::Name(..) => None,
        };
        return Some((target, endpoint));
    };
    let (host, digits) = name.rsplit_once(':')?;
    let port = port(digits)?;
    let ip: IpAddr = pin.parse().ok()?;
    if !ip.is_loopback() {
        return None;
    }
    Some((
        Destination::name(host, port)?,
        Some(SocketAddr::new(ip, port)),
    ))
}

enum Kind {
    Http,
    Https(usize),
    Socks5(Option<usize>),
    Socks5h(Option<usize>),
}

struct Outlet {
    kind: Kind,
    proxy: SocketAddr,
}

impl Outlet {
    // Resolve the wire destination once. Never convert a local pin into
    // a delegated name or let an unpinned name enter a local resolver.
    fn route(&self, requested: &Destination, endpoint: Option<SocketAddr>) -> Option<Route> {
        match self.kind {
            Kind::Socks5(auth) => Some(Route::Socks5 {
                auth,
                proxy: self.proxy,
                target: endpoint?,
            }),
            _ if matches!(requested, Destination::Name(..)) && endpoint.is_some() => None,
            Kind::Http => Some(Route::Http(self.proxy)),
            Kind::Https(index) => Some(Route::Https(self.proxy, index)),
            Kind::Socks5h(auth) => Some(Route::Socks5h(self.proxy, auth)),
        }
    }
}

// Reserve the auth suffix even on rows with variable-length certificate lists.
fn split_auth<'a>(fields: &'a [&'a str]) -> (&'a [&'a str], &'a [&'a str]) {
    let index = fields
        .iter()
        .position(|&field| field == "auth")
        .unwrap_or(fields.len());
    fields.split_at(index)
}

fn basic(base: &Path, args: &[&str]) -> Option<Option<Basic>> {
    match args {
        [] => Some(None),
        ["auth", "basic", file] => Some(Some(Basic::load(base, file)?)),
        _ => None,
    }
}

fn password(base: &Path, args: &[&str]) -> Option<Option<Password>> {
    match args {
        [] => Some(None),
        ["auth", "rfc1929", file] => Some(Some(Password::load(base, file)?)),
        _ => None,
    }
}

fn parse_outlet<'a>(
    line: &'a str,
    base: &Path,
    profiles: &mut Profiles,
) -> Option<(&'a str, Outlet)> {
    let (id, rest) = line.strip_prefix("outlet ")?.split_once(' ')?;
    let fields: Vec<_> = rest.split(' ').collect();
    // Mixed selects only a plaintext member. HTTPS has its own explicit
    // identity and trust inputs, validated even for unused candidates.
    let (fields, auth) = split_auth(&fields);
    let (kind, address) = match fields {
        ["https", address, args @ ..] => {
            if profiles.https.len() >= 128 {
                return None;
            }
            let index = profiles.https.len();
            profiles
                .https
                .push((tls::Upstream::load(base, args)?, basic(base, auth)?));
            (Kind::Https(index), address)
        }
        [member, address] | ["mixed", address, member] => {
            let kind = match *member {
                "http" if auth.is_empty() => Kind::Http,
                "socks5" | "socks5h" => {
                    let index = password(base, auth)?.map(|value| {
                        let index = profiles.passwords.len();
                        profiles.passwords.push(value);
                        index
                    });
                    if *member == "socks5" {
                        Kind::Socks5(index)
                    } else {
                        Kind::Socks5h(index)
                    }
                }
                _ => return None,
            };
            (kind, address)
        }
        _ => return None,
    };
    if !(1..=64).contains(&id.len())
        || id == "-"
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some((
        id,
        Outlet {
            kind,
            proxy: local(address)?,
        },
    ))
}

impl Config {
    pub fn load(path: &Path) -> Option<Self> {
        let text = read(path)?;
        let base = path.parent()?;
        Self::parse_in(&text, base, |file| read(&base.join(file)))
    }

    #[cfg(test)]
    pub(super) fn parse(text: &str, policy: impl FnOnce(&str) -> Option<String>) -> Option<Self> {
        Self::parse_in(text, Path::new("."), policy)
    }

    fn parse_in(
        text: &str,
        base: &Path,
        policy: impl FnOnce(&str) -> Option<String>,
    ) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != "proxy 1" {
            return None;
        }
        let fields: Vec<_> = lines.next()?.split(' ').collect();
        let (fields, auth) = split_auth(&fields);
        let (listener, bind) = match fields {
            ["listen", "https", bind, args @ ..] => (
                Listener::Https(tls::listener(base, args)?, basic(base, auth)?),
                bind,
            ),
            ["listen", "http", bind] if auth.is_empty() => (Listener::Http, bind),
            ["listen", "socks5" | "socks5h", bind] => {
                (Listener::Socks(password(base, auth)?), bind)
            }
            ["listen", "mixed", bind] if auth.is_empty() => (Listener::Mixed, bind),
            _ => return None,
        };
        let mut profiles = Profiles::default();
        let listen = local(bind)?;
        let selection = lines.next_back()?;
        let mut grants = HashMap::new();
        let mut outlets = HashMap::new();
        for line in lines {
            if let Some(entry) = line.strip_prefix("allow ") {
                if !outlets.is_empty() {
                    return None;
                }
                let (requested, endpoint) = parse_allow(entry)?;
                if endpoint == Some(listen)
                    || grants.insert(requested, endpoint).is_some()
                    || grants.len() > 128
                {
                    return None;
                }
            } else {
                let (id, outlet) = parse_outlet(line, base, &mut profiles)?;
                if outlet.proxy == listen
                    || grants.values().any(|a| *a == Some(outlet.proxy))
                    || outlets.insert(id, outlet).is_some()
                {
                    return None;
                }
            }
        }
        if grants.is_empty() {
            return None;
        }

        // Resolve each allowed authority once, before binding. A missing Route
        // mapping is a denial and cannot fall through to a different outlet.
        let mut routes = HashMap::new();
        if let Some(file) = selection.strip_prefix("policy ") {
            if file.is_empty() || file.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            let doc = Document::parse(&policy(file)?).ok()?;
            let snapshot = doc.snapshot().ok()?;
            for (requested, endpoint) in grants {
                let decision = snapshot.explain(&requested.policy_target()?);
                if matches!(requested, Destination::Name(..)) {
                    // A v1 policy can require local IP enforcement. Both the name
                    // and its explicit pin must authorize the same next hop.
                    let Some(addr) = endpoint else { continue };
                    let ip = Target::parse("ip", &addr.ip().to_string()).ok()?;
                    let pinned = snapshot.explain(&ip);
                    match (decision.action(), pinned.action()) {
                        (Action::Direct, Action::Direct) => (),
                        (Action::Route, Action::Route)
                            if decision.candidate() == pinned.candidate() => {}
                        _ => continue,
                    }
                }
                let route = match decision.action() {
                    Action::Direct => Route::Direct(endpoint?),
                    Action::Route => {
                        let Some(route) = outlets
                            .get(decision.candidate())
                            .and_then(|o| o.route(&requested, endpoint))
                        else {
                            continue;
                        };
                        route
                    }
                    Action::Reject | Action::Unavailable => continue,
                };
                routes.insert(requested, route);
            }
        } else if selection == "default direct" {
            for (requested, endpoint) in grants {
                if matches!(listener, Listener::Http | Listener::Https(..))
                    && matches!(requested, Destination::Name(..))
                {
                    return None;
                }
                routes.insert(requested, Route::Direct(endpoint?));
            }
        } else {
            let outlet = outlets.get(selection.strip_prefix("default via ")?)?;
            for (requested, endpoint) in grants {
                let route = outlet.route(&requested, endpoint)?;
                routes.insert(requested, route);
            }
        }
        Some(Self {
            listener,
            listen,
            routes,
            profiles,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_local_entries_only() {
        for bad in [
            "127.0.0.1:1",
            "127.0.0.1:0",
            "127.0.0.1:01",
            "localhost:2",
            "[::ffff:127.0.0.1]:1",
            "[::1%0]:2",
            "0.0.0.0:2",
            "192.0.2.1:2",
            "127.0.0.1:65536",
            "127.0.0.1:2\nallow 127.0.0.1:2",
        ] {
            let text = format!("proxy 1\nlisten http 127.0.0.1:1\nallow {bad}\ndefault direct");
            assert!(Config::parse(&text, |_| None).is_none(), "{bad}");
        }
    }

    #[test]
    fn allow_intersects_the_frozen_decision() {
        let text = "proxy 1\r\nlisten http [::1]:1\r\nallow [::1]:2\r\npolicy p\r\n";
        for (action, expected) in [("direct", 1), ("reject", 0), ("route 90 up", 0)] {
            let cfg = Config::parse(text, |name| {
                assert_eq!(name, "p");
                Some(format!(
                    "wayvex 1 100 10\ncandidate a {action}\ngroup g a\ndefault g"
                ))
            })
            .unwrap();
            assert_eq!(cfg.routes.len(), expected);
        }
        assert!(Config::parse(text, |_| None).is_none());
    }

    #[test]
    fn named_grant_requires_both_direct_decisions() {
        let config = "proxy 1\nlisten socks5h [::1]:3\nallow Example.test:2 ::1\npolicy p";
        for deny in ["host example.test", "ip ::1", "host other.test"] {
            let cfg = Config::parse(config, |_| Some(format!(
                "wayvex 1 100 10\ncandidate a direct\ncandidate b reject\ngroup yes a\ngroup no b\nrule deny {deny} no\ndefault yes"
            ))).unwrap();
            let expected = if deny == "host other.test" {
                Some(Route::Direct("[::1]:2".parse().unwrap()))
            } else {
                None
            };
            assert_eq!(
                cfg.routes
                    .get(&Destination::name("EXAMPLE.TEST", 2).unwrap())
                    .copied(),
                expected
            );
            assert!(
                !cfg.routes
                    .contains_key(&Destination::Address("[::1]:2".parse().unwrap()))
            );
        }
    }

    #[test]
    fn reject_invalid_pins_and_duplicate_authorities() {
        for entry in [
            "a.test:2 192.0.2.1",
            "a.test:2 ::ffff:127.0.0.1",
            "a.test:1 127.0.0.1",
            "a.test:01 ::1",
            "a.test:0 ::1",
            "a.test:65536 ::1",
            "a.test:2",
            "127.1:2 ::1",
            "0x7f000001:2 ::1",
            "a..test:2 ::1",
            "a.test.:2 ::1",
            "a.test:2 ::1\nallow A.TEST:2 127.0.0.1",
        ] {
            let text = format!("proxy 1\nlisten mixed 127.0.0.1:1\nallow {entry}\ndefault direct");
            assert!(Config::parse(&text, |_| None).is_none(), "{entry}");
        }
    }

    #[test]
    fn validate_outlets_before_binding() {
        let prefix = "proxy 1\nlisten mixed [::1]:1\nallow [::1]:2\n";
        for bad in [
            "outlet a http [::1]:1",
            "outlet a http [::1]:2",
            "outlet a http 192.0.2.1:3",
            "outlet a http localhost:3",
            "outlet a http [::1]:03",
            "outlet a https [::1]:3",
            "outlet a http [::1]:3\noutlet a http [::1]:4",
            "outlet a http [::1]:3\nallow [::1]:4",
            "outlet b http [::1]:3",
        ] {
            assert!(
                Config::parse(&format!("{prefix}{bad}\ndefault via a"), |_| None).is_none(),
                "{bad}"
            );
        }
        let outlet = "\noutlet a http [::1]:3\n";
        for grant in ["foo.test:4 ::1", "foo.invalid:4", "foo.test:4"] {
            let text = format!("{prefix}allow {grant}{outlet}default via a");
            assert_eq!(
                Config::parse(&text, |_| None).is_some(),
                grant == "foo.test:4"
            );
        }
        let text = format!("{prefix}allow foo.test:4{outlet}policy p");
        let cfg = Config::parse(&text, |_| {
            Some("wayvex 1 100 10\ncandidate a route 100 up\ngroup g a\ndefault g".into())
        })
        .unwrap();
        assert_eq!(cfg.routes.len(), 1);
        assert_eq!(
            cfg.routes[&Destination::authority("[::1]:2").unwrap()],
            Route::Http("[::1]:3".parse().unwrap())
        );
    }

    #[test]
    fn socks_grants_enforce_resolution_mode_and_pinned_policy() {
        let config =
            "proxy 1\nlisten http [::1]:1\nallow origin.test:2 ::1\noutlet a socks5 [::1]:3\n";
        let fixed = format!("{config}default via a");
        for bad in [
            fixed.replace(":2 ::1", ":2"),
            fixed.replace("socks5", "socks5h"),
            fixed.replace("socks5", "socks5 user"),
            fixed.replace("socks5", "mixed"),
            fixed.replace("[::1]:3", "192.0.2.1:3"),
            fixed.replace("[::1]:3", "[::1]:2"),
        ] {
            assert!(Config::parse(&bad, |_| None).is_none());
        }
        for action in ["reject", "direct", "route 100 up"] {
            let cfg = Config::parse(&format!("{config}policy p"), |_| Some(format!(
                "wayvex 1 100 10\ncandidate a route 100 up\ncandidate b {action}\ngroup via a\ngroup other b\nrule pin ip ::1 other\ndefault via"
            ))).unwrap();
            assert!(cfg.routes.is_empty());
        }
        let cfg = Config::parse(&fixed, |_| None).unwrap();
        assert_eq!(
            cfg.routes[&Destination::authority("origin.test:2").unwrap()],
            Route::Socks5 {
                proxy: "[::1]:3".parse().unwrap(),
                target: "[::1]:2".parse().unwrap(),
                auth: None
            }
        );
    }

    #[test]
    fn mixed_selects_the_same_typed_route_at_startup() {
        for (kind, grant) in [
            ("http", "origin.test:80"),
            ("socks5", "origin.test:80 ::1"),
            ("socks5h", "origin.test:80"),
        ] {
            let parse = |row: &str| {
                let text = format!(
                    "proxy 1\nlisten mixed [::1]:1\nallow {grant}\noutlet a {row}\ndefault via a"
                );
                Config::parse(&text, |_| None).unwrap().routes
            };
            assert_eq!(
                parse(&format!("mixed [::1]:3 {kind}")),
                parse(&format!("{kind} [::1]:3"))
            );
        }
    }
}
