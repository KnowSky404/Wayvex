use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
};
use wayvex::{Action, Document, Target};

#[derive(Clone, Copy, PartialEq)]
pub enum Protocol {
    Http,
    Socks,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Listener {
    Fixed(Protocol),
    Mixed,
}

#[derive(Debug, Eq, Hash, PartialEq)]
pub enum Destination {
    Address(SocketAddr),
    Name(String, u16),
}

impl Destination {
    pub fn name(host: &str, port: u16) -> Option<Self> {
        Target::parse("host", host).ok()?;
        let host = host.to_ascii_lowercase();
        // Refuse numeric addresses in domain form, including shortened and hex forms.
        if port == 0
            || host.split('.').all(|part| {
                part.bytes().all(|b| b.is_ascii_digit())
                    || part.strip_prefix("0x").is_some_and(|hex| {
                        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    })
            })
        {
            return None;
        }
        Some(Self::Name(host, port))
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
}

impl Route {
    pub fn endpoint(self) -> SocketAddr {
        match self {
            Self::Direct(addr) | Self::Http(addr) => addr,
        }
    }
}

pub struct Config {
    pub listener: Listener,
    pub listen: SocketAddr,
    pub routes: HashMap<Destination, Route>,
}

fn read(path: &Path) -> Option<String> {
    const LIMIT: u64 = 65536;
    let mut text = String::new();
    if !path.metadata().ok()?.is_file() {
        return None;
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Do not block if the path becomes a FIFO between metadata and open.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    file.take(LIMIT + 1).read_to_string(&mut text).ok()?;
    (text.len() <= LIMIT as usize).then_some(text)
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
fn parse_allow(entry: &str, listener: Listener) -> Option<(Destination, Option<SocketAddr>)> {
    let Some((name, pin)) = entry.split_once(' ') else {
        let target = Destination::authority(entry)?;
        let endpoint = match &target {
            Destination::Address(addr) if addr.ip().is_loopback() => Some(*addr),
            Destination::Address(_) => return None,
            Destination::Name(..) => None,
        };
        return Some((target, endpoint));
    };
    if listener == Listener::Fixed(Protocol::Http) {
        return None;
    }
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

fn parse_outlet(line: &str) -> Option<(&str, Route)> {
    let (id, address) = line.strip_prefix("outlet ")?.split_once(" http ")?;
    if !(1..=64).contains(&id.len())
        || id == "-"
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some((id, Route::Http(local(address)?)))
}

impl Config {
    pub fn load(path: &Path) -> Option<Self> {
        let text = read(path)?;
        Self::parse(&text, |file| read(&path.parent()?.join(file)))
    }

    fn parse(text: &str, policy: impl FnOnce(&str) -> Option<String>) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != "proxy 1" {
            return None;
        }
        let (mode, bind) = lines.next()?.strip_prefix("listen ")?.split_once(' ')?;
        let listener = match mode {
            "http" => Listener::Fixed(Protocol::Http),
            "socks5" | "socks5h" => Listener::Fixed(Protocol::Socks),
            "mixed" => Listener::Mixed,
            _ => return None,
        };
        let listen = local(bind)?;
        let selection = lines.next_back()?;
        let mut grants = HashMap::new();
        let mut outlets = HashMap::new();
        for line in lines {
            if let Some(entry) = line.strip_prefix("allow ") {
                if !outlets.is_empty() {
                    return None;
                }
                let (requested, endpoint) = parse_allow(entry, listener)?;
                if endpoint == Some(listen)
                    || grants.insert(requested, endpoint).is_some()
                    || grants.len() > 128
                {
                    return None;
                }
            } else {
                let (id, outlet) = parse_outlet(line)?;
                if outlet.endpoint() == listen
                    || grants.values().any(|a| *a == Some(outlet.endpoint()))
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
                let route = match decision.action() {
                    Action::Direct => {
                        let Some(addr) = endpoint else { continue };
                        if matches!(requested, Destination::Name(..)) {
                            let ip = Target::parse("ip", &addr.ip().to_string()).ok()?;
                            if !matches!(snapshot.explain(&ip).action(), Action::Direct) {
                                continue;
                            }
                        }
                        Route::Direct(addr)
                    }
                    Action::Route => {
                        let Some(&outlet) = outlets.get(decision.candidate()) else {
                            continue;
                        };
                        // A v1 policy can require local IP checks. Never export a
                        // name when those checks cannot be applied here.
                        if matches!(requested, Destination::Name(..)) {
                            continue;
                        }
                        outlet
                    }
                    Action::Reject | Action::Unavailable => continue,
                };
                routes.insert(requested, route);
            }
        } else if selection == "default direct" {
            for (requested, endpoint) in grants {
                routes.insert(requested, Route::Direct(endpoint?));
            }
        } else {
            let outlet = *outlets.get(selection.strip_prefix("default via ")?)?;
            for (requested, endpoint) in grants {
                if matches!(requested, Destination::Name(..)) && endpoint.is_some() {
                    return None;
                }
                routes.insert(requested, outlet);
            }
        }
        Some(Self {
            listener,
            listen,
            routes,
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
}
