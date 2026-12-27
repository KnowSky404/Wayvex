use std::{
    collections::HashMap,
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

pub struct Config {
    pub listener: Listener,
    pub listen: SocketAddr,
    pub direct: HashMap<Destination, SocketAddr>,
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

pub fn authority(value: &str) -> Option<SocketAddr> {
    let addr: SocketAddr = value.parse().ok()?;
    let (_, port) = value.rsplit_once(':')?;
    (port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0') && !value.contains('%'))
        .then_some(addr)
}

fn local(value: &str) -> Option<SocketAddr> {
    authority(value).filter(|a| a.ip().is_loopback())
}

fn parse_allow(entry: &str, listener: Listener) -> Option<(Destination, SocketAddr)> {
    let Some((name, pin)) = entry.split_once(' ') else {
        let addr = local(entry)?;
        return Some((Destination::Address(addr), addr));
    };
    if listener == Listener::Fixed(Protocol::Http) {
        return None;
    }
    let (host, digits) = name.rsplit_once(':')?;
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = digits.parse().ok()?;
    let ip: IpAddr = pin.parse().ok()?;
    if !ip.is_loopback() {
        return None;
    }
    Some((Destination::name(host, port)?, SocketAddr::new(ip, port)))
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
        let mut direct = HashMap::new();
        for line in lines {
            let entry = line.strip_prefix("allow ")?;
            let (requested, endpoint) = parse_allow(entry, listener)?;
            if endpoint == listen
                || direct.insert(requested, endpoint).is_some()
                || direct.len() > 128
            {
                return None;
            }
        }
        if direct.is_empty() {
            return None;
        }

        // The allowlist and v1 snapshot are immutable. Resolve all choices before bind.
        if selection != "default direct" {
            let file = selection.strip_prefix("policy ")?;
            if file.is_empty() || file.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            let doc = Document::parse(&policy(file)?).ok()?;
            let snapshot = doc.snapshot().ok()?;
            let allowed = |kind, value: &str| {
                Target::parse(kind, value).is_ok_and(|target| {
                    matches!(snapshot.explain(&target).action(), Action::Direct)
                })
            };
            direct.retain(|requested, endpoint| {
                if let Destination::Name(host, _) = requested
                    && !allowed("host", host)
                {
                    return false;
                }
                allowed("ip", &endpoint.ip().to_string())
            });
        }
        Some(Self {
            listener,
            listen,
            direct,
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
            assert_eq!(cfg.direct.len(), expected);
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
                Some("[::1]:2".parse().unwrap())
            } else {
                None
            };
            assert_eq!(
                cfg.direct
                    .get(&Destination::name("EXAMPLE.TEST", 2).unwrap())
                    .copied(),
                expected
            );
            assert!(
                !cfg.direct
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
}
