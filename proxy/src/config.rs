use std::{collections::HashSet, fs::File, io::Read, net::SocketAddr, path::Path};
use wayvex::{Action, Document, Target};

pub struct Config {
    pub listen: SocketAddr,
    pub direct: HashSet<SocketAddr>,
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
        let listen = local(lines.next()?.strip_prefix("listen http ")?)?;
        let selection = lines.next_back()?;
        let mut direct = HashSet::new();
        for line in lines {
            let destination = local(line.strip_prefix("allow ")?)?;
            if destination == listen || !direct.insert(destination) || direct.len() > 128 {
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
            direct.retain(|a| {
                Target::parse("ip", &a.ip().to_string()).is_ok_and(|target| {
                    matches!(snapshot.explain(&target).action(), Action::Direct)
                })
            });
        }
        Some(Self { listen, direct })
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
}
