mod fields;
mod forward;
mod upstream;
use crate::Exchange;
use crate::config::Destination;
pub use forward::Forward;
use tokio::io::{AsyncRead, AsyncReadExt};
pub use upstream::connect;

pub const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
pub enum Error {
    Bad,
    Challenge,
    Forbidden,
    Method,
    ConnectOnly,
    Large,
    Gateway,
    Timeout,
}

impl Error {
    pub fn response(&self) -> String {
        let status = match self {
            Self::Bad => "400 Bad Request",
            Self::Challenge => {
                "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Wayvex\""
            }
            Self::Forbidden => "403 Forbidden",
            Self::Method => "405 Method Not Allowed\r\nAllow: CONNECT, GET, HEAD, POST",
            Self::ConnectOnly => "405 Method Not Allowed\r\nAllow: CONNECT",
            Self::Large => "431 Request Header Fields Too Large",
            Self::Gateway => "502 Bad Gateway",
            Self::Timeout => "504 Gateway Timeout",
        };
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }
}

#[derive(Clone, Copy)]
pub enum Mode {
    Standard,
    #[cfg(feature = "network-pilot")]
    Pilot {
        named: bool,
    },
}

impl Mode {
    fn authority(self, value: &str) -> Option<Destination> {
        #[cfg(feature = "network-pilot")]
        if matches!(self, Self::Pilot { named: true }) {
            return crate::config::pilot::named_authority(value);
        }
        Destination::authority(value)
    }
}

pub async fn receive(
    reader: &mut (impl AsyncRead + Unpin),
    auth: Option<&crate::auth::Basic>,
    mode: Mode,
) -> Result<(Destination, Exchange), Error> {
    let (head, early) = read_head(reader).await?;
    parse(&head, early, auth, mode)
}

fn parse(
    head: &[u8],
    early: Vec<u8>,
    auth: Option<&crate::auth::Basic>,
    mode: Mode,
) -> Result<(Destination, Exchange), Error> {
    use Error::*;
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut fields);
    match request.parse(head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => (),
        Err(httparse::Error::TooManyHeaders) => return Err(Large),
        _ => return Err(Bad),
    }
    let mut credentials = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("proxy-authorization"));
    match (auth, credentials.next(), credentials.next()) {
        (Some(expected), Some(field), None) if expected.accepts(field.value) => (),
        (Some(_), ..) => return Err(Challenge),
        (None, Some(_), _) => return Err(Bad),
        (None, None, _) => (),
    }
    match request.method {
        Some("CONNECT") => (),
        _ if !matches!(mode, Mode::Standard) => return Err(ConnectOnly),
        Some("GET" | "HEAD" | "POST") => {
            let (target, forward) = Forward::parse(&request, early)?;
            return Ok((target, Exchange::Forward(forward)));
        }
        _ => return Err(Method),
    }
    let target = mode.authority(request.path.ok_or(Bad)?).ok_or(Bad)?;
    if request.version != Some(1) {
        return Err(Bad);
    }
    let mut host = None;
    for field in request.headers.iter() {
        match field.name.to_ascii_lowercase().as_str() {
            "host" if host.is_none() => {
                let value = std::str::from_utf8(field.value).map_err(|_| Bad)?;
                host = Some(mode.authority(value).ok_or(Bad)?);
            }
            "host" | "content-length" | "transfer-encoding" | "expect" | "upgrade" | "trailer"
            | "te" | "authorization" => return Err(Bad),
            "connection" | "proxy-connection"
                if !field.value.eq_ignore_ascii_case(b"keep-alive")
                    && !field.value.eq_ignore_ascii_case(b"close") =>
            {
                return Err(Bad);
            }
            _ => (),
        }
    }
    if host.as_ref() != Some(&target) {
        return Err(Bad);
    }
    Ok((target, Exchange::Tunnel(early)))
}

// Scan each byte once, including delimiters split across reads. Only the head is HTTP.
async fn read_head(reader: &mut (impl AsyncRead + Unpin)) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut buf = vec![0; 16 * 1024];
    let mut used = 0;
    while used < buf.len() {
        let n = reader
            .read(&mut buf[used..])
            .await
            .map_err(|_| Error::Bad)?;
        if n == 0 {
            return Err(Error::Bad);
        }
        for i in used..used + n {
            let cr = i > 0 && buf[i - 1] == b'\r';
            match buf[i] {
                b'\n' if cr => {
                    if buf[..=i].ends_with(b"\r\n\r\n") {
                        buf.truncate(used + n);
                        let early = buf.split_off(i + 1);
                        return Ok((buf, early));
                    }
                }
                b'\r' | b' '..=b'~' if !cr && (i > 0 || buf[i] != b'\r') => (),
                _ => return Err(Error::Bad),
            }
        }
        used += n;
    }
    Err(Error::Large)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"CONNECT [::1]:123 HTTP/1.1\r\nhOsT: [::1]:123\r\n";

    #[cfg(feature = "network-pilot")]
    #[tokio::test(flavor = "current_thread")]
    async fn non_fixture_names_require_explicit_pilot_dns() {
        let head = b"CONNECT Service.Example:443 HTTP/1.1\r\nHost: service.example:443\r\n\r\n";
        for mode in [Mode::Standard, Mode::Pilot { named: false }] {
            assert!(matches!(
                receive(&mut &head[..], None, mode).await,
                Err(Error::Bad)
            ));
        }
        let Ok((target, Exchange::Tunnel(_))) =
            receive(&mut &head[..], None, Mode::Pilot { named: true }).await
        else {
            panic!("expected a tunnel")
        };
        assert_eq!(target, Destination::Name("service.example".into(), 443));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn every_split_and_opaque_tail() {
        let head = [HEAD, b"\r\n"].concat();
        let payload = b"\x00\xff\r\n\r\n";
        let bytes = [head.as_slice(), payload].concat();
        for split in 0..=bytes.len() {
            let (first, second) = bytes.split_at(split);
            let mut input = first.chain(second);
            let Ok((dest, Exchange::Tunnel(mut body))) =
                receive(&mut input, None, Mode::Standard).await
            else {
                panic!("split {split}")
            };
            assert_eq!(dest, Destination::Address("[::1]:123".parse().unwrap()));
            input.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, payload);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounds_are_inclusive() {
        let mut full = [HEAD, b"X: "].concat();
        full.resize(16384 - 4, b'a');
        full.extend(b"\r\n\r\n");
        assert!(
            receive(&mut full.as_slice(), None, Mode::Standard)
                .await
                .is_ok()
        );
        full.insert(HEAD.len() + 3, b'a');
        assert!(matches!(
            receive(&mut full.as_slice(), None, Mode::Standard).await,
            Err(Error::Large)
        ));
        let fields = [HEAD, &b"X: a\r\n".repeat(63), b"\r\n"].concat();
        assert!(
            receive(&mut fields.as_slice(), None, Mode::Standard)
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reject_partial_and_ambiguous_heads() {
        for mut bad in [
            HEAD,
            b"\r\nCONNECT [::1]:123 HTTP/1.1\r\nHost: [::1]:123\r\n\r\n",
            b"CONNECT [::1]:123 HTTP/1.1\r\nHost: [::1]:124\r\n\r\n",
            b"CONNECT [::1]:123 HTTP/1.0\r\nHost: [::1]:123\r\n\r\n",
            b"CONNECT x@127.0.0.1:80 HTTP/1.1\r\nHost: x@127.0.0.1:80\r\n\r\n",
            b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost : 127.0.0.1:80\r\n\r\n",
        ] {
            assert!(matches!(
                receive(&mut bad, None, Mode::Standard).await,
                Err(Error::Bad)
            ));
        }
    }
}
