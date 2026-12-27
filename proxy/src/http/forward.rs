use super::{
    Error::{self, Bad},
    fields::{Direction, Fields},
    read_head,
};
use crate::{
    config::{Destination, Route},
    relay::{BUFFER, Idle},
};
use std::io;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

pub struct Forward {
    method: String,
    path: String,
    fields: Fields,
    early: Vec<u8>,
}

fn endpoint(value: &str) -> Option<Destination> {
    if value.ends_with(']') || !value.contains(':') {
        Destination::authority(&format!("{value}:80"))
    } else {
        Destination::authority(value)
    }
}

fn origin_form(url: &str) -> Result<(Destination, String), Error> {
    let (scheme, rest) = url.split_once("://").ok_or(Bad)?;
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(Bad);
    }
    let (host, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let target = endpoint(host).ok_or(Bad)?;
    let mut bytes = suffix.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            for _ in 0..2 {
                if !bytes.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                    return Err(Bad);
                }
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return Err(Bad);
        }
    }
    let path = if suffix.starts_with('/') {
        suffix.to_owned()
    } else {
        format!("/{suffix}")
    };
    Ok((target, path))
}

impl Forward {
    pub(super) fn parse(
        req: &httparse::Request<'_, '_>,
        early: Vec<u8>,
    ) -> Result<(Destination, Self), Error> {
        let method = req.method.ok_or(Bad)?;
        let (target, path) = origin_form(req.path.ok_or(Bad)?)?;
        let fields = Fields::parse(req.headers, Direction::Request)?;
        if req.version != Some(1)
            || fields.host.as_deref().and_then(endpoint).as_ref() != Some(&target)
            || fields.chunked
            || (method == "POST" && fields.length.is_none())
            || (method != "POST" && fields.length.unwrap_or(0) != 0)
        {
            return Err(Bad);
        }
        Ok((
            target,
            Self {
                method: method.to_owned(),
                path,
                fields,
                early,
            },
        ))
    }

    // Render only after route selection, still before opening the socket.
    pub fn head(
        &self,
        target: &Destination,
        route: Route,
        basic: Option<&crate::auth::Basic>,
    ) -> Result<Vec<u8>, Error> {
        let prefix = match route {
            Route::Direct(_) | Route::Socks5 { .. } | Route::Socks5h(..) => String::new(),
            Route::Http(_) | Route::Https(..) => format!("http://{target}"),
        };
        let mut head = format!(
            "{} {prefix}{} HTTP/1.1\r\nHost: {target}\r\n",
            self.method, self.path
        );
        if let Some(auth) = basic {
            auth.append(&mut head);
        }
        self.fields.render(head)
    }

    pub async fn run(
        self,
        client: crate::Stream,
        peer: crate::Stream,
        idle: &Idle,
    ) -> io::Result<()> {
        let tls_peer = peer.plain().is_none();
        let (cr, mut cw) = tokio::io::split(client);
        let (mut pr, mut pw) = tokio::io::split(peer);
        let mut body = BufReader::with_capacity(BUFFER, self.early.as_slice().chain(cr));
        // A final response can arrive before the origin consumes a large POST.
        // Keep the partially read head when upload finishes first.
        let result = {
            let reply = read_head(&mut pr);
            tokio::pin!(reply);
            tokio::select! {
                reply = &mut reply => reply,
                sent = stream(&mut body, &mut pw, Some(self.fields.length.unwrap_or(0)), idle) => {
                    if let Err(err) = sent {
                        let reason = match err.kind() {
                            io::ErrorKind::UnexpectedEof => Bad,
                            io::ErrorKind::TimedOut => return Err(err),
                            _ => Error::Gateway,
                        };
                        cw.write_all(reason.response().as_bytes()).await?;
                        return cw.shutdown().await;
                    }
                    reply.await
                }
            }
        };
        let Ok((head, framing, early)) = result.and_then(|(raw, early)| {
            response(&raw, self.method == "HEAD", tls_peer)
                .map(|(head, framing)| (head, framing, early))
        }) else {
            cw.write_all(Error::Gateway.response().as_bytes()).await?;
            return cw.shutdown().await;
        };
        cw.write_all(&head).await?;
        cw.flush().await?;
        let mut input = BufReader::with_capacity(BUFFER, early.as_slice().chain(pr));
        match framing {
            Body::Stream(length) => stream(&mut input, &mut cw, length, idle).await,
            Body::UntilNotify => until_notify(&mut input, &mut cw, idle).await,
            Body::Chunked => chunks(&mut input, &mut cw, idle).await,
        }?;
        cw.shutdown().await?;
        pw.shutdown().await
    }
}

enum Body {
    Stream(Option<u64>),
    Chunked,
    UntilNotify,
}

fn response(raw: &[u8], head_only: bool, tls_peer: bool) -> Result<(Vec<u8>, Body), Error> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let res = super::upstream::parse_response(raw, &mut headers)?;
    let code = res.code.ok_or(Bad)?;
    if !(200..=599).contains(&code) || code == 407 {
        return Err(Bad);
    }
    let mut fields = Fields::parse(res.headers, Direction::Response)?;
    if fields.host.is_some()
        || (code == 204 && (fields.length.is_some() || fields.chunked))
        || (code == 205 && (fields.length.unwrap_or(0) != 0 || fields.chunked))
    {
        return Err(Bad);
    }
    let framing = if head_only || matches!(code, 204 | 205 | 304) {
        Body::Stream(Some(0))
    } else if fields.chunked {
        Body::Chunked
    } else if tls_peer && fields.length.is_none() {
        fields.chunked = true;
        Body::UntilNotify
    } else {
        Body::Stream(fields.length)
    };
    let head = fields.render(format!("HTTP/1.1 {code} {}\r\n", res.reason.unwrap_or("")))?;
    Ok((head, framing))
}

// A fixed length stops exactly at the message boundary. Only an unframed
// response may use EOF. Never interpret remaining bytes as a second message.
async fn stream(
    input: &mut (impl AsyncBufRead + Unpin),
    output: &mut (impl AsyncWrite + Unpin),
    mut remaining: Option<u64>,
    idle: &Idle,
) -> io::Result<()> {
    while remaining != Some(0) {
        let bytes = input.fill_buf().await?;
        if bytes.is_empty() {
            return if remaining.is_none() {
                Ok(())
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let n = remaining.unwrap_or(u64::MAX).min(bytes.len() as u64) as usize;
        idle.send(output, &bytes[..n]).await?;
        input.consume(n);
        if let Some(left) = &mut remaining {
            *left -= n as u64;
        }
    }
    Ok(())
}

// Translate a TLS close-delimited body into chunks. Only authenticated
// EOF earns a terminating chunk, even on a plaintext client connection.
async fn until_notify(
    input: &mut (impl AsyncBufRead + Unpin),
    output: &mut (impl AsyncWrite + Unpin),
    idle: &Idle,
) -> io::Result<()> {
    loop {
        let bytes = input.fill_buf().await?;
        let n = bytes.len();
        if n == 0 {
            return output.write_all(b"0\r\n\r\n").await;
        }
        output.write_all(format!("{n:x}\r\n").as_bytes()).await?;
        idle.send(output, bytes).await?;
        output.write_all(b"\r\n").await?;
        output.flush().await?;
        input.consume(n);
    }
}

// Reframe validated chunks. A malformed or truncated stream never receives
// a final zero chunk, so closing the connection signals incomplete delivery.
async fn chunks(
    input: &mut (impl AsyncBufRead + Unpin),
    output: &mut (impl AsyncWrite + Unpin),
    idle: &Idle,
) -> io::Result<()> {
    let invalid = io::ErrorKind::InvalidData;
    let mut line = Vec::with_capacity(18);
    loop {
        line.clear();
        (&mut *input).take(18).read_until(b'\n', &mut line).await?;
        let hex = line.strip_suffix(b"\r\n").ok_or(invalid)?;
        if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid.into());
        }
        let n = u64::from_str_radix(std::str::from_utf8(hex).map_err(|_| invalid)?, 16)
            .map_err(|_| invalid)?;
        if n > 0 {
            output.write_all(format!("{n:x}\r\n").as_bytes()).await?;
            stream(input, output, Some(n), idle).await?;
        }
        let mut end = [0; 2];
        input.read_exact(&mut end).await?;
        if end != *b"\r\n" {
            return Err(invalid.into());
        }
        if n == 0 {
            return output.write_all(b"0\r\n\r\n").await;
        }
        output.write_all(b"\r\n").await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn every_forward_head_split_preserves_framing_and_tail() {
        let request =
            b"POST http://[::1]:80/a?q HTTP/1.1\r\nHost: [::1]\r\nContent-Length: 4\r\n\r\n";
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
        let body = b"\x00\xff\r\n";
        for head in [request.as_slice(), reply.as_slice(), crate::http::OK] {
            let wire = [head, body].concat();
            for split in 0..=wire.len() {
                let (first, second) = wire.split_at(split);
                let mut input = first.chain(second);
                let Ok((raw, mut early)) = read_head(&mut input).await else {
                    panic!("head split {split}")
                };
                assert_eq!(raw, head);
                if head == request {
                    let Ok((dest, crate::Exchange::Forward(parsed))) =
                        crate::http::parse(&raw, early, None)
                    else {
                        panic!("request split {split}")
                    };
                    assert_eq!(dest, Destination::authority("[::1]:80").unwrap());
                    assert_eq!(parsed.fields.length, Some(4));
                    early = parsed.early;
                } else if head == reply {
                    let Ok((rendered, Body::Stream(Some(4)))) = response(&raw, false, false) else {
                        panic!("response split {split}")
                    };
                    assert_eq!(rendered, reply);
                }
                input.read_to_end(&mut early).await.unwrap();
                assert_eq!(early, body);
            }
        }
    }

    #[test]
    fn numeric_port_and_path_boundaries() {
        for (url, addr, path) in [
            ("http://127.0.0.1", "127.0.0.1:80", "/"),
            ("HTTP://[::1]?x=2", "[::1]:80", "/?x=2"),
            ("http://127.0.0.1:1/", "127.0.0.1:1", "/"),
            ("http://[::1]:65535/a%2Fb?q=x", "[::1]:65535", "/a%2Fb?q=x"),
        ] {
            assert_eq!(
                origin_form(url).ok(),
                Some((Destination::Address(addr.parse().unwrap()), path.to_owned()))
            );
        }
        for host in [
            "[::1]:",
            "[::1]:65536",
            "127.0.0.1:-1",
            "127.0.0.1:00080",
            "0x7f000001",
            "::1",
            "[::1%1]",
            "127.0.0.1:1:2",
            "127.0.0.1: 80",
        ] {
            assert!(endpoint(host).is_none(), "{host}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn chunk_boundaries_and_binary_data() {
        let wire = b"03\r\n\x00\r\n\r\n0\r\n\r\n";
        for split in 0..=wire.len() {
            let (start, end) = wire.split_at(split);
            let mut input = start.chain(end);
            let mut output = Vec::new();
            chunks(&mut input, &mut output, &Idle::new()).await.unwrap();
            assert_eq!(output, b"3\r\n\x00\r\n\r\n0\r\n\r\n");
        }
    }
}
