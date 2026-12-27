// Only forward end-to-end fields. Framing and Host are always regenerated.
use super::Error::{self, Bad};
use std::collections::HashSet;

#[derive(Default)]
pub(super) struct Fields {
    pub host: Option<String>,
    pub length: Option<u64>,
    pub chunked: bool,
    end_to_end: String,
}

fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

pub(super) enum Direction {
    Request,
    Response,
    Tunnel,
}

impl Fields {
    pub fn parse(headers: &[httparse::Header<'_>], direction: Direction) -> Result<Self, Error> {
        let mut fields = Fields::default();
        let mut removed = HashSet::new();
        for h in headers {
            let value = std::str::from_utf8(h.value).map_err(|_| Bad)?;
            match h.name.to_ascii_lowercase().as_str() {
                "connection" | "proxy-connection" => {
                    for part in value.split(',') {
                        let name = part.trim().to_ascii_lowercase();
                        if name.is_empty()
                            || !name.bytes().all(token)
                            || matches!(
                                name.as_str(),
                                "host"
                                    | "content-length"
                                    | "transfer-encoding"
                                    | "upgrade"
                                    | "trailer"
                                    | "authorization"
                                    | "expect"
                            )
                        {
                            return Err(Bad);
                        }
                        removed.insert(name);
                    }
                }
                // RFC 9110 §9.3.6. A successful CONNECT has no HTTP message body.
                "content-length" | "transfer-encoding"
                    if matches!(direction, Direction::Tunnel) => {}
                "host" if fields.host.is_none() => fields.host = Some(value.to_owned()),
                "content-length"
                    if fields.length.is_none() && value.bytes().all(|c| c.is_ascii_digit()) =>
                {
                    fields.length = Some(value.parse().map_err(|_| Bad)?);
                }
                "transfer-encoding" if !fields.chunked && value.eq_ignore_ascii_case("chunked") => {
                    fields.chunked = true;
                }
                "host" | "content-length" | "transfer-encoding" | "expect" | "upgrade"
                | "trailer" => return Err(Bad),
                _ => (),
            }
        }
        if fields.chunked && fields.length.is_some() {
            return Err(Bad);
        }

        for h in headers {
            let name = h.name.to_ascii_lowercase();
            if (matches!(direction, Direction::Response) && name == "authorization")
                || removed.contains(&name)
                || matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "keep-alive"
                        | "proxy-connection"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "proxy-authentication-info"
                        | "te"
                )
            {
                continue;
            }
            fields.end_to_end.push_str(h.name);
            fields.end_to_end.push_str(": ");
            fields
                .end_to_end
                .push_str(std::str::from_utf8(h.value).map_err(|_| Bad)?);
            fields.end_to_end.push_str("\r\n");
        }
        Ok(fields)
    }

    pub fn render(&self, mut prefix: String) -> Result<Vec<u8>, Error> {
        prefix.push_str(&self.end_to_end);
        if let Some(n) = self.length {
            prefix.push_str(&format!("Content-Length: {n}\r\n"));
        }
        if self.chunked {
            prefix.push_str("Transfer-Encoding: chunked\r\n");
        }
        prefix.push_str("Connection: close\r\n\r\n");
        // Status/request line and the empty terminator are not fields.
        if prefix.len() > 16 * 1024 || prefix.lines().count() > 66 {
            return Err(Error::Large);
        }
        Ok(prefix.into_bytes())
    }
}
