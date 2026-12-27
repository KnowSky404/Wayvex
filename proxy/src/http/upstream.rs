use super::{
    Error,
    fields::{Direction, Fields},
    read_head,
};
use crate::config::Destination;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(super) fn parse_response<'a, 'b>(
    raw: &'b [u8],
    headers: &'a mut [httparse::Header<'b>],
) -> Result<httparse::Response<'a, 'b>, Error> {
    let mut response = httparse::Response::new(headers);
    if response.parse(raw).map_err(|_| Error::Gateway)? != httparse::Status::Complete(raw.len())
        || response.version != Some(1)
        || raw.get(12) != Some(&b' ')
    {
        return Err(Error::Gateway);
    }
    Ok(response)
}

// Send only the approved authority. Never replay a client head or early payload.
pub async fn connect(
    peer: &mut (impl AsyncRead + AsyncWrite + Unpin),
    target: &Destination,
    basic: Option<&crate::auth::Basic>,
) -> Result<Vec<u8>, Error> {
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = basic {
        auth.append(&mut request);
    }
    request.push_str("\r\n");
    peer.write_all(request.as_bytes())
        .await
        .map_err(|_| Error::Gateway)?;
    peer.flush().await.map_err(|_| Error::Gateway)?;
    let (raw, early) = read_head(peer).await.map_err(|_| Error::Gateway)?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let response = parse_response(&raw, &mut headers)?;
    if !matches!(response.code, Some(200..=299))
        || Fields::parse(response.headers, Direction::Tunnel)?
            .host
            .is_some()
    {
        return Err(Error::Gateway);
    }
    Ok(early)
}
