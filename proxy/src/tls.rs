//! TLS terminates at the configured proxy hop. The destination stays opaque.
use crate::config::Destination;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::Resumption,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{NoServerSessionStorage, ParsedCertificate},
    sign::{CertifiedKey, SingleCertAndKey},
    version::TLS13,
};
use std::{io, net::IpAddr, path::Path, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HTTP: &[u8] = b"http/1.1";
type Certificate = CertificateDer<'static>;

fn certificate(base: &Path, name: &str) -> Option<Certificate> {
    let cert = Certificate::from(crate::config::material(base, name, false, 65536)?);
    ParsedCertificate::try_from(&cert).ok()?;
    Some(cert)
}

fn certificates(base: &Path, names: &[&str]) -> Option<Vec<Certificate>> {
    if !(1..=8).contains(&names.len()) {
        return None;
    }
    let mut certs = Vec::new();
    for name in names {
        let cert = certificate(base, name)?;
        if certs.contains(&cert) {
            return None;
        }
        certs.push(cert);
    }
    Some(certs)
}

pub fn listener(base: &Path, args: &[&str]) -> Option<TlsAcceptor> {
    let (key, chain) = args.split_first()?;
    let chain = certificates(base, chain)?;
    if chain.iter().map(|cert| cert.len() + 5).sum::<usize>() > 65536 {
        return None;
    }
    let key = PrivateKeyDer::try_from(crate::config::material(base, key, true, 65536)?).ok()?;
    if !matches!(key, PrivateKeyDer::Pkcs8(_)) {
        return None;
    }
    let provider = aws_lc_rs::default_provider();
    let identity = CertifiedKey::from_der(chain, key, &provider).ok()?;
    identity.keys_match().ok()?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .ok()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(identity)));
    config.alpn_protocols = vec![HTTP.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Some(TlsAcceptor::from(Arc::new(config)))
}

pub async fn accept(acceptor: &TlsAcceptor, socket: TcpStream) -> Option<crate::Stream> {
    let stream = acceptor
        .accept_with(socket, |conn| {
            conn.set_buffer_limit(Some(crate::relay::BUFFER))
        })
        .await
        .ok()?;
    // Some HTTP/1.1 proxy clients (including curl) omit ALPN. rustls
    // rejects disjoint offers. Without an offer the HTTP/1.1 parser is
    // still mandatory and no other protocol is available.
    if stream
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|p| p != HTTP)
    {
        return None;
    }
    Some(Box::new(stream))
}

pub struct Upstream {
    connector: TlsConnector,
    expected: ServerName<'static>,
    pin: Option<Certificate>,
}

impl Upstream {
    pub fn load(base: &Path, args: &[&str]) -> Option<Self> {
        let [san, pin, roots @ ..] = args else {
            return None;
        };
        let expected = if let Ok(ip) = san.parse::<IpAddr>() {
            ServerName::from(ip)
        } else {
            let host = Destination::dns_name(san)?;
            ServerName::try_from(host).ok()?
        };
        let pin = match *pin {
            "-" => None,
            file => Some(certificate(base, file.strip_prefix("pin=")?)?),
        };
        let mut trust = RootCertStore::empty();
        for root in certificates(base, roots)? {
            trust.add(root).ok()?;
        }
        let provider = aws_lc_rs::default_provider();
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .ok()?
            .with_root_certificates(trust)
            .with_no_client_auth();
        config.alpn_protocols = vec![HTTP.to_vec()];
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        Some(Self {
            connector: TlsConnector::from(Arc::new(config)),
            expected,
            pin,
        })
    }

    pub async fn connect(&self, socket: TcpStream) -> io::Result<crate::Stream> {
        // rustls validates the chain, SAN, purpose, signatures and time first.
        let stream = self
            .connector
            .connect_with(self.expected.clone(), socket, |conn| {
                conn.set_buffer_limit(Some(crate::relay::BUFFER))
            })
            .await?;
        let session = stream.get_ref().1;
        if session.alpn_protocol() != Some(HTTP)
            || self.pin.as_ref().is_some_and(|pin| {
                session.peer_certificates().and_then(|chain| chain.first()) != Some(pin)
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Box::new(stream))
    }
}
