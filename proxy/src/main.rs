mod auth;
mod config;
mod control;
mod dns;
mod http;
#[cfg(test)]
mod lifecycle;
#[path = "../../src/main.rs"]
mod offline;
mod relay;
mod socks;
mod stats;
mod tls;

use config::{Config, Destination, Listener, Route};
use std::{env, io, path::Path, process::ExitCode, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

const MAX_SESSIONS: usize = 32;
const SETUP: Duration = Duration::from_secs(5);
const GRACE: Duration = Duration::from_secs(2);

// Type erasure happens once per hop, after handshake and before protocol I/O.
trait Transport: AsyncRead + AsyncWrite + Send + Unpin {
    fn plain(&self) -> Option<&TcpStream> {
        None
    }
}
impl Transport for TcpStream {
    fn plain(&self) -> Option<&TcpStream> {
        Some(self)
    }
}
impl Transport for tokio_rustls::client::TlsStream<TcpStream> {}
impl Transport for tokio_rustls::server::TlsStream<TcpStream> {}
type Stream = Box<dyn Transport>;

struct Established {
    peer: Stream,
    bound: std::net::SocketAddr,
    exchange: Exchange,
    peer_early: Vec<u8>,
}

enum Exchange {
    Tunnel(Vec<u8>),
    Forward(http::Forward),
}

#[derive(Clone, Copy)]
enum Protocol<'a> {
    Http(Option<&'a auth::Basic>),
    Socks(Option<&'a auth::Password>),
}

async fn accept(client: TcpStream, listener: &Listener) -> Option<(Stream, Protocol<'_>)> {
    let protocol = match listener {
        Listener::Https(acceptor, auth) => {
            return Some((
                tls::accept(acceptor, client).await?,
                Protocol::Http(auth.as_ref()),
            ));
        }
        Listener::Http => Protocol::Http(None),
        Listener::Socks(auth) => Protocol::Socks(auth.as_ref()),
        Listener::Mixed => {
            let mut first = [0];
            if client.peek(&mut first).await.ok()? != 1 {
                return None;
            }
            match first[0] {
                5 => Protocol::Socks(None),
                b'A'..=b'Z' => Protocol::Http(None),
                _ => return None,
            }
        }
    };
    Some((Box::new(client), protocol))
}

async fn establish(
    client: &mut Stream,
    config: &Config,
    protocol: Protocol<'_>,
    until: Instant,
) -> Result<Established, Vec<u8>> {
    let (requested, exchange) = match protocol {
        Protocol::Http(auth) => http::receive(client, auth, config.http_mode())
            .await
            .map_err(|e| e.response().into_bytes())?,
        Protocol::Socks(auth) => (
            socks::receive(client, auth).await?,
            Exchange::Tunnel(Vec::new()),
        ),
    };
    let denied = || match protocol {
        Protocol::Http(_) => http::Error::Forbidden.response().into_bytes(),
        Protocol::Socks(_) => socks::failure(2),
    };
    let Some(plan) = config
        .routes
        .get(&requested)
        .filter(|plan| plan.permits(&requested, matches!(protocol, Protocol::Http(_))))
    else {
        return Err(denied());
    };
    // Check the immutable pilot grant before consulting even a warm DNS cache.
    #[cfg(feature = "network-pilot")]
    if let Some(grant) = &config.pilot
        && (!matches!(protocol, Protocol::Http(Some(_)) | Protocol::Socks(Some(_)))
            || !matches!(exchange, Exchange::Tunnel(_))
            || !grant.permits(&requested, plan))
    {
        return Err(denied());
    }
    let gateway = || match protocol {
        Protocol::Http(_) => http::Error::Gateway.response().into_bytes(),
        Protocol::Socks(_) => socks::failure(1),
    };
    // A resolving plan has no fixed route. Bind its transport to the grant
    // before DNS and require the very same result before opening a socket.
    let transport = plan.fixed();
    #[cfg(feature = "network-pilot")]
    let transport = config.pilot.as_ref().map(|g| g.expected()).or(transport);
    let https = match transport {
        Some(Route::Https(_, index)) => Some(config.profiles.https.get(index).ok_or_else(gateway)?),
        _ => None,
    };
    let basic = https.and_then(|(_, auth)| auth.as_ref());
    if config.is_pilot() && https.is_some() && basic.is_none() {
        return Err(gateway());
    }
    let password = |index: Option<usize>| {
        index
            .map(|i| config.profiles.passwords.get(i).ok_or_else(gateway))
            .transpose()
    };
    let forward_head = match &exchange {
        Exchange::Forward(request) => Some(
            request
                .head(&requested, plan.fixed(), basic)
                .map_err(|e| e.response().into_bytes())?,
        ),
        Exchange::Tunnel(_) => None,
    };
    // Verify framing, authentication, authorization and rendered head size
    // before touching even a hot cache entry.
    let route = plan.select(until).await.map_err(|error| {
        let (status, rep) = match error {
            dns::Error::Denied => (http::Error::Forbidden, 2),
            dns::Error::NxDomain | dns::Error::NoData => (http::Error::Gateway, 4),
            dns::Error::Timeout => (http::Error::Timeout, 4),
            _ => return gateway(),
        };
        match protocol {
            Protocol::Http(_) => status.response().into_bytes(),
            Protocol::Socks(_) => socks::failure(rep),
        }
    })?;
    if Instant::now() >= until {
        return Err(Vec::new());
    }
    #[cfg(feature = "network-pilot")]
    if let Some(grant) = &config.pilot
        && route != grant.expected()
    {
        return Err(gateway());
    }
    let socket = TcpStream::connect(route.endpoint())
        .await
        .map_err(|err| match protocol {
            Protocol::Http(_) => http::Error::Gateway.response().into_bytes(),
            Protocol::Socks(_) => socks::failure(match err.kind() {
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::HostUnreachable => 4,
                _ => 1,
            }),
        })?;
    if config.is_pilot() && socket.peer_addr().ok() != Some(route.endpoint()) {
        return Err(gateway());
    }
    let bound = socket.local_addr().map_err(|_| gateway())?;
    let mut peer: Stream = match https {
        Some((tls, _)) => tls.connect(socket).await.map_err(|_| gateway())?,
        None => Box::new(socket),
    };
    // Certificate verification can finish in the same poll as the deadline.
    // Check again before disclosing a target to the upstream.
    if Instant::now() >= until {
        return Err(Vec::new());
    }
    let mut peer_early = Vec::new();
    match route {
        Route::Socks5 { target, auth, .. } => {
            socks::connect(&mut peer, &Destination::Address(target), password(auth)?)
                .await
                .map_err(|_| gateway())?;
        }
        Route::Socks5h(_, auth) => {
            socks::connect(&mut peer, &requested, password(auth)?)
                .await
                .map_err(|_| gateway())?;
        }
        Route::Http(_) | Route::Https(..) if forward_head.is_none() => {
            // Never turn a locally verified IP into delegated DNS.
            #[cfg(feature = "network-pilot")]
            let requested = match &config.pilot {
                Some(grant) => grant.tunnel_target(requested).ok_or_else(gateway)?,
                None => requested,
            };
            peer_early = http::connect(&mut peer, &requested, basic)
                .await
                .map_err(|_| gateway())?;
        }
        Route::Direct(_) | Route::Http(_) | Route::Https(..) => (),
    }
    if let Some(head) = forward_head {
        peer.write_all(&head).await.map_err(|_| gateway())?;
        peer.flush().await.map_err(|_| gateway())?;
    }
    Ok(Established {
        peer,
        bound,
        exchange,
        peer_early,
    })
}

async fn session(
    client: TcpStream,
    config: Arc<Config>,
    mut stop: watch::Receiver<()>,
    mut counts: stats::Session,
    start: Instant,
) {
    let until = start + SETUP;
    // One absolute setup deadline covers classification, negotiation, dial and reply.
    let (mut client, protocol) = tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => return,
        selected = accept(client, &config.listener) => match selected {
            Some(protocol) => protocol,
            None => return,
        },
    };
    let result = tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => Err(Vec::new()),
        result = establish(&mut client, &config, protocol, until) => result,
    };
    if Instant::now() >= until {
        if matches!(protocol, Protocol::Http(_)) {
            // Best effort only. Never extend the setup deadline for a slow reader.
            tokio::select! {
                biased;
                _ = async {
                    client.write_all(http::Error::Timeout.response().as_bytes()).await?;
                    client.shutdown().await
                } => (),
                _ = std::future::ready(()) => (),
            }
        }
        return;
    }
    let socks_reply;
    let reply: &[u8] = match &result {
        Ok(Established {
            exchange: Exchange::Forward(_),
            ..
        }) => &[],
        Ok(Established {
            bound,
            exchange: Exchange::Tunnel(_),
            ..
        }) => match protocol {
            Protocol::Http(_) => http::OK,
            Protocol::Socks(_) => {
                socks_reply = socks::connected(*bound);
                &socks_reply
            }
        },
        Err(bytes) => bytes,
    };
    // Once a reply starts, never append another status on timeout.
    let failed = result.is_err();
    tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => return,
        sent = async {
            client.write_all(reply).await?;
            if failed { client.shutdown().await } else { client.flush().await }
        } => if sent.is_err() { return; },
    }
    let Ok(Established {
        peer,
        exchange,
        peer_early,
        ..
    }) = result
    else {
        return;
    };
    counts.activate();
    let idle = counts.idle();
    let idle = if config.is_pilot() {
        idle.with_limit(start + Duration::from_secs(300))
    } else {
        idle
    };
    let transfer = async {
        match exchange {
            Exchange::Tunnel(early) => relay::tunnel(client, peer, early, peer_early, &idle).await,
            Exchange::Forward(request) => request.run(client, peer, &idle).await,
        }
    };
    tokio::select! {
        biased;
        _ = idle.expired() => (),
        _ = transfer => (),
    }
}

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => (),
            _ = terminate.recv() => (),
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> io::Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

async fn serve(config: Config, path: &Path) -> io::Result<()> {
    let stop = shutdown_signal()?;
    let listener = TcpListener::bind(config.listen).await?;
    run(listener, config, stop, Some(control::Control::new(path)?)).await
}

#[cfg(test)]
async fn serve_on(
    listener: TcpListener,
    config: Config,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    run(listener, config, stop, None).await
}

async fn run(
    listener: TcpListener,
    config: Config,
    stop: impl Future<Output = ()>,
    mut control: Option<control::Control>,
) -> io::Result<()> {
    tokio::pin!(stop);
    let mut generation = 1u64;
    let stats = Arc::new(stats::Stats::default());
    // Mode is immutable across reloads. Setup consumes a slot too.
    let limit = if config.is_pilot() { 8 } else { MAX_SESSIONS };
    let mut config = Arc::new(config);
    let (cancel, pending) = watch::channel(());
    let mut sessions = JoinSet::new();
    let mut failed = false;
    eprintln!("proxy ready");
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if result.is_err() { failed = true; break; }
            }
            event = async { control.as_mut().unwrap().next(&config).await }, if control.is_some() => {
                match event {
                    control::Event::Stats => eprintln!("{}", stats.line(generation)),
                    control::Event::Replacement(candidate) => {
                        let (Some(new), Some(next)) = (candidate, generation.checked_add(1)) else {
                            eprintln!("proxy reload rejected generation={generation}");
                            continue;
                        };
                        // No accepts across the barrier. Cancel even established
                        // tunnels, then join before dropping the old DNS cache.
                        sessions.abort_all();
                        while let Some(result) = sessions.join_next().await {
                            if let Err(error) = result {
                                failed |= !error.is_cancelled();
                            }
                        }
                        if failed { break; }
                        config = Arc::new(new);
                        generation = next;
                        eprintln!("proxy reloaded generation={generation}");
                    }
                }
            }
            accepted = listener.accept() => {
                let Ok((client, remote)) = accepted else { failed = true; break; };
                if remote.ip().is_loopback() && sessions.len() < limit {
                    sessions.spawn(session(client, config.clone(), pending.clone(), stats.admit(), Instant::now()));
                } else if remote.ip().is_loopback() {
                    stats.overflow();
                }
            }
        }
    }
    drop(listener);
    drop(cancel);
    let drain = async {
        while let Some(result) = sessions.join_next().await {
            failed |= result.is_err();
        }
    };
    if timeout(GRACE, drain).await.is_err() {
        sessions.shutdown().await;
    }
    if failed {
        Err(io::Error::other("proxy stopped"))
    } else {
        Ok(())
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    #[cfg(feature = "network-pilot")]
    if let Some(command @ ("pilot-check" | "pilot-inspect" | "pilot-serve")) =
        command.as_ref().and_then(|arg| arg.to_str())
    {
        let (Some(file), None) = (args.next(), args.next()) else {
            eprintln!("Usage: wayvex {command} FILE");
            return ExitCode::from(2);
        };
        let Some(config) = Config::load_pilot(Path::new(&file)) else {
            eprintln!("invalid pilot configuration");
            return ExitCode::from(3);
        };
        if command == "pilot-serve" {
            return start(config, Path::new(&file));
        }
        if command == "pilot-inspect" {
            println!("{}", config.pilot_report());
        } else {
            println!("valid pilot configuration");
        }
        return ExitCode::SUCCESS;
    }
    let Some(command @ ("serve" | "check" | "inspect")) =
        command.as_ref().and_then(|arg| arg.to_str())
    else {
        return offline::main();
    };
    let (Some(file), None) = (args.next(), args.next()) else {
        eprintln!("Usage: wayvex {command} FILE");
        return ExitCode::from(2);
    };
    if command == "inspect" {
        return match Config::inspect(Path::new(&file)) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(category) => {
                eprintln!("invalid proxy configuration: {category}");
                ExitCode::from(3)
            }
        };
    }
    let Some(config) = Config::load(Path::new(&file)) else {
        eprintln!("invalid proxy configuration");
        return ExitCode::from(3);
    };
    if command == "check" {
        println!("valid proxy configuration");
        return ExitCode::SUCCESS;
    }
    start(config, Path::new(&file))
}

fn start(config: Config, file: &Path) -> ExitCode {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|rt| rt.block_on(serve(config, file)))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("proxy unavailable");
            ExitCode::FAILURE
        }
    }
}
