mod config;
mod http;
#[path = "../../src/main.rs"]
mod offline;
mod relay;
mod socks;

use config::{Config, Destination, Listener, Protocol, Route};
use std::{env, io, path::Path, process::ExitCode, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

const MAX_SESSIONS: usize = 32;
const SETUP: Duration = Duration::from_secs(5);
const GRACE: Duration = Duration::from_secs(2);

enum Exchange {
    Tunnel(Vec<u8>),
    Forward(http::Forward),
}

async fn select_protocol(client: &TcpStream, listener: Listener) -> Option<Protocol> {
    match listener {
        Listener::Fixed(protocol) => Some(protocol),
        Listener::Mixed => {
            let mut first = [0];
            if client.peek(&mut first).await.ok()? != 1 {
                return None;
            }
            match first[0] {
                5 => Some(Protocol::Socks),
                b'A'..=b'Z' => Some(Protocol::Http),
                _ => None,
            }
        }
    }
}

async fn establish(
    client: &mut TcpStream,
    config: &Config,
    protocol: Protocol,
    until: Instant,
) -> Result<(TcpStream, Exchange, Vec<u8>), Vec<u8>> {
    let (requested, exchange) = match protocol {
        Protocol::Http => http::receive(client)
            .await
            .map_err(|e| e.response().into_bytes())?,
        Protocol::Socks => (socks::receive(client).await?, Exchange::Tunnel(Vec::new())),
    };
    let Some(&route) = config.routes.get(&requested).filter(|route| {
        // Direct HTTP retains its numeric-only authority contract.
        !matches!(
            (protocol, &requested, route),
            (Protocol::Http, Destination::Name(..), Route::Direct(_))
        )
    }) else {
        return Err(match protocol {
            Protocol::Http => http::Error::Forbidden.response().into_bytes(),
            Protocol::Socks => socks::failure(2),
        });
    };
    let forward_head = match &exchange {
        Exchange::Forward(request) => Some(
            request
                .head(&requested, route)
                .map_err(|e| e.response().into_bytes())?,
        ),
        Exchange::Tunnel(_) => None,
    };
    if Instant::now() >= until {
        return Err(Vec::new());
    }
    let mut peer = TcpStream::connect(route.endpoint())
        .await
        .map_err(|err| match protocol {
            Protocol::Http => http::Error::Gateway.response().into_bytes(),
            Protocol::Socks => socks::failure(match err.kind() {
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::HostUnreachable => 4,
                _ => 1,
            }),
        })?;
    let gateway = || match protocol {
        Protocol::Http => http::Error::Gateway.response().into_bytes(),
        Protocol::Socks => socks::failure(1),
    };
    let mut peer_early = Vec::new();
    match route {
        Route::Socks5 { target, .. } => {
            socks::connect(&mut peer, &Destination::Address(target))
                .await
                .map_err(|_| gateway())?;
        }
        Route::Socks5h(_) => {
            socks::connect(&mut peer, &requested)
                .await
                .map_err(|_| gateway())?;
        }
        Route::Http(_) if forward_head.is_none() => {
            peer_early = http::connect(&mut peer, &requested)
                .await
                .map_err(|_| gateway())?;
        }
        Route::Direct(_) | Route::Http(_) => (),
    }
    if let Some(head) = forward_head {
        peer.write_all(&head).await.map_err(|_| gateway())?;
    }
    Ok((peer, exchange, peer_early))
}

async fn session(
    mut client: TcpStream,
    config: Arc<Config>,
    mut stop: watch::Receiver<()>,
    until: Instant,
) {
    // One absolute setup deadline covers classification, negotiation, dial and reply.
    let protocol = tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => return,
        selected = select_protocol(&client, config.listener) => match selected {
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
        if protocol == Protocol::Http {
            let _ = client.try_write(http::Error::Timeout.response().as_bytes());
        }
        return;
    }
    let socks_reply;
    let reply: &[u8] = match &result {
        Ok((_, Exchange::Forward(_), _)) => &[],
        Ok((peer, Exchange::Tunnel(_), _)) => match protocol {
            Protocol::Http => http::OK,
            Protocol::Socks => {
                let Ok(bound) = peer.local_addr() else {
                    return;
                };
                socks_reply = socks::connected(bound);
                &socks_reply
            }
        },
        Err(bytes) => bytes,
    };
    // Once a reply starts, never append another status on timeout.
    tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => return,
        sent = client.write_all(reply) => if sent.is_err() { return; },
    }
    let Ok((peer, exchange, peer_early)) = result else {
        return;
    };
    let idle = relay::Idle::new();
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

async fn serve(config: Config) -> io::Result<()> {
    let stop = shutdown_signal()?;
    tokio::pin!(stop);
    let listener = TcpListener::bind(config.listen).await?;
    let config = Arc::new(config);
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
            accepted = listener.accept() => {
                let Ok((client, _)) = accepted else { failed = true; break; };
                if sessions.len() < MAX_SESSIONS {
                    sessions.spawn(session(client, config.clone(), pending.clone(), Instant::now() + SETUP));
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
    if args.next().as_deref() != Some("serve".as_ref()) {
        return offline::main();
    }
    let (Some(file), None) = (args.next(), args.next()) else {
        eprintln!("Usage: wayvex serve FILE");
        return ExitCode::from(2);
    };
    let Some(config) = Config::load(Path::new(&file)) else {
        eprintln!("invalid proxy configuration");
        return ExitCode::from(3);
    };
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|rt| rt.block_on(serve(config)))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("proxy unavailable");
            ExitCode::FAILURE
        }
    }
}
