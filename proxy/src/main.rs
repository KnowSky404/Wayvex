mod config;
mod http;
#[path = "../../src/main.rs"]
mod offline;
mod relay;

use config::Config;
use http::Exchange;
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

async fn establish(
    client: &mut TcpStream,
    config: &Config,
    until: Instant,
) -> Result<(TcpStream, http::Exchange), http::Error> {
    let (target, exchange) = http::receive(client).await?;
    if !config.direct.contains(&target) {
        return Err(http::Error::Forbidden);
    }
    if Instant::now() >= until {
        return Err(http::Error::Timeout);
    }
    let peer = TcpStream::connect(target)
        .await
        .map_err(|_| http::Error::Gateway)?;
    Ok((peer, exchange))
}

async fn session(
    mut client: TcpStream,
    config: Arc<Config>,
    mut stop: watch::Receiver<()>,
    until: Instant,
) {
    let result = tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => Err(http::Error::Timeout),
        result = establish(&mut client, &config, until) => result,
    };
    if Instant::now() >= until {
        let _ = client.try_write(http::Error::Timeout.response().as_bytes());
        return;
    }
    let error;
    let reply = match &result {
        Ok((_, Exchange::Tunnel(_))) => http::OK,
        Ok((_, Exchange::Forward(_))) => &[],
        Err(reason) => {
            error = reason.response();
            error.as_bytes()
        }
    };
    // Once a reply starts, never append a second status on timeout.
    tokio::select! {
        biased;
        _ = stop.changed() => return,
        _ = sleep_until(until) => return,
        sent = client.write_all(reply) => if sent.is_err() { return; },
    }
    let Ok((peer, exchange)) = result else {
        return;
    };
    let idle = relay::Idle::new();
    let transfer = async {
        match exchange {
            Exchange::Tunnel(early) => relay::tunnel(client, peer, early, &idle).await,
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
