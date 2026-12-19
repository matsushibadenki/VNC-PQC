mod platform;

use anyhow::{Context, Result, ensure};
use platform::{Capture, Controls};
use std::{
    io::{self, BufRead, IsTerminal},
    net::SocketAddr,
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use vnc_core::{
    frame::Encoder,
    identity,
    protocol::{self, Input, Mode, read_packet, write_packet},
    session,
};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command] if command == "permissions" => platform::permissions(),
        [directory, paired] => {
            serve(
                directory.as_ref(),
                paired.as_ref(),
                "127.0.0.1:8561".parse()?,
                false,
            )
            .await
        }
        [directory, paired, address] => {
            serve(directory.as_ref(), paired.as_ref(), address.parse()?, false).await
        }
        [directory, paired, address, flag] if flag == "--synthetic" => {
            serve(directory.as_ref(), paired.as_ref(), address.parse()?, true).await
        }
        _ => anyhow::bail!(
            "Usage: vnc-host IDENTITY_DIR VIEWER_PUBLIC_KEY [BIND_ADDRESS] [--synthetic]\n       vnc-host permissions"
        ),
    }
}

async fn serve(
    directory: &Path,
    paired: &Path,
    address: SocketAddr,
    synthetic: bool,
) -> Result<()> {
    ensure!(
        synthetic || io::stdin().is_terminal(),
        "a foreground terminal is required for live sharing"
    );
    ensure!(
        !synthetic || address.ip().is_loopback(),
        "synthetic mode is loopback-only"
    );
    let capture = Capture::from_flag(synthetic)?;
    let listener = TcpListener::bind(address).await?;
    let tls = session::server_config(directory)?;
    let signer = identity::load_signer(directory)?;
    let viewer = identity::load_public(paired)?;
    let key_id = pqc_kit::signer_key_id(&viewer)?;
    let label: String = key_id.iter().map(|byte| format!("{byte:02x}")).collect();
    let (send, mut console) = mpsc::channel(8);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            if send.blocking_send(line).is_err() {
                break;
            }
        }
    });

    println!(
        "Listening on {}. Paired viewer {label}.",
        listener.local_addr()?
    );
    if synthetic {
        println!("Synthetic capture. Remote input has no effect on this machine.");
    }
    println!("Use Ctrl+C to quit.");
    let process = async {
        let mut request = 0u64;
        loop {
            let (socket, peer) = tokio::select! {
                connection = listener.accept() => connection?,
                line = console.recv() => {
                    if line.is_none() { return Ok(()); }
                    continue;
                }
            };
            socket.set_nodelay(true)?;
            let (mut stream, mode) = match time::timeout(
                session::HANDSHAKE_TIMEOUT,
                session::accept(socket, tls.clone(), &signer, &viewer),
            )
            .await
            {
                Ok(Ok(authorized)) => authorized,
                _ => {
                    eprintln!("Rejected an unauthenticated connection from {peer}.");
                    continue;
                }
            };

            request += 1;
            println!(
                "Viewer {peer} requests {mode:?}. Type 'allow {request}' or 'deny {request}' within 30 seconds."
            );
            let approved = time::timeout(
                Duration::from_secs(30),
                approval(&mut stream, &mut console, request),
            )
            .await;
            let allowed = matches!(approved, Ok(Ok(true)));
            let controls = if allowed && mode == Mode::Control {
                match capture.input() {
                    Ok(controls) => Some(controls),
                    Err(error) => {
                        eprintln!("{error:#}");
                        let _ = time::timeout(
                            Duration::from_secs(2),
                            write_packet(&mut stream, &[protocol::DENIED]),
                        )
                        .await;
                        continue;
                    }
                }
            } else {
                None
            };
            if !allowed {
                let _ = time::timeout(
                    Duration::from_secs(2),
                    write_packet(&mut stream, &[protocol::DENIED]),
                )
                .await;
                println!("Sharing request ended.");
                continue;
            }
            println!("Sharing with {peer} ({mode:?}). Type 'stop' and press Enter to disconnect.");
            if let Err(error) = active(stream, mode, controls, capture, &mut console).await {
                eprintln!("Session ended: {error:#}");
            }
            println!("Sharing stopped.");
        }
    };
    tokio::select! {
        result = process => result,
        interrupt = tokio::signal::ctrl_c() => interrupt.context("install interrupt handler"),
    }
}

async fn approval(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    console: &mut mpsc::Receiver<String>,
    request: u64,
) -> Result<bool> {
    let allow = format!("allow {request}");
    let deny = format!("deny {request}");
    tokio::select! {
        _ = read_packet(stream, 1) => Ok(false),
        allowed = async {
            while let Some(line) = console.recv().await {
                match line.trim() {
                    text if text == allow => return true,
                    text if text == deny || text == "stop" => return false,
                    _ => {}
                }
            }
            false
        } => Ok(allowed)
    }
}

async fn active(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    mode: Mode,
    controls: Option<Controls>,
    capture: Capture,
    console: &mut mpsc::Receiver<String>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    tokio::select! {
        result = incoming(reader, controls) => result,
        result = outgoing(&mut writer, mode, capture) => result,
        _ = async { while console.recv().await.is_some_and(|line| line.trim() != "stop") {} } => Ok(()),
        _ = time::sleep(Duration::from_secs(3600)) => Ok(()),
    }?;
    // A cancelled frame write can leave a partial packet. Close the stream immediately.
    let _ = time::timeout(Duration::from_secs(1), writer.shutdown()).await;
    Ok(())
}

async fn incoming(
    mut reader: impl AsyncRead + Unpin,
    mut controls: Option<Controls>,
) -> Result<()> {
    let mut window = time::Instant::now();
    let mut events = 0;
    loop {
        let packet = time::timeout(
            Duration::from_secs(20),
            read_packet(&mut reader, protocol::INPUT_LIMIT),
        )
        .await
        .context("viewer heartbeat expired")??;
        if window.elapsed() >= Duration::from_secs(1) {
            events = 0;
            window = time::Instant::now();
        }
        events += 1;
        ensure!(events <= 300, "input rate exceeded");
        match packet.as_slice() {
            [protocol::CLOSED] => return Ok(()),
            [protocol::PING] => {}
            [protocol::INPUT, rest @ ..] => {
                let controls = controls
                    .as_mut()
                    .context("input requires control approval")?;
                let event: Input = serde_json::from_slice(rest)?;
                event.validate()?;
                controls.apply(event)?;
            }
            _ => anyhow::bail!("invalid viewer message"),
        }
    }
}

async fn outgoing(
    writer: &mut (impl AsyncWrite + Unpin),
    mode: Mode,
    capture: Capture,
) -> Result<()> {
    time::timeout(
        Duration::from_secs(8),
        write_packet(writer, &[protocol::APPROVED, mode as u8]),
    )
    .await??;
    let mut interval = time::interval(Duration::from_millis(200));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut encoder = Encoder::default();
    let mut tick = 0;
    loop {
        interval.tick().await;
        let (next, packet) = tokio::task::spawn_blocking(move || {
            let packet = encoder.update(capture.pixels(tick)?)?;
            Ok::<_, anyhow::Error>((encoder, packet))
        })
        .await??;
        encoder = next;
        if let Some(packet) = packet {
            time::timeout(Duration::from_secs(8), write_packet(writer, &packet)).await??;
        }
        tick = tick.wrapping_add(1);
    }
}
