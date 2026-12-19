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
    net::TcpListener,
    sync::mpsc,
    time::{self, MissedTickBehavior},
};
use vnc_core::{
    frame::Encoder,
    identity,
    media::FrameSender,
    protocol::{self, Input, Mode, read_packet, write_packet},
    session::{self, HostStream, Profile, Wire},
};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice() == ["permissions"] {
        return platform::permissions();
    }
    let [directory, paired, rest @ ..] = args.as_slice() else {
        anyhow::bail!(
            "Usage: vnc-host IDENTITY_DIR VIEWER_PUBLIC_KEY [BIND_ADDRESS | --internet CONFIG] [--synthetic]\n       vnc-host permissions"
        );
    };
    let (synthetic, rest) = match rest.split_last() {
        Some((flag, rest)) if flag == "--synthetic" => (true, rest),
        _ => (false, rest),
    };
    let listener = match rest {
        [flag, file] if flag == "--internet" => {
            Listener::Internet(vnc_rtc::Endpoint::load(file.as_ref())?)
        }
        [] => bind("127.0.0.1:8561".parse()?, synthetic).await?,
        [address] => bind(address.parse()?, synthetic).await?,
        _ => anyhow::bail!("expected BIND_ADDRESS or --internet CONFIG"),
    };
    serve(directory.as_ref(), paired.as_ref(), listener, synthetic).await
}

async fn bind(address: SocketAddr, synthetic: bool) -> Result<Listener> {
    ensure!(
        !synthetic || address.ip().is_loopback(),
        "synthetic TCP mode is loopback-only"
    );
    Ok(Listener::Lan(TcpListener::bind(address).await?))
}

enum Listener {
    Lan(TcpListener),
    Internet(vnc_rtc::Endpoint),
}

impl Listener {
    async fn accept(&self) -> Result<(Wire, String)> {
        match self {
            Self::Lan(listener) => {
                let (socket, peer) = listener.accept().await?;
                socket.set_nodelay(true)?;
                Ok((Box::new(socket), peer.to_string()))
            }
            Self::Internet(endpoint) => loop {
                match vnc_rtc::accept(endpoint).await {
                    Ok(Some(peer)) => {
                        let route = match peer.route() {
                            vnc_rtc::Route::Direct => "WebRTC direct",
                            vnc_rtc::Route::Relay => "WebRTC TURN",
                        };
                        return Ok((Box::new(peer), route.into()));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!("WebRTC rendezvous: {error:#}");
                        time::sleep(Duration::from_secs(2)).await;
                    }
                }
            },
        }
    }
}

async fn serve(directory: &Path, paired: &Path, listener: Listener, synthetic: bool) -> Result<()> {
    ensure!(
        synthetic || io::stdin().is_terminal(),
        "a foreground terminal is required for live sharing"
    );
    let capture = Capture::from_flag(synthetic)?;
    let profile = match &listener {
        Listener::Lan(_) => Profile::Lan,
        Listener::Internet(_) => Profile::WebRtc,
    };
    let tls = session::server_config(directory, profile)?;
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

    match &listener {
        Listener::Lan(socket) => println!(
            "Listening on {}. Paired viewer {label}.",
            socket.local_addr()?
        ),
        Listener::Internet(_) => {
            println!("Registering for WebRTC signaling. Paired viewer {label}.")
        }
    }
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
            let (mut stream, mode) = match time::timeout(
                session::HANDSHAKE_TIMEOUT,
                session::accept(socket, tls.clone(), &signer, &viewer, profile),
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
            let frames = profile.frame_sender(&stream, mode)?;
            if let Err(error) = active(stream, mode, controls, capture, frames, &mut console).await
            {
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
    stream: &mut HostStream,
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
    stream: HostStream,
    mode: Mode,
    controls: Option<Controls>,
    capture: Capture,
    frames: FrameSender,
    console: &mut mpsc::Receiver<String>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    tokio::select! {
        result = incoming(reader, controls) => result,
        result = outgoing(&mut writer, mode, capture, frames) => result,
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
            protocol::PEER_TIMEOUT,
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
    mut frames: FrameSender,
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
    let mut last_send = time::Instant::now();
    loop {
        interval.tick().await;
        let (next, packet) = tokio::task::spawn_blocking(move || {
            let packet = encoder.update(capture.pixels(tick)?)?;
            Ok::<_, anyhow::Error>((encoder, packet))
        })
        .await??;
        encoder = next;
        let packet = packet.map(|frame| frames.encode(frame)).transpose()?;
        let packet = packet
            .as_deref()
            .or_else(|| (last_send.elapsed() >= protocol::HEARTBEAT).then_some(&[protocol::PING]));
        if let Some(packet) = packet {
            time::timeout(Duration::from_secs(8), write_packet(writer, packet)).await??;
            last_send = time::Instant::now();
        }
        tick = tick.wrapping_add(1);
    }
}
