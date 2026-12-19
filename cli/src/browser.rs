use anyhow::{Context, Result};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    time,
};
use vnc_core::{
    protocol::{self, Input, Mode, write_packet},
    session::{self, Profile, Viewer},
};

const INPUT_WAIT: Duration = Duration::from_secs(5);
const SOCKET_WAIT: Duration = Duration::from_secs(8);
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

struct Bridge {
    host: String,
    origin: String,
    token: String,
    viewer: Viewer,
    endpoint: Option<vnc_rtc::Endpoint>,
    active: Semaphore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connect {
    address: Option<SocketAddr>,
    mode: Mode,
}

pub async fn run(
    directory: &Path,
    certificate: &Path,
    public_key: &Path,
    endpoint: Option<vnc_rtc::Endpoint>,
) -> Result<()> {
    let profile = if endpoint.is_some() {
        Profile::WebRtc
    } else {
        Profile::Lan
    };
    let viewer = Viewer::load(directory, certificate, public_key, profile)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let mut token = [0; 32];
    aws_lc_rs::rand::fill(&mut token)
        .map_err(|_| anyhow::anyhow!("generate browser launch token"))?;
    let token = URL_SAFE_NO_PAD.encode(token);
    let transport = if endpoint.is_some() {
        "?transport=webrtc"
    } else {
        ""
    };
    let url = format!("{origin}/{transport}#launch={token}");
    let bridge = Arc::new(Bridge {
        host,
        origin,
        token,
        viewer,
        endpoint,
        active: Semaphore::new(1),
    });
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                asset(
                    "text/html; charset=utf-8",
                    include_str!("../../web/index.html"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../../web/app.js"),
                )
            }),
        )
        .route(
            "/messages.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../../web/messages.js"),
                )
            }),
        )
        .route(
            "/style.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_str!("../../web/style.css"),
                )
            }),
        )
        .route("/session", get(upgrade))
        .with_state(bridge);
    println!("Open this link in your browser:\n{url}");
    tokio::select! {
        result = axum::serve(listener, app) => result.context("serve browser viewer"),
        result = tokio::signal::ctrl_c() => result.context("install interrupt handler"),
    }
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn upgrade(
    State(bridge): State<Arc<Bridge>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let allowed = headers.get(header::HOST).and_then(|h| h.to_str().ok()) == Some(&bridge.host)
        && headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) == Some(&bridge.origin)
        && headers
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .is_some_and(|value| value.as_bytes() == bridge.token.as_bytes());
    if !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let protocol = HeaderValue::from_str(&bridge.token).expect("base64url is a WebSocket token");
    ws.protocols([protocol.to_str().expect("base64url is ASCII").to_owned()])
        .max_message_size(protocol::INPUT_LIMIT)
        .max_frame_size(protocol::INPUT_LIMIT)
        .on_upgrade(move |mut socket| async move {
            let Ok(_permit) = bridge.active.try_acquire() else {
                let _ = status(&mut socket, "busy").await;
                return;
            };
            if let Err(error) = handle(&mut socket, &bridge).await {
                eprintln!("Browser session ended: {error:#}");
                let _ = status(&mut socket, "failed").await;
            }
        })
}

async fn handle(ws: &mut WebSocket, bridge: &Bridge) -> Result<()> {
    let Some(Ok(Message::Text(request))) = time::timeout(INPUT_WAIT, ws.recv()).await? else {
        anyhow::bail!("missing browser session request");
    };
    let Connect { address, mode } = serde_json::from_str(&request)?;
    status(ws, "connecting").await?;
    let (mut stream, route) = tokio::select! {
        result = async {
            if let Some(endpoint) = &bridge.endpoint {
                let peer = vnc_rtc::connect(endpoint).await?;
                let route = peer.route();
                let stream = bridge.viewer.connect_webrtc(Box::new(peer), mode).await?;
                Ok::<_, anyhow::Error>((stream, Some(route)))
            } else {
                let stream = bridge.viewer.connect(address.context("missing host address")?, mode).await?;
                Ok((stream, None))
            }
        } => result?,
        _ = ws.recv() => return Ok(()),
    };
    status(ws, "waiting").await?;
    let approved = tokio::select! {
        result = session::await_approval(&mut stream, mode) => result?,
        _ = ws.recv() => return Ok(()),
    };
    if !approved {
        status(ws, "denied").await?;
        return Ok(());
    }
    if let Some(route) = route {
        status(
            ws,
            if route == vnc_rtc::Route::Relay {
                "route-relay"
            } else {
                "route-direct"
            },
        )
        .await?;
    }
    status(
        ws,
        if mode == Mode::Control {
            "control"
        } else {
            "view"
        },
    )
    .await?;
    let profile = if route.is_some() {
        Profile::WebRtc
    } else {
        Profile::Lan
    };
    let mut frames_reader = profile.frame_receiver(&stream, mode)?;
    let (mut reader, mut writer) = io::split(stream);
    let mut heartbeat = time::interval(protocol::HEARTBEAT);

    // Keep the reader alive across browser inputs and heartbeats.
    let (send, mut frames) = tokio::sync::mpsc::channel(2);
    tokio::select! {
        result = async {
            loop {
                let Some(frame) = frames_reader.read(&mut reader).await? else { continue; };
                send.send(frame).await.context("browser frame receiver closed")?;
            }
        } => result,
        result = async {
            loop {
                tokio::select! {
                    message = ws.recv() => {
                        match message.transpose()? {
                            Some(Message::Text(data)) if mode == Mode::Control => {
                                let input: Input = serde_json::from_str(&data)?;
                                input.validate()?;
                                time::timeout(SOCKET_WAIT, write_packet(&mut writer, &input.encode()?)).await??;
                            }
                            Some(Message::Ping(_) | Message::Pong(_)) => {}
                            Some(Message::Close(_)) | None => {
                                let _ = time::timeout(SOCKET_WAIT, async {
                                    write_packet(&mut writer, &[protocol::CLOSED]).await?;
                                    writer.shutdown().await.context("close host connection")
                                }).await;
                                return Ok(());
                            }
                            _ => anyhow::bail!("unexpected browser message"),
                        }
                    }
                    frame = frames.recv() => {
                        let frame = frame.context("host frame sender closed")?;
                        time::timeout(SOCKET_WAIT, ws.send(Message::Binary(frame.into()))).await??;
                    }
                    _ = heartbeat.tick() => {
                        time::timeout(SOCKET_WAIT, write_packet(&mut writer, &[protocol::PING])).await??;
                    }
                }
            }
        } => result,
    }
}

async fn status(socket: &mut WebSocket, label: &str) -> Result<()> {
    time::timeout(
        SOCKET_WAIT,
        socket.send(Message::Text(label.to_owned().into())),
    )
    .await??;
    Ok(())
}
