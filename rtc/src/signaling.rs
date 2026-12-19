use crate::{
    Endpoint,
    config::{public_tls, read_token},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::SinkExt;
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{Message as Wire, WebSocketConfig},
    },
};
use zeroize::Zeroizing;

const MAX_SDP: usize = 64 * 1024;
const EXCHANGE: Duration = Duration::from_secs(35);
const IDLE: Duration = Duration::from_secs(55);
const REQUEST: Duration = Duration::from_secs(8);
const HOST_TOKEN: &str = "host.token";
const VIEWER_TOKEN: &str = "viewer.token";

pub(crate) type Signal = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Host,
    Viewer,
}

impl Role {
    fn path(self) -> &'static str {
        match self {
            Self::Host => "v1/host",
            Self::Viewer => "v1/viewer",
        }
    }
}

pub fn create_tokens(directory: &Path) -> Result<()> {
    let mut directory_builder = fs::DirBuilder::new();
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        directory_builder.mode(0o700);
        file.mode(0o600);
    }
    directory_builder
        .create(directory)
        .context("create a new signaling directory")?;
    for name in [HOST_TOKEN, VIEWER_TOKEN] {
        let mut secret = Zeroizing::new([0; 32]);
        aws_lc_rs::rand::fill(&mut secret[..])
            .map_err(|_| anyhow::anyhow!("generate a signaling token"))?;
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&secret[..]));
        file.open(directory.join(name))?
            .write_all(encoded.as_bytes())?;
    }
    Ok(())
}

struct Offer {
    sdp: String,
    answer: oneshot::Sender<String>,
}

#[derive(Default)]
struct Queue {
    id: u64,
    host: Option<(u64, oneshot::Sender<Offer>)>,
}

struct Lease {
    hub: Arc<Hub>,
    id: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut queue = self.hub.queue.lock().unwrap();
        if queue.host.as_ref().is_some_and(|(id, _)| *id == self.id) {
            queue.host = None;
        }
    }
}

struct Hub {
    host: Zeroizing<String>,
    viewer: Zeroizing<String>,
    queue: Mutex<Queue>,
}

fn router(directory: &Path) -> Result<Router> {
    let host = read_token(&directory.join(HOST_TOKEN))?;
    let viewer = read_token(&directory.join(VIEWER_TOKEN))?;
    ensure!(
        host.as_bytes() != viewer.as_bytes(),
        "host and viewer tokens must be different"
    );
    Ok(Router::new()
        .route(
            "/v1/host",
            get(|State(hub), headers, ws| upgrade(hub, headers, ws, Role::Host)),
        )
        .route(
            "/v1/viewer",
            get(|State(hub), headers, ws| upgrade(hub, headers, ws, Role::Viewer)),
        )
        .with_state(Arc::new(Hub {
            host,
            viewer,
            queue: Mutex::new(Queue::default()),
        })))
}

pub async fn serve(directory: &Path, address: SocketAddr) -> Result<()> {
    ensure!(
        address.ip().is_loopback(),
        "put the signaling server behind a TLS reverse proxy and bind it to loopback"
    );
    let app = router(directory)?;
    let listener = TcpListener::bind(address).await?;
    println!("Signaling listening on {}", listener.local_addr()?);
    tokio::select! {
        result = axum::serve(listener, app) => result.context("run signaling server"),
        result = tokio::signal::ctrl_c() => result.context("install signal handler"),
    }
}

async fn upgrade(hub: Arc<Hub>, headers: HeaderMap, ws: WebSocketUpgrade, role: Role) -> Response {
    let token = match role {
        Role::Host => &hub.host,
        Role::Viewer => &hub.viewer,
    };
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|candidate| bool::from(token.as_bytes().ct_eq(candidate)));
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    ws.max_frame_size(MAX_SDP)
        .max_message_size(MAX_SDP)
        .on_upgrade(move |mut ws| async move {
            let result = match role {
                Role::Host => host(&mut ws, hub).await,
                Role::Viewer => viewer(&mut ws, &hub).await,
            };
            if let Err(reason) = result {
                let _ = timeout(REQUEST, ws.send(Message::Text(reason.into()))).await;
            }
        })
}

async fn host(ws: &mut WebSocket, hub: Arc<Hub>) -> Result<(), &'static str> {
    let (send, receive) = oneshot::channel();
    let _lease = {
        let mut queue = hub.queue.lock().unwrap();
        if queue.host.is_some() {
            return Err("host-busy");
        }
        queue.id = queue.id.wrapping_add(1);
        let id = queue.id;
        queue.host = Some((id, send));
        Lease {
            hub: hub.clone(),
            id,
        }
    };
    let offer = tokio::select! {
        result = timeout(IDLE, receive) => match result {
            Ok(Ok(offer)) => offer,
            _ => return Err("host-idle"),
        },
        _ = ws.recv() => return Ok(()),
    };
    send_text(ws, offer.sdp).await?;
    let answer = receive_text(ws, EXCHANGE).await?;
    offer.answer.send(answer).map_err(|_| "viewer-left")
}

async fn viewer(ws: &mut WebSocket, hub: &Hub) -> Result<(), &'static str> {
    let sdp = receive_text(ws, REQUEST).await?;
    let (answer, receive) = oneshot::channel();
    let (_, host) = hub
        .queue
        .lock()
        .unwrap()
        .host
        .take()
        .ok_or("host-unavailable")?;
    host.send(Offer { sdp, answer })
        .map_err(|_| "host-unavailable")?;
    let answer = tokio::select! {
        received = timeout(EXCHANGE, receive) => received.map_err(|_| "answer-timeout")?.map_err(|_| "host-left")?,
        _ = ws.recv() => return Ok(()),
    };
    send_text(ws, answer).await
}

async fn receive_text(ws: &mut WebSocket, duration: Duration) -> Result<String, &'static str> {
    match timeout(duration, ws.recv()).await {
        Ok(Some(Ok(Message::Text(sdp)))) => Ok(sdp.to_string()),
        _ => Err("missing-description"),
    }
}

async fn send_text(ws: &mut WebSocket, body: String) -> Result<(), &'static str> {
    timeout(REQUEST, ws.send(Message::Text(body.into())))
        .await
        .map_err(|_| "send-timeout")?
        .map_err(|_| "send-failed")
}

pub(crate) async fn open(endpoint: &Endpoint, role: Role) -> Result<Signal> {
    let mut request = endpoint
        .signaling
        .join(role.path())?
        .as_str()
        .into_client_request()?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", endpoint.token.as_str()))?;
    auth.set_sensitive(true);
    request.headers_mut().insert(header::AUTHORIZATION, auth);
    let socket = WebSocketConfig::default()
        .max_message_size(Some(MAX_SDP))
        .max_frame_size(Some(MAX_SDP));
    let (signal, _) = timeout(
        REQUEST,
        connect_async_tls_with_config(
            request,
            Some(socket),
            true,
            Some(Connector::Rustls(public_tls()?)),
        ),
    )
    .await
    .context("signaling connection timed out")??;
    Ok(signal)
}

pub(crate) async fn transmit(socket: &mut Signal, description: String) -> Result<()> {
    ensure!(
        description.len() <= MAX_SDP,
        "local SDP exceeds the signaling limit"
    );
    timeout(REQUEST, socket.send(Wire::Text(description.into()))).await??;
    Ok(())
}

pub(crate) async fn receive(socket: &mut Signal, role: Role) -> Result<Option<String>> {
    use futures_util::StreamExt;
    let duration = match role {
        Role::Host => IDLE + REQUEST,
        Role::Viewer => EXCHANGE + REQUEST,
    };
    match timeout(duration, socket.next())
        .await
        .context("signaling exchange timed out")?
    {
        Some(Ok(Wire::Text(text))) if text == "host-idle" && matches!(role, Role::Host) => Ok(None),
        Some(Ok(Wire::Text(text))) if text.starts_with('{') => Ok(Some(text.to_string())),
        Some(Ok(Wire::Text(text))) => anyhow::bail!(
            "signaling rejected the request ({})",
            match text.as_str() {
                "host-busy" => "host busy",
                "host-unavailable" | "host-left" => "host unavailable",
                "answer-timeout" => "answer timed out",
                _ => "exchange failed",
            }
        ),
        _ => anyhow::bail!("signaling connection closed"),
    }
}

#[cfg(test)]
pub(crate) async fn test_listener(directory: &Path) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = router(directory)?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(address)
}
