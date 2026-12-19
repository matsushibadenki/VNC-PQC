use crate::{
    Endpoint,
    config::public_tls,
    signaling::{self, Role},
};
use anyhow::{Context, Result, ensure};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{Notify, oneshot},
    time::timeout,
};
use webrtc::{
    api::{APIBuilder, setting_engine::SettingEngine},
    data::data_channel::DataChannel,
    data_channel::{RTCDataChannel, data_channel_init::RTCDataChannelInit},
    ice_transport::{
        ice_candidate_type::RTCIceCandidateType, ice_connection_state::RTCIceConnectionState,
    },
    peer_connection::{
        RTCPeerConnection,
        sdp::{sdp_type::RTCSdpType, session_description::RTCSessionDescription},
    },
};

const CHUNK: usize = 16 * 1024;
const BUFFER: usize = 128 * 1024;
const ICE_TIMEOUT: Duration = Duration::from_secs(18);
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Relay,
}

pub struct PeerIo {
    stream: DuplexStream,
    route: Route,
}

impl PeerIo {
    pub fn route(&self) -> Route {
        self.route
    }
}

impl AsyncRead for PeerIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PeerIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Peer(Arc<RTCPeerConnection>);

impl Drop for Peer {
    fn drop(&mut self) {
        let pc = self.0.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = timeout(Duration::from_secs(5), pc.close()).await;
            });
        }
    }
}

struct Setup {
    peer: Peer,
    channel: Arc<RTCDataChannel>,
    opened: oneshot::Receiver<()>,
    failed: Arc<Notify>,
}

impl Setup {
    async fn new(endpoint: &Endpoint) -> Result<Self> {
        let mut settings = SettingEngine::default();
        settings.detach_data_channels();
        settings.set_turn_tls_config(Some(public_tls()?));
        settings.set_include_loopback_candidate(endpoint.signaling.scheme() == "ws");
        let api = APIBuilder::new().with_setting_engine(settings).build();
        let peer = Peer(Arc::new(
            api.new_peer_connection(endpoint.ice.clone()).await?,
        ));
        let channel = peer
            .0
            .create_data_channel(
                "vnc-pqc",
                Some(RTCDataChannelInit {
                    ordered: Some(true),
                    negotiated: Some(0),
                    protocol: Some("vnc-pqc-webrtc/1".into()),
                    ..Default::default()
                }),
            )
            .await?;
        let (open, opened) = oneshot::channel();
        channel.on_open(Box::new(move || {
            Box::pin(async move {
                let _ = open.send(());
            })
        }));
        let failed = Arc::new(Notify::new());
        let failure = failed.clone();
        peer.0
            .on_ice_connection_state_change(Box::new(move |state| {
                let failure = failure.clone();
                Box::pin(async move {
                    if matches!(
                        state,
                        RTCIceConnectionState::Failed | RTCIceConnectionState::Closed
                    ) {
                        failure.notify_one();
                    }
                })
            }));
        Ok(Self {
            peer,
            channel,
            opened,
            failed,
        })
    }

    async fn gather(&self, description: RTCSessionDescription) -> Result<String> {
        let mut complete = self.peer.0.gathering_complete_promise().await;
        self.peer.0.set_local_description(description).await?;
        timeout(ICE_TIMEOUT, complete.recv())
            .await
            .context("ICE gathering timed out")?;
        let local = self
            .peer
            .0
            .local_description()
            .await
            .context("missing local SDP")?;
        ensure!(
            local
                .sdp
                .lines()
                .any(|line| line.starts_with("a=candidate:")),
            "no ICE candidates gathered"
        );
        Ok(serde_json::to_string(&local)?)
    }

    async fn finish(self) -> Result<PeerIo> {
        let Self {
            peer,
            channel,
            opened,
            failed,
        } = self;
        tokio::select! {
            result = timeout(CHANNEL_TIMEOUT, opened) => result.context("WebRTC data channel timed out")??,
            _ = failed.notified() => anyhow::bail!("ICE disconnected before the channel opened"),
        }
        let ice = peer.0.sctp().transport();
        let pair = ice
            .ice_transport()
            .get_selected_candidate_pair()
            .await
            .context("missing selected ICE path")?;
        let route = if [pair.local.typ, pair.remote.typ].contains(&RTCIceCandidateType::Relay) {
            Route::Relay
        } else {
            Route::Direct
        };
        let detached = channel.detach().await?;
        let (stream, pump) = tokio::io::duplex(BUFFER);
        tokio::spawn(async move {
            let _peer = peer;
            let _ = tokio::select! {
                result = pump_stream(pump, detached) => result,
                _ = failed.notified() => Ok(()),
            };
        });
        Ok(PeerIo { stream, route })
    }
}

fn remote_description(sdp: &str, expected: RTCSdpType) -> Result<RTCSessionDescription> {
    let description: RTCSessionDescription =
        serde_json::from_str(sdp).context("invalid remote SDP")?;
    let mut media = description
        .sdp
        .lines()
        .filter(|line| line.starts_with("m="));
    ensure!(
        description.sdp_type == expected
            && media
                .next()
                .is_some_and(|line| line.starts_with("m=application "))
            && media.next().is_none(),
        "expected data-only WebRTC SDP"
    );
    Ok(description)
}

pub async fn connect(endpoint: &Endpoint) -> Result<PeerIo> {
    let setup = Setup::new(endpoint).await?;
    let offer = setup.gather(setup.peer.0.create_offer(None).await?).await?;
    let mut signal = signaling::open(endpoint, Role::Viewer).await?;
    signaling::transmit(&mut signal, offer).await?;
    let answer = signaling::receive(&mut signal, Role::Viewer)
        .await?
        .context("missing SDP answer")?;
    setup
        .peer
        .0
        .set_remote_description(remote_description(&answer, RTCSdpType::Answer)?)
        .await?;
    setup.finish().await
}

pub async fn accept(endpoint: &Endpoint) -> Result<Option<PeerIo>> {
    let mut signal = signaling::open(endpoint, Role::Host).await?;
    let Some(offer) = signaling::receive(&mut signal, Role::Host).await? else {
        return Ok(None);
    };
    let setup = Setup::new(endpoint).await?;
    setup
        .peer
        .0
        .set_remote_description(remote_description(&offer, RTCSdpType::Offer)?)
        .await?;
    let answer = setup
        .gather(setup.peer.0.create_answer(None).await?)
        .await?;
    signaling::transmit(&mut signal, answer).await?;
    setup.finish().await.map(Some)
}

async fn pump_stream(pump: DuplexStream, channel: Arc<DataChannel>) -> Result<()> {
    let low = Arc::new(Notify::new());
    channel.set_buffered_amount_low_threshold(BUFFER / 2);
    let signal = low.clone();
    channel.on_buffered_amount_low(Box::new(move || {
        let signal = signal.clone();
        Box::pin(async move {
            signal.notify_one();
        })
    }));
    let (mut outgoing, mut incoming) = tokio::io::split(pump);
    tokio::select! {
        result = async {
            let mut buffer = vec![0; CHUNK];
            while let Some((length, is_string)) = channel.read_message(&mut buffer).await? {
                ensure!(!is_string && length > 0, "unexpected WebRTC message type or size");
                incoming.write_all(&buffer[..length]).await?;
            }
            incoming.shutdown().await?;
            Ok(())
        } => result,
        result = async {
            let mut buffer = vec![0; CHUNK];
            loop {
                let length = outgoing.read(&mut buffer).await?;
                if length == 0 {
                    let _ = timeout(Duration::from_secs(2), async {
                        while channel.buffered_amount() != 0 {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }).await;
                    break;
                }
                while channel.buffered_amount() >= BUFFER {
                    timeout(Duration::from_secs(8), low.notified()).await.context("WebRTC send buffer stalled")?;
                }
                let sent = channel.write(&axum::body::Bytes::copy_from_slice(&buffer[..length])).await?;
                ensure!(sent == length, "incomplete WebRTC write");
            }
            Ok(())
        } => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signaling::{create_tokens, test_listener};
    use std::{
        collections::BTreeMap,
        fs,
        net::{IpAddr, Ipv4Addr},
        path::Path,
    };
    use tokio::net::UdpSocket;
    use turn::{
        auth::StaticAuthHandler,
        relay::relay_static::RelayAddressGeneratorStatic,
        server::{
            Server,
            config::{ConnConfig, ServerConfig},
        },
    };
    use vnc_core::{
        identity::{self, PUBLIC_KEY, TLS_CERT},
        protocol::{self, Mode, read_packet, write_packet},
        session::{self, Profile, Viewer},
    };
    use webrtc::util::vnet::net::Net;

    #[tokio::test]
    async fn carriers_deliver_streams_directly_and_through_authenticated_turn() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let host_identity = root.join("host-identity");
        let viewer_identity = root.join("viewer-identity");
        identity::create(&host_identity, true)?;
        identity::create(&viewer_identity, false)?;
        let tokens = root.join("tokens");
        create_tokens(&tokens)?;
        let signaling = test_listener(&tokens).await?;
        let turn_socket = UdpSocket::bind("127.0.0.1:0").await?;
        let relay_address = turn_socket.local_addr()?;
        let relay = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn: Arc::new(turn_socket),
                relay_addr_generator: Box::new(RelayAddressGeneratorStatic {
                    relay_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    address: "127.0.0.1".into(),
                    net: Arc::new(Net::new(None)),
                }),
            }],
            realm: "vnc-pqc.test".into(),
            auth_handler: Arc::new(StaticAuthHandler::new(BTreeMap::from([(
                "fixture".into(),
                "turn-test-password".into(),
            )]))?),
            channel_bind_timeout: Duration::from_secs(0),
            alloc_close_notify: None,
        })
        .await?;
        fs::write(root.join("turn.password"), "turn-test-password")?;

        for expected in [Route::Direct, Route::Relay] {
            let ice = if expected == Route::Relay {
                serde_json::json!([{
                    "urls": [format!("turn:{relay_address}?transport=udp")],
                    "username": "fixture",
                    "password_file": "turn.password"
                }])
            } else {
                serde_json::json!([])
            };
            let endpoint = |role: &str| -> Result<Endpoint> {
                let path = root.join(format!("{role}.json"));
                write_config(&path, signaling, role, &ice, expected)?;
                Endpoint::load(&path)
            };
            let host = endpoint("host")?;
            let viewer = endpoint("viewer")?;
            let host_task =
                tokio::spawn(
                    async move { accept(&host).await?.context("host registration expired") },
                );
            let viewer_stream = timeout(Duration::from_secs(6), async {
                loop {
                    match connect(&viewer).await {
                        Ok(stream) => break Ok(stream),
                        Err(error) if error.to_string().contains("host unavailable") => {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                        }
                        Err(error) => break Err(error),
                    }
                }
            })
            .await??;
            let host_stream = host_task.await??;
            assert_eq!(host_stream.route(), expected);
            assert_eq!(viewer_stream.route(), expected);

            let sender_config = session::server_config(&host_identity, Profile::WebRtc)?;
            let signer = identity::load_signer(&host_identity)?;
            let viewer_key = identity::load_public(&viewer_identity.join(PUBLIC_KEY))?;
            let mut payload: Vec<_> = (0..BUFFER * 3).map(|index| (index % 251) as u8).collect();
            payload[0] = protocol::FRAME;
            let expected = payload.clone();
            let host_task = tokio::spawn(async move {
                let (mut stream, mode) = session::accept(
                    Box::new(host_stream),
                    sender_config,
                    &signer,
                    &viewer_key,
                    Profile::WebRtc,
                )
                .await?;
                assert_eq!(mode, Mode::View);
                let mut sender = Profile::WebRtc.frame_sender(&stream, mode)?;
                write_packet(&mut stream, &[protocol::APPROVED, mode as u8]).await?;
                let packet = sender.encode(payload)?;
                assert_eq!(packet[0], protocol::SFRAME);
                write_packet(&mut stream, &packet).await?;
                assert_eq!(read_packet(&mut stream, 1).await?, [protocol::PING]);
                Ok::<_, anyhow::Error>(())
            });
            let viewer = Viewer::load(
                &viewer_identity,
                &host_identity.join(TLS_CERT),
                &host_identity.join(PUBLIC_KEY),
                Profile::WebRtc,
            )?;
            let mut connection = viewer
                .connect_webrtc(Box::new(viewer_stream), Mode::View)
                .await?;
            assert!(session::await_approval(&mut connection, Mode::View).await?);
            let mut receiver = Profile::WebRtc.frame_receiver(&connection, Mode::View)?;
            let frame = receiver
                .read(&mut connection)
                .await?
                .context("missing protected desktop update")?;
            assert_eq!(frame, expected);
            write_packet(&mut connection, &[protocol::PING]).await?;
            host_task.await??;
        }
        relay.close().await?;
        Ok(())
    }

    fn write_config(
        path: &Path,
        address: std::net::SocketAddr,
        role: &str,
        ice: &serde_json::Value,
        route: Route,
    ) -> Result<()> {
        fs::write(
            path,
            serde_json::to_vec(&serde_json::json!({
                "signaling": format!("ws://{address}/"),
                "token_file": format!("tokens/{role}.token"),
                "ice": ice,
                "relay_only": route == Route::Relay,
            }))?,
        )?;
        Ok(())
    }
}
