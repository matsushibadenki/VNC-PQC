use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use url::{Host, Url};
use webrtc::{
    ice_transport::ice_server::RTCIceServer,
    peer_connection::{
        configuration::RTCConfiguration, policy::ice_transport_policy::RTCIceTransportPolicy,
    },
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Endpoint {
    pub(crate) signaling: Url,
    pub(crate) token: Zeroizing<String>,
    pub(crate) ice: RTCConfiguration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    signaling: String,
    token_file: PathBuf,
    #[serde(default)]
    ice: Vec<IceServer>,
    #[serde(default)]
    relay_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IceServer {
    urls: Vec<String>,
    #[serde(default)]
    username: String,
    password_file: Option<PathBuf>,
}

impl Endpoint {
    pub fn load(path: &Path) -> Result<Self> {
        let input = fs::read(path).context("read WebRTC configuration")?;
        let config: Config =
            serde_json::from_slice(&input).context("parse WebRTC configuration")?;
        let directory = path
            .parent()
            .context("missing WebRTC configuration directory")?;
        let signaling = Url::parse(&config.signaling).context("invalid signaling URL")?;
        ensure!(
            signaling.username().is_empty()
                && signaling.password().is_none()
                && signaling.query().is_none()
                && signaling.fragment().is_none(),
            "the signaling base URL must not contain credentials, a query, or a fragment"
        );
        ensure!(
            signaling.path().ends_with('/'),
            "the signaling base URL must end in '/'"
        );
        let loopback = match signaling.host() {
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            _ => false,
        };
        ensure!(
            signaling.scheme() == "wss" || (signaling.scheme() == "ws" && loopback),
            "signaling requires wss; ws is available on loopback only"
        );
        let token = read_token(&directory.join(config.token_file))?;
        ensure!(config.ice.len() <= 8, "too many ICE servers");
        let mut ice_servers = Vec::new();
        let mut enables_relay = false;
        for server in config.ice {
            ensure!(
                !server.urls.is_empty() && server.urls.len() <= 8,
                "invalid ICE server URL count"
            );
            let mut is_turn = false;
            for url in &server.urls {
                let uri = Url::parse(url).context("invalid ICE URL")?;
                match uri.scheme() {
                    "turn" | "turns" => is_turn = true,
                    "stun" => {}
                    _ => anyhow::bail!("ICE URLs must use stun, turn, or turns"),
                }
            }
            let credential = match server.password_file {
                Some(path) => read_secret(&directory.join(path))?.to_string(),
                None => String::new(),
            };
            ensure!(
                !is_turn || (!server.username.is_empty() && !credential.is_empty()),
                "TURN requires a username and password file"
            );
            enables_relay |= is_turn;
            ice_servers.push(RTCIceServer {
                urls: server.urls,
                username: server.username,
                credential,
            });
        }
        ensure!(
            !config.relay_only || enables_relay,
            "relay-only policy requires a TURN server"
        );
        let ice_transport_policy = if config.relay_only {
            RTCIceTransportPolicy::Relay
        } else {
            RTCIceTransportPolicy::All
        };
        Ok(Self {
            signaling,
            token,
            ice: RTCConfiguration {
                ice_servers,
                ice_transport_policy,
                ..Default::default()
            },
        })
    }
}

pub(crate) fn read_secret(path: &Path) -> Result<Zeroizing<String>> {
    let mut text =
        Zeroizing::new(fs::read_to_string(path).context("read a signaling or TURN secret file")?);
    let length = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(length);
    ensure!(
        !text.is_empty() && text.len() <= 1024 && !text.contains(['\r', '\n']),
        "invalid secret file"
    );
    Ok(text)
}

pub(crate) fn read_token(path: &Path) -> Result<Zeroizing<String>> {
    let token = read_secret(path)?;
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(token.as_bytes())
            .context("invalid signaling token")?,
    );
    ensure!(
        decoded.len() == 32,
        "signaling tokens must encode 32 random bytes"
    );
    Ok(token)
}

pub(crate) fn public_tls() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ))
}
