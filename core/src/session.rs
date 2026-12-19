use crate::{
    identity::{self, TLS_CERT, TLS_KEY, TLS_NAME},
    media::{FrameReceiver, FrameSender},
    protocol::{self, Mode, read_packet, write_packet},
};
use anyhow::{Context, Result, ensure};
use pqc_kit::Signer;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName},
};
use std::{fs::File, io::BufReader, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use zeroize::Zeroizing;

const MEDIA_EXPORTER: &[u8] = b"EXPORTER-VNC-PQC-1-SFRAME-host";
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type Wire = Box<dyn Stream>;
pub type HostStream = server::TlsStream<Wire>;
pub type ViewerStream = client::TlsStream<Wire>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Lan,
    WebRtc,
}

impl Profile {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Lan => b"vnc-pqc/1",
            Self::WebRtc => b"vnc-pqc-webrtc/1",
        }
    }

    pub fn frame_sender(self, stream: &HostStream, mode: Mode) -> Result<FrameSender> {
        let mut key = Zeroizing::new([0; 64]);
        let base = if self == Self::WebRtc {
            stream.get_ref().1.export_keying_material(
                &mut key[..],
                MEDIA_EXPORTER,
                Some(&[mode as u8]),
            )?;
            Some(&key[..])
        } else {
            None
        };
        FrameSender::new(base)
    }

    pub fn frame_receiver(self, stream: &ViewerStream, mode: Mode) -> Result<FrameReceiver> {
        let mut key = Zeroizing::new([0; 64]);
        let base = if self == Self::WebRtc {
            stream.get_ref().1.export_keying_material(
                &mut key[..],
                MEDIA_EXPORTER,
                Some(&[mode as u8]),
            )?;
            Some(&key[..])
        } else {
            None
        };
        FrameReceiver::new(base)
    }
}
const EXPORTER: &[u8] = b"EXPORTER-VNC-PQC-1-device-proof";
const HOST: u8 = 1;
const VIEWER: u8 = 2;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(provider)
}

fn certificate(path: &Path) -> Result<CertificateDer<'static>> {
    let mut pem = BufReader::new(File::open(path).context("read paired TLS certificate")?);
    let mut certs = rustls_pemfile::certs(&mut pem);
    let cert = certs.next().context("missing TLS certificate")??;
    ensure!(
        certs.next().is_none(),
        "expected exactly one TLS certificate"
    );
    Ok(cert)
}

pub fn server_config(directory: &Path, profile: Profile) -> Result<Arc<ServerConfig>> {
    let cert = certificate(&directory.join(TLS_CERT))?;
    let mut pem = BufReader::new(File::open(directory.join(TLS_KEY))?);
    let key = rustls_pemfile::private_key(&mut pem)?.context("missing TLS private key")?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![profile.alpn().to_vec()];
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

fn client_config(cert: CertificateDer<'static>, profile: Profile) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![profile.alpn().to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

pub async fn accept(
    socket: Wire,
    config: Arc<ServerConfig>,
    signer: &Signer,
    viewer_key: &[u8],
    profile: Profile,
) -> Result<(HostStream, Mode)> {
    let mut tls = TlsAcceptor::from(config).accept(socket).await?;
    ensure!(
        tls.get_ref().1.alpn_protocol() == Some(profile.alpn()),
        "invalid protocol"
    );
    let request = read_packet(&mut tls, 1).await?;
    let mode = Mode::try_from(request[0])?;
    let proof = read_packet(&mut tls, 4096).await?;
    let proof = {
        let connection = tls.get_ref().1;
        let export = |role| {
            let mut output = Zeroizing::new([0; 32]);
            connection.export_keying_material(
                &mut output[..],
                EXPORTER,
                Some(&[role, mode as u8]),
            )?;
            Ok::<_, rustls::Error>(output)
        };
        ensure!(
            pqc_kit::verify(viewer_key, &export(VIEWER)?[..], &proof),
            "device authentication failed"
        );
        signer.sign(&export(HOST)?[..])?
    };
    write_packet(&mut tls, &proof).await?;
    Ok((tls, mode))
}

pub struct Viewer {
    config: Arc<ClientConfig>,
    certificate: CertificateDer<'static>,
    signer: Signer,
    host_key: Vec<u8>,
    profile: Profile,
}

impl Viewer {
    pub fn load(
        identity_dir: &Path,
        host_certificate: &Path,
        host_key: &Path,
        profile: Profile,
    ) -> Result<Self> {
        let certificate = certificate(host_certificate)?;
        Ok(Self {
            config: client_config(certificate.clone(), profile)?,
            certificate,
            signer: identity::load_signer(identity_dir)?,
            host_key: identity::load_public(host_key)?,
            profile,
        })
    }

    pub async fn connect(&self, address: SocketAddr, mode: Mode) -> Result<ViewerStream> {
        ensure!(
            self.profile == Profile::Lan,
            "LAN is disabled for this viewer"
        );
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let socket = TcpStream::connect(address).await?;
            socket.set_nodelay(true)?;
            self.authenticate(Box::new(socket), mode).await
        })
        .await
        .context("connection timed out")?
    }

    pub async fn connect_webrtc(&self, stream: Wire, mode: Mode) -> Result<ViewerStream> {
        ensure!(
            self.profile == Profile::WebRtc,
            "WebRTC is disabled for this viewer"
        );
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.authenticate(stream, mode))
            .await
            .context("device authentication timed out")?
    }

    async fn authenticate(&self, socket: Wire, mode: Mode) -> Result<ViewerStream> {
        let mut tls = TlsConnector::from(self.config.clone())
            .connect(ServerName::try_from(TLS_NAME)?, socket)
            .await?;
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(self.profile.alpn()),
            "invalid protocol"
        );
        ensure!(
            tls.get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                == Some(&self.certificate),
            "host certificate does not match the paired certificate"
        );
        let (viewer_proof, host_proof) = {
            let connection = tls.get_ref().1;
            let export = |role| {
                let mut output = Zeroizing::new([0; 32]);
                connection.export_keying_material(
                    &mut output[..],
                    EXPORTER,
                    Some(&[role, mode as u8]),
                )?;
                Ok::<_, rustls::Error>(output)
            };
            (self.signer.sign(&export(VIEWER)?[..])?, export(HOST)?)
        };
        write_packet(&mut tls, &[mode as u8]).await?;
        write_packet(&mut tls, &viewer_proof).await?;
        let proof = read_packet(&mut tls, 4096).await?;
        ensure!(
            pqc_kit::verify(&self.host_key, &host_proof[..], &proof),
            "device authentication failed"
        );
        Ok(tls)
    }
}

pub async fn await_approval(stream: &mut ViewerStream, mode: Mode) -> Result<bool> {
    let status = tokio::time::timeout(Duration::from_secs(36), read_packet(stream, 2))
        .await
        .context("host approval timed out")??;
    match status.as_slice() {
        [protocol::APPROVED, approved] if *approved == mode as u8 => Ok(true),
        [protocol::DENIED] => Ok(false),
        _ => anyhow::bail!("invalid session approval"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::PUBLIC_KEY;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hybrid_transport_requires_both_paired_device_proofs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = dir.path().join("host");
        let viewer = dir.path().join("viewer");
        let unpaired = dir.path().join("unpaired");
        identity::create(&host, true)?;
        identity::create(&viewer, false)?;
        identity::create(&unpaired, false)?;
        let server_config = server_config(&host, Profile::Lan)?;
        let server_signer = identity::load_signer(&host)?;
        let viewer_key = identity::load_public(&viewer.join(PUBLIC_KEY))?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let serve = tokio::spawn(async move {
            for paired in [true, false, true] {
                let (socket, _) = listener.accept().await?;
                let result = accept(
                    Box::new(socket),
                    server_config.clone(),
                    &server_signer,
                    &viewer_key,
                    Profile::Lan,
                )
                .await;
                match result {
                    Ok((mut stream, mode)) if paired => {
                        assert_eq!(mode, Mode::View);
                        let connection = stream.get_ref().1;
                        assert_eq!(
                            connection.negotiated_key_exchange_group().unwrap().name(),
                            rustls::NamedGroup::X25519MLKEM768
                        );
                        assert_eq!(
                            connection.negotiated_cipher_suite().unwrap().suite(),
                            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                        );
                        // When the client has the wrong host key it closes after reading the proof.
                        let _ = write_packet(&mut stream, &[protocol::APPROVED, mode as u8]).await;
                    }
                    Err(_) if !paired => {}
                    _ => anyhow::bail!("unexpected authentication result"),
                }
            }
            Ok::<_, anyhow::Error>(())
        });

        let trusted = Viewer::load(
            &viewer,
            &host.join(TLS_CERT),
            &host.join(PUBLIC_KEY),
            Profile::Lan,
        )?;
        let mut connection = trusted.connect(address, Mode::View).await?;
        assert!(await_approval(&mut connection, Mode::View).await?);
        let impostor = Viewer::load(
            &unpaired,
            &host.join(TLS_CERT),
            &host.join(PUBLIC_KEY),
            Profile::Lan,
        )?;
        assert!(impostor.connect(address, Mode::View).await.is_err());
        let wrong_pin = Viewer::load(
            &viewer,
            &host.join(TLS_CERT),
            &unpaired.join(PUBLIC_KEY),
            Profile::Lan,
        )?;
        assert!(wrong_pin.connect(address, Mode::View).await.is_err());
        serve.await??;
        Ok(())
    }
}
