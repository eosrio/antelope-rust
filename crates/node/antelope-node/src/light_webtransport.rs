//! Read-only Savanna light stream over HTTP/3 WebTransport.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use sha2::Digest;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use wtransport::endpoint::{IncomingSession, endpoint_side::Server};
use wtransport::{Endpoint, Identity, SendStream, ServerConfig, VarInt};

use crate::http_api::ChainApiService;
use crate::light_stream::{LightStream, PATH, error_frame, origin_allowed, parse_from};

const MAX_SESSIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CERTIFICATE_ROTATION_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const CERTIFICATE_ROTATION_RETRY: Duration = Duration::from_secs(60 * 60);

/// Optional `[light_webtransport]` listener with either operator PEMs or an ephemeral identity.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightWebTransportConfig {
    /// UDP socket for QUIC, e.g. `0.0.0.0:4433`.
    pub listen: SocketAddr,
    /// PEM leaf certificate followed by any intermediate certificates.
    pub certificate: Option<PathBuf>,
    /// Private key for the leaf certificate in PEM format.
    pub private_key: Option<PathBuf>,
    /// Generate and rotate a short-lived, in-memory certificate instead of loading PEM files.
    #[serde(default)]
    pub self_signed: bool,
    /// Optional HTTPS URL advertised to browsers by the discovery endpoint.
    pub public_url: Option<String>,
}

enum IdentityMode<'a> {
    Pem {
        certificate: &'a Path,
        private_key: &'a Path,
    },
    SelfSigned {
        host: String,
    },
}

impl LightWebTransportConfig {
    fn identity_mode(&self, discovery_enabled: bool) -> Result<IdentityMode<'_>> {
        let url = self
            .public_url
            .as_deref()
            .map(reqwest::Url::parse)
            .transpose()
            .context("invalid light_webtransport.public_url")?;
        if let Some(url) = &url {
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.path() == PATH,
                "light_webtransport.public_url must be the public HTTPS /v1/chain/light_stream URL"
            );
        }

        match (
            self.self_signed,
            self.certificate.as_deref(),
            self.private_key.as_deref(),
        ) {
            (false, Some(certificate), Some(private_key)) => Ok(IdentityMode::Pem {
                certificate,
                private_key,
            }),
            (false, _, _) => bail!("light_webtransport requires both certificate and private_key"),
            (true, None, None) => {
                let host = url
                    .as_ref()
                    .and_then(reqwest::Url::host_str)
                    .context("light_webtransport.self_signed requires public_url")?;
                ensure!(
                    discovery_enabled,
                    "light_webtransport.self_signed requires an HTTP discovery listener ([http].listen or --http-listen)"
                );
                // URL hosts retain IPv6 brackets; the SAN generator needs a bare IP address.
                let host = host
                    .strip_prefix('[')
                    .and_then(|ip| ip.strip_suffix(']'))
                    .unwrap_or(host);
                ensure!(
                    !host.contains('_') && rustls_pki_types::ServerName::try_from(host).is_ok(),
                    "light_webtransport.public_url must have a valid DNS hostname or IP address"
                );
                Ok(IdentityMode::SelfSigned {
                    host: host.trim_end_matches('.').to_owned(),
                })
            }
            (true, _, _) => {
                bail!(
                    "light_webtransport.self_signed cannot be combined with certificate or private_key"
                )
            }
        }
    }
}

pub(crate) struct Listener {
    endpoint: Endpoint<Server>,
    rotation: Option<CertificateRotation>,
}

impl Listener {
    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub(crate) fn certificate_sha256(&self) -> Option<watch::Receiver<String>> {
        self.rotation
            .as_ref()
            .map(|rotation| rotation.digest.subscribe())
    }
}

struct CertificateRotation {
    host: String,
    listen: SocketAddr,
    first_rotation: Instant,
    digest: watch::Sender<String>,
}

impl CertificateRotation {
    fn server_config(listen: SocketAddr, host: &str) -> Result<(ServerConfig, String)> {
        // wtransport generates an X.509 ECDSA P-256 leaf valid for exactly 14 days.
        let identity = Identity::self_signed([host]).context("generating WebTransport identity")?;
        let leaf = &identity.certificate_chain().as_slice()[0];
        let digest = hex::encode(sha2::Sha256::digest(leaf.der()));
        let config = ServerConfig::builder()
            .with_bind_address(listen)
            .with_identity(identity)
            .max_idle_timeout(Some(IDLE_TIMEOUT))?
            .build();
        Ok((config, digest))
    }

    fn reload(&self, endpoint: &Endpoint<Server>) -> Result<()> {
        let (config, digest) = Self::server_config(self.listen, &self.host)?;
        // Only new connections use the replacement; the bound socket and live sessions stay put.
        endpoint.reload_config(config, false)?;
        self.digest.send_replace(digest);
        Ok(())
    }

    async fn run(&self, endpoint: &Endpoint<Server>) {
        let mut next = self.first_rotation;
        loop {
            sleep_until(next).await;
            let delay = match self.reload(endpoint) {
                Ok(()) => {
                    tracing::info!("rotated self-signed WebTransport certificate");
                    CERTIFICATE_ROTATION_INTERVAL
                }
                Err(err) => {
                    tracing::warn!(%err, "WebTransport certificate rotation failed; keeping the installed identity");
                    CERTIFICATE_ROTATION_RETRY
                }
            };
            next = Instant::now() + delay;
        }
    }
}

pub(crate) fn bind(config: &LightWebTransportConfig, discovery_enabled: bool) -> Result<Listener> {
    let (server, rotation) = match config.identity_mode(discovery_enabled)? {
        IdentityMode::Pem {
            certificate,
            private_key,
        } => {
            let mut tls = crate::pq_tls::build_hybrid_tls_server_config_from_files(
                certificate,
                private_key,
                false,
            )?;
            tls.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];
            let server = ServerConfig::builder()
                .with_bind_address(config.listen)
                .with_custom_tls(tls)
                .max_idle_timeout(Some(IDLE_TIMEOUT))?
                .build();
            (server, None)
        }
        IdentityMode::SelfSigned { host } => {
            let (server, digest) = CertificateRotation::server_config(config.listen, &host)?;
            let rotation = CertificateRotation {
                host,
                listen: config.listen,
                first_rotation: Instant::now() + CERTIFICATE_ROTATION_INTERVAL,
                digest: watch::Sender::new(digest),
            };
            (server, Some(rotation))
        }
    };
    let endpoint = Endpoint::server(server)
        .with_context(|| format!("binding WebTransport on {}", config.listen))?;
    Ok(Listener { endpoint, rotation })
}

pub(crate) async fn serve(
    listener: Listener,
    service: Arc<dyn ChainApiService>,
    allowed_origin: Option<String>,
    progress_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) {
    let Listener { endpoint, rotation } = listener;
    let sessions = serve_sessions(
        &endpoint,
        service,
        allowed_origin,
        progress_timeout,
        shutdown,
    );
    if let Some(rotation) = rotation {
        tokio::select! {
            biased;
            () = rotation.run(&endpoint) => {}
            () = sessions => {}
        }
    } else {
        sessions.await;
    }
}

async fn serve_sessions(
    endpoint: &Endpoint<Server>,
    service: Arc<dyn ChainApiService>,
    allowed_origin: Option<String>,
    progress_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut sessions = JoinSet::new();
    while !*shutdown.borrow_and_update() {
        tokio::select! {
            biased;
            changed = shutdown.changed() => if changed.is_err() { break },
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            incoming = endpoint.accept() => {
                if sessions.len() >= MAX_SESSIONS {
                    incoming.refuse();
                    continue;
                }
                let service = Arc::clone(&service);
                let allowed_origin = allowed_origin.clone();
                sessions.spawn(async move {
                    if let Err(err) = handle_session(incoming, service, allowed_origin.as_deref(), progress_timeout).await {
                        tracing::debug!(%err, "WebTransport light stream ended");
                    }
                });
            }
        }
    }
    endpoint.close(VarInt::from_u32(0), b"node shutdown");
    sessions.shutdown().await;
}

async fn handle_session(
    incoming: IncomingSession,
    service: Arc<dyn ChainApiService>,
    allowed_origin: Option<&str>,
    progress_timeout: Duration,
) -> Result<()> {
    let request = timeout(HANDSHAKE_TIMEOUT, incoming).await??;
    if !origin_allowed(request.origin(), request.authority(), allowed_origin) {
        timeout(HANDSHAKE_TIMEOUT, request.forbidden()).await?;
        return Ok(());
    }
    let target = request.path();
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    if path != PATH {
        timeout(HANDSHAKE_TIMEOUT, request.not_found()).await?;
        return Ok(());
    }
    let from = parse_from(query);
    let connection = timeout(HANDSHAKE_TIMEOUT, request.accept()).await??;
    let mut output = timeout(HANDSHAKE_TIMEOUT, async {
        Ok::<_, anyhow::Error>(connection.open_uni().await?.await?)
    })
    .await??;

    let open = match from {
        Ok(height) => timeout(progress_timeout, LightStream::open(service, height)).await?,
        Err(err) => Err(err),
    };
    match open {
        Ok(mut source) => loop {
            let frame = tokio::select! {
                _ = connection.closed() => return Ok(()),
                frame = timeout(progress_timeout, source.next_frame()) => match frame {
                    Ok(result) => result,
                    // Clean EOF lets the client resume from its last verified height.
                    Err(_) => break,
                },
            };
            match frame {
                Ok(value) => write_frame(&mut output, &value).await?,
                Err(err) => {
                    write_frame(&mut output, &error_frame(&err)).await?;
                    break;
                }
            }
        },
        Err(err) => write_frame(&mut output, &error_frame(&err)).await?,
    }
    timeout(WRITE_TIMEOUT, output.finish()).await??;
    Ok(())
}

async fn write_frame(stream: &mut SendStream, value: &serde_json::Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    timeout(WRITE_TIMEOUT, stream.write_all(&bytes)).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{SHA256, digest};
    use rustls_pki_types::{CertificateDer, ServerName};
    use wtransport::endpoint::endpoint_side::Client;
    use wtransport::{ClientConfig, Connection, tls::Sha256Digest};

    fn config(settings: &str) -> LightWebTransportConfig {
        toml::from_str(&format!("listen = '127.0.0.1:0'\n{settings}")).unwrap()
    }

    #[test]
    fn webtransport_rejects_invalid_identity_and_discovery_config() {
        let endpoint = "public_url = 'https://node.example:4433/v1/chain/light_stream'";
        for pem in ["", "certificate = 'cert.pem'", "private_key = 'key.pem'"] {
            let err = bind(&config(pem), false)
                .err()
                .expect("incomplete PEM pair");
            assert!(
                err.to_string()
                    .contains("requires both certificate and private_key"),
                "{pem}: {err}"
            );
        }
        for pem in [
            "certificate = 'cert.pem'",
            "private_key = 'key.pem'",
            "certificate = 'cert.pem'\nprivate_key = 'key.pem'",
        ] {
            let settings = format!("self_signed = true\n{endpoint}\n{pem}");
            let err = bind(&config(&settings), true)
                .err()
                .expect("mutually exclusive modes");
            assert!(
                err.to_string().contains("cannot be combined"),
                "{settings}: {err}"
            );
        }
        for (settings, discovery_enabled, expected) in [
            ("self_signed = true".into(), true, "requires public_url"),
            (
                format!("self_signed = true\n{endpoint}"),
                false,
                "requires an HTTP discovery listener",
            ),
        ] {
            let err = bind(&config(&settings), discovery_enabled)
                .err()
                .expect("missing discovery configuration");
            assert!(err.to_string().contains(expected), "{settings}: {err}");
        }
        for url in [
            "http://node.example/v1/chain/light_stream",
            "https://user@node.example/v1/chain/light_stream",
            "https://node.example/v1/chain/light_stream?from=100",
            "https://node.example/v1/chain/light_stream#fragment",
            "https://node.example/v1/chain/get_light_stream_info",
            "https://*.example/v1/chain/light_stream",
        ] {
            let settings = format!("self_signed = true\npublic_url = '{url}'");
            let err = bind(&config(&settings), true)
                .err()
                .expect("invalid public_url");
            assert!(err.to_string().contains("public_url"), "{url}: {err}");
        }
    }

    fn client(pin: &str) -> Endpoint<Client> {
        let pin = Sha256Digest::new(hex::decode(pin).unwrap().try_into().unwrap());
        Endpoint::client(
            ClientConfig::builder()
                .with_bind_default()
                .with_server_certificate_hashes([pin])
                .build(),
        )
        .unwrap()
    }

    async fn accept(endpoint: &Endpoint<Server>) -> Result<Connection> {
        Ok(endpoint.accept().await.await?.accept().await?)
    }

    fn assert_leaf(conn: &Connection, pin: &str) {
        let chain = conn.peer_identity().expect("server leaf certificate");
        let leaf = &chain.as_slice()[0];
        assert_eq!(pin, hex::encode(digest(&SHA256, leaf.der()).as_ref()));
        // The SAN comes from the advertised URL, not the socket's loopback bind address.
        let der = CertificateDer::from(leaf.der());
        let parsed = rustls::server::ParsedCertificate::try_from(&der).unwrap();
        rustls::client::verify_server_name(&parsed, &ServerName::try_from("::1").unwrap()).unwrap();
    }

    #[tokio::test]
    async fn self_signed_webtransport_rotates_leaf_without_dropping_existing_session() {
        let listener = bind(
            &config("self_signed = true\npublic_url = 'https://[::1]:4433/v1/chain/light_stream'"),
            true,
        )
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("https://{addr}{PATH}");
        let mut published = listener.certificate_sha256().unwrap();
        let old_pin = published.borrow_and_update().clone();
        let old_client = client(&old_pin);

        timeout(Duration::from_secs(5), async {
            let (old_conn, old_server_conn) = tokio::try_join!(
                async { Ok(old_client.connect(&url).await?) },
                accept(&listener.endpoint),
            )
            .unwrap();
            assert_leaf(&old_conn, &old_pin);

            let mut rotation = listener.rotation.unwrap();
            // Run the real rotation loop, but make its first renewal due now rather than in a week.
            rotation.first_rotation = Instant::now();
            tokio::select! {
                () = rotation.run(&listener.endpoint) => panic!("rotation loop exited"),
                changed = published.changed() => changed.unwrap(),
            }
            let new_pin = published.borrow().clone();
            assert_ne!(new_pin, old_pin);
            assert_eq!(listener.endpoint.local_addr().unwrap(), addr);

            let new_client = client(&new_pin);
            let (new_conn, _new_server_conn) = tokio::try_join!(
                async { Ok(new_client.connect(&url).await?) },
                accept(&listener.endpoint),
            )
            .unwrap();
            assert_leaf(&new_conn, &new_pin);

            // Traffic on the original authenticated session still works after the new handshake.
            let message = b"still connected";
            let send = async {
                let mut stream = old_conn.open_uni().await.unwrap().await.unwrap();
                stream.write_all(message).await.unwrap();
                stream.finish().await.unwrap();
            };
            let receive = async {
                let mut stream = old_server_conn.accept_uni().await.unwrap();
                let mut received = [0; 15];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, message);
            };
            tokio::join!(send, receive);
        })
        .await
        .expect("loopback WebTransport handshakes, rotation and session traffic");
    }
}
