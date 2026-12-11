//! Read-only Savanna light stream over HTTP/3 WebTransport.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;
use wtransport::endpoint::{IncomingSession, endpoint_side::Server};
use wtransport::{Endpoint, SendStream, ServerConfig, VarInt};

use crate::http_api::ChainApiService;
use crate::light_stream::{LightStream, PATH, error_frame, origin_allowed, parse_from};

const MAX_SESSIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Optional `[light_webtransport]` listener using an operator-provided TLS identity.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightWebTransportConfig {
    /// UDP socket for QUIC, e.g. `0.0.0.0:4433`.
    pub listen: SocketAddr,
    /// PEM leaf certificate followed by any intermediate certificates.
    pub certificate: PathBuf,
    /// Private key for the leaf certificate in PEM format.
    pub private_key: PathBuf,
    /// Optional HTTPS URL advertised to browsers by the discovery endpoint.
    pub public_url: Option<String>,
}

pub(crate) fn bind(config: &LightWebTransportConfig) -> Result<Endpoint<Server>> {
    if let Some(value) = &config.public_url {
        let url = reqwest::Url::parse(value).context("invalid light_webtransport.public_url")?;
        anyhow::ensure!(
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
    let mut tls = crate::pq_tls::build_hybrid_tls_server_config_from_files(
        &config.certificate,
        &config.private_key,
        false,
    )?;
    tls.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];
    let server = ServerConfig::builder()
        .with_bind_address(config.listen)
        .with_custom_tls(tls)
        .max_idle_timeout(Some(Duration::from_secs(30)))?
        .build();
    Endpoint::server(server).with_context(|| format!("binding WebTransport on {}", config.listen))
}

pub(crate) async fn serve(
    endpoint: Endpoint<Server>,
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
