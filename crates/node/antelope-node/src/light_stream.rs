//! Finalized Savanna headers for browser transports. Each subscriber has only a cursor;
//! the chain writer publishes a height and consumers load exact RPC payloads on demand.

use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::time::timeout;

use crate::http_api::{
    ApiError, BlockLookup, ChainApiService, LightBootstrapLookup, block_header_json,
};
use crate::ship_server::{
    WS_OP_CLOSE, WS_OP_PING, WS_OP_PONG, WS_OP_TEXT, WsFrameReader, WsInboundMessage,
    compute_websocket_accept, write_ws_frame,
};

/// Path shared by both light-client streaming transports.
pub const PATH: &str = "/v1/chain/light_stream";
/// Bound replay work per subscription even if a fast archive retains years of history.
const MAX_REPLAY_BLOCKS: u32 = 1_000_000;
const MAX_FUTURE_BLOCKS: u32 = 1_000;
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_PING_INTERVAL: Duration = Duration::from_secs(10);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const WS_REPLAY_FRAMES: usize = 128;
const WS_REPLAY_BYTES: usize = 2 * 1024 * 1024;

// Bound archive reads across transports. A worker retains its permit if its client disconnects.
static ARCHIVE_READS: Semaphore = Semaphore::const_new(8);

async fn read_archive(
    read: impl FnOnce() -> Result<Value, ApiError> + Send + 'static,
) -> Result<Value, ApiError> {
    let permit = ARCHIVE_READS
        .acquire()
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read()
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?
}

/// Parse an optional inclusive resume height.
pub fn parse_from(query: Option<&str>) -> Result<Option<u32>, ApiError> {
    let Some(query) = query else { return Ok(None) };
    let Some(value) = query.strip_prefix("from=") else {
        return Err(ApiError::BadRequest("expected ?from=<next block>".into()));
    };
    value
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0 && value.bytes().all(|b| b.is_ascii_digit()))
        .map(Some)
        .ok_or_else(|| ApiError::BadRequest("from must be a positive block number".into()))
}

/// A terminal stream error. Receivers keep their own last verified height.
#[must_use]
pub fn error_frame(error: &ApiError) -> Value {
    json!({"type":"error","error":error.to_string()})
}

pub(crate) fn require_supported(service: &dyn ChainApiService) -> Result<(), ApiError> {
    if !service.supports_light_stream() {
        return Err(ApiError::NotFound(
            "finalized light stream is unavailable".into(),
        ));
    }
    Ok(())
}

/// One ordered stream shared by WebSocket and WebTransport.
pub struct LightStream {
    service: Arc<dyn ChainApiService>,
    finalized: watch::Receiver<u32>,
    next: u64,
    bootstrap: Option<Value>,
}

impl LightStream {
    /// Subscribe before reading the initial height to retain concurrent finality notifications.
    pub async fn open(
        service: Arc<dyn ChainApiService>,
        from: Option<u32>,
    ) -> Result<Self, ApiError> {
        require_supported(service.as_ref())?;
        let finalized = service
            .subscribe_finalized()
            .ok_or_else(|| ApiError::BadRequest("finalized light stream is unavailable".into()))?;
        let tip = *finalized.borrow();
        let (next, bootstrap) = if let Some(n) = from {
            if n == 0 {
                return Err(ApiError::BadRequest(
                    "from must be a positive block number".into(),
                ));
            }
            if n > tip.saturating_add(MAX_FUTURE_BLOCKS) {
                return Err(ApiError::BadRequest(format!(
                    "resume height {n} exceeds the {MAX_FUTURE_BLOCKS}-block lookahead at finalized tip {tip}"
                )));
            }
            // Another operator may have advanced this client's verified cursor beyond our LIB.
            // Leave the subscription parked on the watch until our finality catches up.
            (u64::from(n), None)
        } else {
            let source = Arc::clone(&service);
            let data = read_archive(move || {
                let bootstrap = source
                    .get_light_bootstrap(LightBootstrapLookup::Block(BlockLookup::Num(tip)))?;
                if bootstrap.block_num != tip {
                    return Err(ApiError::Internal(
                        "bootstrap height differs from finalized tip".into(),
                    ));
                }
                serde_json::to_value(bootstrap).map_err(|e| ApiError::Internal(e.to_string()))
            })
            .await?;
            (
                u64::from(tip) + 1,
                Some(json!({"type":"bootstrap","data":data})),
            )
        };
        Ok(Self {
            service,
            finalized,
            next,
            bootstrap,
        })
    }

    /// Emit a bootstrap (on fresh connections) or the next consecutive finalized header.
    pub async fn next_frame(&mut self) -> Result<Value, ApiError> {
        if let Some(bootstrap) = self.bootstrap.take() {
            return Ok(bootstrap);
        }
        let n = u32::try_from(self.next)
            .map_err(|_| ApiError::BadRequest("end of block number range".into()))?;
        loop {
            let tip = *self.finalized.borrow_and_update();
            if n <= tip {
                if tip - n >= MAX_REPLAY_BLOCKS {
                    return Err(ApiError::UnknownBlock(format!(
                        "block {n} exceeds the replay window at {tip}"
                    )));
                }
                break;
            }
            self.finalized
                .changed()
                .await
                .map_err(|_| ApiError::Internal("finality stream closed".into()))?;
        }
        let service = Arc::clone(&self.service);
        let header =
            read_archive(move || block_header_json(service.as_ref(), BlockLookup::Num(n), true))
                .await?;
        if header["block_num"].as_u64() != Some(u64::from(n)) {
            return Err(ApiError::Internal(format!(
                "unexpected header height for {n}"
            )));
        }
        self.next += 1;
        Ok(json!({"type":"header","data":header}))
    }
}

/// Match browser origins on both transports. Native clients can omit Origin.
pub(crate) fn origin_allowed(
    origin: Option<&str>,
    authority: &str,
    allowed_origin: Option<&str>,
) -> bool {
    let Some(origin) = origin else { return true };
    let host = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"));
    allowed_origin == Some("*")
        || allowed_origin == Some(origin)
        || host.is_some_and(|h| h.eq_ignore_ascii_case(authority))
}

pub(crate) struct Upgrade {
    accept: String,
    from: Option<u32>,
}

impl Upgrade {
    pub(crate) fn parse(
        headers: &str,
        query: Option<&str>,
        allowed_origin: Option<&str>,
    ) -> Result<Self, ApiError> {
        let mut key = None;
        let mut version = None;
        let mut origin = None;
        let mut host = None;
        let mut websocket = false;
        let mut connection_upgrade = false;
        for (name, raw) in headers.lines().skip(1).filter_map(|l| l.split_once(':')) {
            let value = raw.trim();
            let slot = if name.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                &mut key
            } else if name.eq_ignore_ascii_case("Sec-WebSocket-Version") {
                &mut version
            } else if name.eq_ignore_ascii_case("Origin") {
                &mut origin
            } else if name.eq_ignore_ascii_case("Host") {
                &mut host
            } else {
                if name.eq_ignore_ascii_case("Upgrade") {
                    websocket |= value.eq_ignore_ascii_case("websocket");
                }
                if name.eq_ignore_ascii_case("Connection") {
                    connection_upgrade |= value
                        .split(',')
                        .any(|v| v.trim().eq_ignore_ascii_case("upgrade"));
                }
                continue;
            };
            if slot.replace(value).is_some() {
                return Err(ApiError::BadRequest(
                    "duplicate WebSocket handshake header".into(),
                ));
            }
        }
        let Some(key) =
            key.filter(|s| s.len() == 24 && BASE64.decode(s).is_ok_and(|b| b.len() == 16))
        else {
            return Err(ApiError::BadRequest("invalid Sec-WebSocket-Key".into()));
        };
        if !websocket || !connection_upgrade || version != Some("13") || host.is_none() {
            return Err(ApiError::BadRequest(
                "expected an RFC 6455 WebSocket upgrade".into(),
            ));
        }
        if !origin_allowed(origin, host.unwrap_or_default(), allowed_origin) {
            return Err(ApiError::Forbidden(
                "WebSocket origin is not allowed".into(),
            ));
        }
        Ok(Self {
            accept: compute_websocket_accept(key),
            from: parse_from(query)?,
        })
    }
}

async fn send<W: AsyncWrite + Unpin>(writer: &Mutex<W>, opcode: u8, data: &[u8]) -> bool {
    timeout(WS_WRITE_TIMEOUT, async {
        write_ws_frame(&mut *writer.lock().await, opcode, data, None).await
    })
    .await
    .is_ok_and(|r| r.is_ok())
}

async fn supervise_peer<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: WsFrameReader<R>,
    writer: &Mutex<W>,
    ping_interval: Duration,
    idle_timeout: Duration,
) {
    let (activity, mut observed) = watch::channel(());
    let receive = async {
        while let Ok(message) = reader.read_message().await {
            match message {
                WsInboundMessage::Ping(payload) => {
                    activity.send_replace(());
                    if !send(writer, WS_OP_PONG, &payload).await {
                        break;
                    }
                }
                WsInboundMessage::Pong(_) => {
                    activity.send_replace(());
                }
                WsInboundMessage::Close => {
                    send(writer, WS_OP_CLOSE, &[]).await;
                    break;
                }
                _ => {
                    send(writer, WS_OP_CLOSE, &1003u16.to_be_bytes()).await;
                    break;
                }
            }
        }
    };
    let heartbeat = async {
        loop {
            tokio::time::sleep(ping_interval).await;
            if !send(writer, WS_OP_PING, &[]).await {
                break;
            }
        }
    };
    let inactivity =
        async { while matches!(timeout(idle_timeout, observed.changed()).await, Ok(Ok(()))) {} };
    // Keep the read future alive across heartbeat ticks: it may have a partial frame.
    tokio::select! {
        _ = receive => {}
        _ = heartbeat => {}
        _ = inactivity => {}
    }
}

pub(crate) async fn serve_websocket(
    mut socket: TcpStream,
    buffered: Vec<u8>,
    upgrade: Upgrade,
    service: Arc<dyn ChainApiService>,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        upgrade.accept
    );
    if !timeout(WS_WRITE_TIMEOUT, socket.write_all(response.as_bytes()))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return;
    }
    let (read, write) = socket.into_split();
    let writer = Mutex::new(write);
    let reader = WsFrameReader::new(std::io::Cursor::new(buffered).chain(read), true, 1024);
    let control = supervise_peer(reader, &writer, WS_PING_INTERVAL, WS_IDLE_TIMEOUT);
    let publish = async {
        let result: Result<(), ApiError> = async {
            let mut stream = LightStream::open(service, upgrade.from).await?;
            let mut replay_frames = 0;
            let mut replay_bytes = 0usize;
            loop {
                let frame = stream.next_frame().await?.to_string();
                if !send(&writer, WS_OP_TEXT, frame.as_bytes()).await {
                    return Ok(());
                }
                // Classic browser WebSocket cannot backpressure a fast archival sender while
                // the verifier is busy. A clean WS close follows all preceding messages in
                // order, so the client can drain them before reconnecting from its verified head.
                if stream.next <= u64::from(*stream.finalized.borrow()) {
                    replay_frames += 1;
                    replay_bytes += frame.len();
                    if replay_frames >= WS_REPLAY_FRAMES || replay_bytes >= WS_REPLAY_BYTES {
                        send(&writer, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
                        return Ok(());
                    }
                } else {
                    replay_frames = 0;
                    replay_bytes = 0;
                }
            }
        }
        .await;
        if let Err(error) = result {
            let frame = error_frame(&error).to_string();
            if send(&writer, WS_OP_TEXT, frame.as_bytes()).await {
                send(&writer, WS_OP_CLOSE, &1000u16.to_be_bytes()).await;
            }
        }
    };
    tokio::select! {
        _ = shutdown.changed() => {}
        _ = control => {}
        _ = publish => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn light_stream_heartbeat_keeps_responsive_peer_then_expires_idle_peer() {
        let (client, server) = tokio::io::duplex(4096);
        let (server_read, server_write) = tokio::io::split(server);
        let idle = Duration::from_millis(200);
        let task = tokio::spawn(async move {
            supervise_peer(
                WsFrameReader::new(server_read, true, 1024),
                &Mutex::new(server_write),
                Duration::from_millis(20),
                idle,
            )
            .await;
        });
        let (client_read, mut client_write) = tokio::io::split(client);
        let mut reader = WsFrameReader::new(client_read, false, 1024);
        let started = tokio::time::Instant::now();
        timeout(Duration::from_secs(2), async {
            while started.elapsed() <= idle {
                let WsInboundMessage::Ping(data) = reader.read_message().await.unwrap() else {
                    panic!("expected server heartbeat");
                };
                write_ws_frame(&mut client_write, WS_OP_PONG, &data, Some([0; 4]))
                    .await
                    .unwrap();
            }
            assert!(!task.is_finished());
            // Keep the socket open but stop responding. The server session must release its slot.
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn light_stream_resume_and_origin_policy() {
        assert_eq!(parse_from(None).unwrap(), None);
        assert_eq!(parse_from(Some("from=42")).unwrap(), Some(42));
        for invalid in [
            "from=0",
            "from=+42",
            "from=7&from=9",
            "from=4294967296",
            "block=2",
        ] {
            assert!(parse_from(Some(invalid)).is_err(), "{invalid}");
        }
        assert!(origin_allowed(None, "rpc.example.org", None));
        assert!(origin_allowed(
            Some("https://rpc.example.org"),
            "rpc.example.org",
            None
        ));
        assert!(!origin_allowed(
            Some("https://example.org"),
            "rpc.example.org",
            None
        ));
        assert!(origin_allowed(
            Some("https://example.org"),
            "rpc.example.org",
            Some("https://example.org")
        ));
    }
}
