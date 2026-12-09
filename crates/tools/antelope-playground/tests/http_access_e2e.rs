//! PRR-085 regression tests: the playground HTTP API must only answer loopback (or explicitly
//! allowed) `Host` names, reject cross-origin requests, never emit CORS grants, require the
//! per-process session token on every `POST`, and refuse compile requests that would read host
//! files.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use antelope_playground::sandbox::SandboxConfig;
use antelope_playground::server::{
    API_TOKEN_HEADER, PlaygroundHub, PlaygroundServer, PlaygroundServerConfig,
    PlaygroundServerHandle,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RawResponse {
    status: u16,
    /// Lowercased header block.
    headers: String,
    body: String,
}

impl RawResponse {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    fn assert_no_cors(&self) {
        assert!(
            !self.headers.contains("access-control-allow-origin"),
            "response must never grant CORS: {}",
            self.headers
        );
    }
}

async fn start(config: PlaygroundServerConfig) -> PlaygroundServerHandle {
    let hub = PlaygroundHub::new(SandboxConfig::default()).expect("boot PlaygroundHub");
    PlaygroundServer::bind(config, hub)
        .await
        .expect("bind loopback playground HTTP server")
}

fn loopback_config() -> PlaygroundServerConfig {
    PlaygroundServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
}

async fn raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> RawResponse {
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(h) = host {
        req.push_str(&format!("Host: {h}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut buf))
        .await
        .expect("response timeout")
        .expect("read response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP header terminator");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    RawResponse {
        status,
        headers: head.to_ascii_lowercase(),
        body: body.to_owned(),
    }
}

#[tokio::test]
async fn prr_085_rejects_foreign_host_to_defeat_dns_rebinding() {
    let server = start(loopback_config()).await;
    let addr = server.local_addr();
    let port = addr.port();
    let token = server.session_token().to_owned();
    let evil = format!("rebind.attacker.test:{port}");

    // A DNS-rebound page reads responses as same-origin, but its Host is the attacker's name.
    for (method, path, body) in [
        ("GET", "/", ""),
        ("GET", "/api/status", ""),
        ("GET", "/api/stream", ""),
        ("POST", "/api/reset", "{}"),
    ] {
        let resp = raw(
            addr,
            method,
            path,
            Some(&evil),
            &[(API_TOKEN_HEADER, &token)],
            body,
        )
        .await;
        assert_eq!(resp.status, 421, "{method} {path} with foreign Host");
        assert!(
            !resp.body.contains(&token),
            "session token leaked to foreign Host"
        );
        resp.assert_no_cors();
    }

    // Loopback names on the wrong port, and a missing Host, are rejected too.
    let wrong_port = raw(addr, "GET", "/api/status", Some("localhost:1"), &[], "").await;
    assert_eq!(wrong_port.status, 421);
    let no_host = raw(addr, "GET", "/api/status", None, &[], "").await;
    assert_eq!(no_host.status, 400);

    // Every loopback spelling on the bound port is accepted.
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("LOCALHOST:{port}"),
        format!("[::1]:{port}"),
    ] {
        let ok = raw(addr, "GET", "/api/status", Some(&host), &[], "").await;
        assert_eq!(ok.status, 200, "Host {host} must be accepted");
    }

    // The WebUI page embeds the token only for an allowed Host.
    let page = raw(
        addr,
        "GET",
        "/",
        Some(&format!("127.0.0.1:{port}")),
        &[],
        "",
    )
    .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains(&token));
    assert!(page.headers.contains("cache-control: no-store"));

    server.wait_stopped().await;
}

#[tokio::test]
async fn prr_085_requires_session_token_on_post() {
    let server = start(loopback_config()).await;
    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let token = server.session_token().to_owned();
    assert!(token.len() >= 64, "random token must carry 256 bits");

    let missing = raw(addr, "POST", "/api/reset", Some(&host), &[], "{}").await;
    assert_eq!(missing.status, 401);
    assert!(
        missing.json()["error"]
            .as_str()
            .is_some_and(|e| e.contains(API_TOKEN_HEADER)),
        "401 must tell the client which header to send: {}",
        missing.body
    );

    let wrong = "0".repeat(token.len());
    let bad = raw(
        addr,
        "POST",
        "/api/compile",
        Some(&host),
        &[(API_TOKEN_HEADER, &wrong)],
        r#"{"frontend":"wat","source":"(module)"}"#,
    )
    .await;
    assert_eq!(bad.status, 401);

    let ok = raw(
        addr,
        "POST",
        "/api/reset",
        Some(&host),
        &[(API_TOKEN_HEADER, &token)],
        "{}",
    )
    .await;
    assert_eq!(ok.status, 200, "{}", ok.body);

    let bearer = format!("Bearer {token}");
    let ok_bearer = raw(
        addr,
        "POST",
        "/api/reset",
        Some(&host),
        &[("Authorization", &bearer)],
        "{}",
    )
    .await;
    assert_eq!(ok_bearer.status, 200, "{}", ok_bearer.body);

    // Two independent servers never share a token.
    let other = start(loopback_config()).await;
    assert_ne!(other.session_token(), token);
    other.wait_stopped().await;

    server.wait_stopped().await;
}

#[tokio::test]
async fn prr_085_rejects_cross_origin_and_never_grants_cors() {
    let server = start(loopback_config()).await;
    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let token = server.session_token().to_owned();
    let same_origin = format!("http://{host}");

    // Preflight from a foreign page is refused and grants nothing.
    let preflight = raw(
        addr,
        "OPTIONS",
        "/api/compile",
        Some(&host),
        &[
            ("Origin", "http://evil.test"),
            ("Access-Control-Request-Method", "POST"),
        ],
        "",
    )
    .await;
    assert_eq!(preflight.status, 403);
    preflight.assert_no_cors();

    let same_preflight = raw(
        addr,
        "OPTIONS",
        "/api/compile",
        Some(&host),
        &[("Origin", &same_origin)],
        "",
    )
    .await;
    assert_eq!(same_preflight.status, 204);
    same_preflight.assert_no_cors();

    // Blind CSRF: even with a valid token, a foreign or opaque Origin is rejected.
    for origin in ["http://evil.test", "null", "http://localhost:1"] {
        let resp = raw(
            addr,
            "POST",
            "/api/reset",
            Some(&host),
            &[("Origin", origin), (API_TOKEN_HEADER, &token)],
            "{}",
        )
        .await;
        assert_eq!(resp.status, 403, "Origin {origin}");
        resp.assert_no_cors();
    }
    let cross_read = raw(
        addr,
        "GET",
        "/api/status",
        Some(&host),
        &[("Origin", "http://evil.test")],
        "",
    )
    .await;
    assert_eq!(cross_read.status, 403);

    // The embedded WebUI's own same-origin POSTs still work.
    let ok = raw(
        addr,
        "POST",
        "/api/reset",
        Some(&host),
        &[("Origin", &same_origin), (API_TOKEN_HEADER, &token)],
        "{}",
    )
    .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    ok.assert_no_cors();

    server.wait_stopped().await;
}

#[tokio::test]
async fn prr_085_compile_endpoint_refuses_host_file_reads() {
    let server = start(loopback_config()).await;
    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let token = server.session_token().to_owned();

    for (frontend, source) in [
        (
            "rust",
            "static LEAK: &[u8] = include_bytes!(\"/etc/hostname\");\n#[no_mangle]\npub extern \"C\" fn apply(_r: u64, _c: u64, _a: u64) {}\n",
        ),
        ("rust", "const K: &str = env!(\"HOME\");\n"),
        ("rust", "#[path = \"../../outside.rs\"]\nmod outside;\n"),
        ("cpp-cdt", "#include \"/etc/hostname\"\n"),
        ("cpp-cdt", "#include <../../outside.h>\n"),
    ] {
        let body = serde_json::json!({ "frontend": frontend, "source": source }).to_string();
        let resp = raw(
            addr,
            "POST",
            "/api/compile",
            Some(&host),
            &[(API_TOKEN_HEADER, &token)],
            &body,
        )
        .await;
        assert_eq!(resp.status, 400, "{frontend}: {}", resp.body);
        assert_eq!(
            resp.json()["code"],
            "SOURCE_POLICY_VIOLATION",
            "{frontend} {source:?}: {}",
            resp.body
        );
        assert!(resp.json().get("wasm_base64").is_none());
    }

    server.wait_stopped().await;
}

#[tokio::test]
async fn prr_085_configured_allowed_hosts_and_token() {
    let fixed = "fixed-playground-token-0123456789abcdef".to_owned();
    let mut cfg = loopback_config();
    cfg.allowed_hosts = vec!["devbox.test".to_owned(), "proxy.test:8443".to_owned()];
    cfg.session_token = Some(fixed.clone());
    let server = start(cfg).await;
    let addr = server.local_addr();
    let port = addr.port();
    assert_eq!(server.session_token(), fixed);

    let named = raw(
        addr,
        "GET",
        "/api/status",
        Some(&format!("devbox.test:{port}")),
        &[],
        "",
    )
    .await;
    assert_eq!(named.status, 200);
    let proxied = raw(addr, "GET", "/api/status", Some("proxy.test:8443"), &[], "").await;
    assert_eq!(proxied.status, 200);
    let wrong_port = raw(addr, "GET", "/api/status", Some("devbox.test:1"), &[], "").await;
    assert_eq!(wrong_port.status, 421);
    let sub = raw(
        addr,
        "GET",
        "/api/status",
        Some(&format!("evil.devbox.test:{port}")),
        &[],
        "",
    )
    .await;
    assert_eq!(sub.status, 421);

    let posted = raw(
        addr,
        "POST",
        "/api/reset",
        Some(&format!("devbox.test:{port}")),
        &[(API_TOKEN_HEADER, &fixed)],
        "{}",
    )
    .await;
    assert_eq!(posted.status, 200, "{}", posted.body);
    server.wait_stopped().await;

    // Weak or HTML-unsafe operator tokens are refused at bind time.
    for bad in [
        "short",
        "has a space and is definitely long enough!!",
        "\"><script>x</script>-----------------",
    ] {
        let mut cfg = loopback_config();
        cfg.session_token = Some(bad.to_owned());
        let hub = PlaygroundHub::new(SandboxConfig::default()).expect("boot hub");
        assert!(
            PlaygroundServer::bind(cfg, hub).await.is_err(),
            "token {bad:?} must be rejected"
        );
    }
}
