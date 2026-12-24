use std::time::Duration;

use hvproxy_proto::consts::MAX_UPSTREAM_RESPONSE_HEADER;
use hvproxy_proto::tunnel::TunnelRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::store::validate_upstream_proxy;

/// Where the host opens outbound connections for tunnel targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    Direct,
    HttpProxy { host: String, port: u16 },
}

/// Failure to establish an outbound connection for a tunnel request.
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectError {
    Timeout,
    Failed(String),
}

/// Validates an upstream proxy URL and returns its host and port.
pub fn parse_upstream_proxy(s: &str) -> Result<(String, u16), String> {
    validate_upstream_proxy(s)?;
    let url = url::Url::parse(s).map_err(|e| format!("invalid upstream_proxy {s:?}: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("upstream_proxy {s:?} has no host"))?
        .to_string();
    let port = url
        .port()
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("upstream_proxy {s:?} must specify a non-zero port"))?;
    Ok((host, port))
}

/// Selects the upstream for a tunnel request: agent value wins, then host default.
pub fn select_upstream(
    agent_upstream: Option<&str>,
    host_default: Option<&str>,
) -> Result<Upstream, String> {
    match agent_upstream.or(host_default) {
        None => Ok(Upstream::Direct),
        Some(raw) => {
            let (host, port) = parse_upstream_proxy(raw)?;
            Ok(Upstream::HttpProxy { host, port })
        }
    }
}

/// Builds the HTTP CONNECT request sent to an upstream proxy.
pub fn build_proxy_connect_request(req: &TunnelRequest) -> Vec<u8> {
    let target = req.host_port_string();
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes()
}

/// Parses the status code from an HTTP proxy CONNECT response header.
pub fn parse_proxy_connect_response(head: &[u8]) -> Result<u16, String> {
    let text = std::str::from_utf8(head)
        .map_err(|_| "upstream response header is not valid UTF-8".to_string())?;
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| "upstream response has no status line".to_string())?;
    let mut parts = first_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "upstream response has no status line".to_string())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("invalid upstream status line: {first_line:?}"));
    }
    let code = parts
        .next()
        .ok_or_else(|| format!("upstream status line missing code: {first_line:?}"))?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid upstream status code: {code:?}"));
    }
    code.parse::<u16>()
        .map_err(|_| format!("invalid upstream status code: {code:?}"))
}

/// Connects to a tunnel target, directly or through an HTTP proxy.
pub async fn connect_target(
    req: &TunnelRequest,
    agent_upstream: Option<&str>,
    host_default: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream, ConnectError> {
    let attempt = async {
        let upstream = select_upstream(agent_upstream, host_default)?;
        match upstream {
            Upstream::Direct => connect_direct(req).await,
            Upstream::HttpProxy { host, port } => connect_via_proxy(req, &host, port).await,
        }
    };
    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(ConnectError::Failed(e)),
        Err(_) => Err(ConnectError::Timeout),
    }
}

async fn connect_direct(req: &TunnelRequest) -> Result<TcpStream, String> {
    let host = req.target_host();
    TcpStream::connect((host.as_str(), req.port))
        .await
        .map_err(|e| e.to_string())
}

async fn connect_via_proxy(
    req: &TunnelRequest,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| e.to_string())?;
    let request = build_proxy_connect_request(req);
    stream
        .write_all(&request)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut head = Vec::new();
    loop {
        if head.len() >= MAX_UPSTREAM_RESPONSE_HEADER {
            return Err(format!(
                "upstream response header exceeds {MAX_UPSTREAM_RESPONSE_HEADER} bytes"
            ));
        }
        let b = stream.read_u8().await.map_err(|e| e.to_string())?;
        head.push(b);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let code = parse_proxy_connect_response(&head)?;
    if (200..=299).contains(&code) {
        Ok(stream)
    } else {
        Err(format!("upstream status {code}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvproxy_proto::tunnel::TunnelAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn upstream_selection_and_parsing() {
        assert_eq!(
            parse_upstream_proxy("http://127.0.0.1:3128").unwrap(),
            ("127.0.0.1".to_string(), 3128)
        );
        assert!(parse_upstream_proxy("socks5://h:1").is_err());
        assert_eq!(select_upstream(None, None).unwrap(), Upstream::Direct);
        assert_eq!(
            select_upstream(Some("http://a:1"), Some("http://b:2")).unwrap(),
            Upstream::HttpProxy {
                host: "a".into(),
                port: 1
            }
        );
        assert_eq!(
            select_upstream(None, Some("http://b:2")).unwrap(),
            Upstream::HttpProxy {
                host: "b".into(),
                port: 2
            }
        );
        assert!(select_upstream(Some("bad"), None).is_err());
    }

    #[test]
    fn connect_request_and_response_parsing() {
        let req = TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 443).unwrap();
        assert_eq!(
            build_proxy_connect_request(&req),
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".to_vec()
        );
        let req6 = TunnelRequest::new(
            TunnelAddr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            8443,
        )
        .unwrap();
        assert!(String::from_utf8(build_proxy_connect_request(&req6))
            .unwrap()
            .starts_with("CONNECT [::1]:8443 HTTP/1.1\r\n"));
        assert_eq!(
            parse_proxy_connect_response(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap(),
            200
        );
        assert_eq!(
            parse_proxy_connect_response(b"HTTP/1.0 407 Proxy Authentication Required\r\n\r\n")
                .unwrap(),
            407
        );
        assert!(parse_proxy_connect_response(b"garbage").is_err());
    }

    #[tokio::test]
    async fn direct_connect_to_local_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let req = TunnelRequest::new(TunnelAddr::Ipv4([127, 0, 0, 1]), port).unwrap();
        let stream = connect_target(&req, None, None, Duration::from_secs(2))
            .await
            .unwrap();
        let _peer = l.accept().await.unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn http_proxy_connect_rejects_non_2xx_and_accepts_2xx() {
        // 假代理：读请求头直到 \r\n\r\n，记录首行；首次回 407，第二次回 200 后回显 4 字节
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pport = l.local_addr().unwrap().port();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            for reply in [
                &b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n"[..],
                &b"HTTP/1.1 200 Connection established\r\n\r\n"[..],
            ] {
                let (mut s, _) = l.accept().await.unwrap();
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    s.read_exact(&mut b).await.unwrap();
                    head.push(b[0]);
                }
                let _ = seen_tx
                    .send(String::from_utf8_lossy(&head).to_string())
                    .await;
                s.write_all(reply).await.unwrap();
                if reply.starts_with(b"HTTP/1.1 200") {
                    let mut buf = [0u8; 4];
                    s.read_exact(&mut buf).await.unwrap(); // 回显
                    s.write_all(&buf).await.unwrap();
                    break;
                }
            }
        });
        let proxy = format!("http://127.0.0.1:{pport}");
        let req = TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 443).unwrap();
        let err = connect_target(&req, Some(&proxy), None, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectError::Failed(_)));
        let mut stream = connect_target(&req, Some(&proxy), None, Duration::from_secs(2))
            .await
            .unwrap();
        stream.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        let first = seen_rx.recv().await.unwrap();
        assert!(
            first.starts_with("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        );
    }
}
