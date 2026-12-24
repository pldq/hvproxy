use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::consts::{MAX_RULE_ID_LEN, PROTO_VERSION, STREAM_KIND_TUNNEL};

const ADDR_TYPE_IPV4: u8 = 1;
const ADDR_TYPE_DOMAIN: u8 = 2;
const ADDR_TYPE_IPV6: u8 = 3;
const MAX_DOMAIN_LEN: usize = 255;

/// How an agent forwards traffic.
///
/// * `Proxy` — local HTTP forward proxy on the agent (direct proxy).
/// * `Local` — local port forwarding: the host listens on `listen_addr` and
///   forwards every connection to a fixed target inside the VM.
/// * `Remote` — remote port forwarding: the agent listens inside the VM and
///   forwards every connection to a fixed target on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    #[default]
    Proxy,
    Local,
    Remote,
}

impl TunnelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }

    /// Whether the agent itself binds `listen_addr`.
    pub fn has_agent_listener(self) -> bool {
        matches!(self, Self::Proxy | Self::Remote)
    }

    /// Whether the mode forwards to a fixed target address.
    pub fn needs_target(self) -> bool {
        matches!(self, Self::Local | Self::Remote)
    }
}

/// Target address of a tunnel request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelAddr {
    Ipv4([u8; 4]),
    Domain(String),
    Ipv6([u8; 16]),
}

/// A validated tunnel request: where the host should connect on the agent's behalf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRequest {
    pub addr: TunnelAddr,
    pub port: u16,
}

/// Validation errors for [`TunnelRequest`].
#[derive(Debug)]
pub enum TunnelError {
    DomainTooLong(usize),
    EmptyDomain,
    InvalidUtf8,
    PortZero,
    RuleIdTooLong(usize),
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DomainTooLong(len) => {
                write!(
                    f,
                    "domain name too long: {len} bytes (maximum {MAX_DOMAIN_LEN})"
                )
            }
            Self::EmptyDomain => f.write_str("domain name must not be empty"),
            Self::InvalidUtf8 => f.write_str("domain name is not valid UTF-8"),
            Self::PortZero => f.write_str("port must not be zero"),
            Self::RuleIdTooLong(len) => {
                write!(
                    f,
                    "rule id too long: {len} bytes (maximum {MAX_RULE_ID_LEN})"
                )
            }
        }
    }
}

impl std::error::Error for TunnelError {}

impl TunnelRequest {
    /// Creates a request after validating the port and domain bounds.
    pub fn new(addr: TunnelAddr, port: u16) -> Result<Self, TunnelError> {
        let req = Self { addr, port };
        req.validate()?;
        Ok(req)
    }

    /// Encodes the full tunnel request header, including the stream kind byte.
    ///
    /// Layout: `kind(0x02) version(0x01) addr_type(1|2|3) port(u16 BE) addr`,
    /// where the domain address is `len(u16 BE) + UTF-8 bytes`.
    pub fn encode_header(&self, out: &mut Vec<u8>) -> Result<(), TunnelError> {
        self.encode_header_with_kind(STREAM_KIND_TUNNEL, out)
    }

    /// Encodes the request header with an explicit stream kind byte.
    ///
    /// Used by host-initiated reverse forwarding streams
    /// (`STREAM_KIND_REVERSE`) as well as agent-initiated tunnel streams.
    pub fn encode_header_with_kind(&self, kind: u8, out: &mut Vec<u8>) -> Result<(), TunnelError> {
        self.encode_header_with_kind_and_rule(kind, None, out)
    }

    /// Encodes the request header together with the forwarding-rule id that
    /// originated the stream.
    ///
    /// Layout is the request header followed by `rule_len(u8) + UTF-8 bytes`;
    /// an empty rule id is encoded as a single zero byte.
    pub fn encode_header_with_kind_and_rule(
        &self,
        kind: u8,
        rule_id: Option<&str>,
        out: &mut Vec<u8>,
    ) -> Result<(), TunnelError> {
        let rule = rule_id.unwrap_or("");
        if rule.len() > MAX_RULE_ID_LEN {
            return Err(TunnelError::RuleIdTooLong(rule.len()));
        }
        self.validate()?;
        out.push(kind);
        out.push(PROTO_VERSION);
        match &self.addr {
            TunnelAddr::Ipv4(octets) => {
                out.push(ADDR_TYPE_IPV4);
                out.extend_from_slice(&self.port.to_be_bytes());
                out.extend_from_slice(octets);
            }
            TunnelAddr::Domain(domain) => {
                out.push(ADDR_TYPE_DOMAIN);
                out.extend_from_slice(&self.port.to_be_bytes());
                out.extend_from_slice(&(domain.len() as u16).to_be_bytes());
                out.extend_from_slice(domain.as_bytes());
            }
            TunnelAddr::Ipv6(octets) => {
                out.push(ADDR_TYPE_IPV6);
                out.extend_from_slice(&self.port.to_be_bytes());
                out.extend_from_slice(octets);
            }
        }
        out.push(rule.len() as u8);
        out.extend_from_slice(rule.as_bytes());
        Ok(())
    }

    /// Host portion of the target, without brackets for IPv6.
    pub fn target_host(&self) -> String {
        match &self.addr {
            TunnelAddr::Ipv4(octets) => Ipv4Addr::from(*octets).to_string(),
            TunnelAddr::Domain(domain) => domain.clone(),
            TunnelAddr::Ipv6(octets) => Ipv6Addr::from(*octets).to_string(),
        }
    }

    /// `host:port`, with IPv6 hosts wrapped in brackets.
    pub fn host_port_string(&self) -> String {
        let host = self.target_host();
        if matches!(self.addr, TunnelAddr::Ipv6(_)) {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn validate(&self) -> Result<(), TunnelError> {
        if self.port == 0 {
            return Err(TunnelError::PortZero);
        }
        if let TunnelAddr::Domain(domain) = &self.addr {
            if domain.is_empty() {
                return Err(TunnelError::EmptyDomain);
            }
            if domain.len() > MAX_DOMAIN_LEN {
                return Err(TunnelError::DomainTooLong(domain.len()));
            }
        }
        Ok(())
    }
}

/// Parses a `host:port` target (`example.com:80`, `10.0.0.5:443`,
/// `[::1]:8080`) into a validated [`TunnelRequest`].
pub fn parse_host_port(s: &str) -> Result<TunnelRequest, String> {
    if s.is_empty() {
        return Err("address is empty".into());
    }
    if s != s.trim() {
        return Err("address must not contain surrounding whitespace".into());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("address must not contain whitespace or control characters".into());
    }

    let (host, port_str, bracketed) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "missing ']' in IPv6 address".to_string())?;
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "IPv6 address must be followed by :port".to_string())?;
        (host, port, true)
    } else {
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| "address must be in host:port form".to_string())?;
        if host.contains(':') {
            return Err("IPv6 addresses must be wrapped in brackets, e.g. [::1]:80".into());
        }
        (host, port, false)
    };

    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("port must be a number".into());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "port out of range (1-65535)".to_string())?;
    if port == 0 {
        return Err("port must not be zero".into());
    }

    let addr = if bracketed {
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| "invalid IPv6 address".to_string())?;
        TunnelAddr::Ipv6(ip.octets())
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        TunnelAddr::Ipv4(ip.octets())
    } else {
        if host.len() > MAX_DOMAIN_LEN {
            return Err(format!(
                "host name too long: {} bytes (maximum {MAX_DOMAIN_LEN})",
                host.len()
            ));
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err("invalid host name".into());
        }
        if host.starts_with('.') || host.contains("..") || host == "." {
            return Err("invalid host name".into());
        }
        TunnelAddr::Domain(host.to_string())
    };
    TunnelRequest::new(addr, port).map_err(|e| e.to_string())
}

/// Reads a tunnel request header; the caller has already consumed the stream kind byte.
///
/// The header is followed by an optional rule id (`u8 len + UTF-8`); a zero
/// length means the stream was not tagged with a rule. The rule id is
/// available via [`read_tunnel_request_with_rule`].
///
/// Returns `InvalidData` for bad versions, unknown address types, port zero,
/// bad domain lengths or non-UTF-8 domains; EOF yields `UnexpectedEof`.
pub async fn read_tunnel_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<TunnelRequest> {
    read_tunnel_request_with_rule(r).await.map(|(req, _)| req)
}

/// Like [`read_tunnel_request`], also returning the rule id when present.
pub async fn read_tunnel_request_with_rule<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(TunnelRequest, Option<String>)> {
    let version = r.read_u8().await?;
    if version != PROTO_VERSION {
        return Err(invalid_data(format!(
            "unsupported tunnel protocol version: {version}"
        )));
    }
    let addr_type = r.read_u8().await?;
    if !matches!(
        addr_type,
        ADDR_TYPE_IPV4 | ADDR_TYPE_DOMAIN | ADDR_TYPE_IPV6
    ) {
        return Err(invalid_data(format!(
            "unknown tunnel address type: {addr_type}"
        )));
    }
    let port = r.read_u16().await?;
    if port == 0 {
        return Err(invalid_data("tunnel port must not be zero"));
    }
    let addr = match addr_type {
        ADDR_TYPE_IPV4 => {
            let mut octets = [0u8; 4];
            r.read_exact(&mut octets).await?;
            TunnelAddr::Ipv4(octets)
        }
        ADDR_TYPE_DOMAIN => TunnelAddr::Domain(read_domain(r).await?),
        // `addr_type` was validated above, so IPv6 is the only remaining case.
        _ => {
            let mut octets = [0u8; 16];
            r.read_exact(&mut octets).await?;
            TunnelAddr::Ipv6(octets)
        }
    };
    let req = TunnelRequest::new(addr, port).map_err(|e| invalid_data(e.to_string()))?;
    let rule_id = read_rule_id(r).await?;
    Ok((req, rule_id))
}

async fn read_rule_id<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<String>> {
    let len = r.read_u8().await? as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_RULE_ID_LEN {
        return Err(invalid_data(format!("invalid rule id length: {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    let id = String::from_utf8(buf).map_err(|_| invalid_data("rule id is not valid UTF-8"))?;
    Ok(Some(id))
}

async fn read_domain<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let len = r.read_u16().await? as usize;
    if len == 0 || len > MAX_DOMAIN_LEN {
        return Err(invalid_data(format!("invalid domain length: {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    String::from_utf8(buf).map_err(|_| invalid_data("domain is not valid UTF-8"))
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// One-byte status the host sends after handling a tunnel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TunnelStatus {
    Ok = 0x00,
    ConnectFailed = 0x01,
    InvalidRequest = 0x02,
    Timeout = 0x03,
    PolicyDenied = 0x04,
}

impl TunnelStatus {
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::ConnectFailed),
            0x02 => Some(Self::InvalidRequest),
            0x03 => Some(Self::Timeout),
            0x04 => Some(Self::PolicyDenied),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::MAX_TUNNEL_HEADER_LEN;

    #[tokio::test]
    async fn ipv4_roundtrip_and_bytes() {
        let req = TunnelRequest::new(TunnelAddr::Ipv4([1, 2, 3, 4]), 443).unwrap();
        let mut out = Vec::new();
        req.encode_header(&mut out).unwrap();
        assert_eq!(out, vec![0x02, 0x01, 0x01, 0x01, 0xBB, 1, 2, 3, 4, 0x00]);
        assert_eq!(read_tunnel_request(&mut &out[1..]).await.unwrap(), req);
        assert_eq!(req.host_port_string(), "1.2.3.4:443");
    }

    #[tokio::test]
    async fn domain_and_ipv6_roundtrip() {
        let dom = TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 80).unwrap();
        let mut out = Vec::new();
        dom.encode_header(&mut out).unwrap();
        assert_eq!(out[..5], [0x02, 0x01, 0x02, 0x00, 0x50]);
        assert_eq!(out[5..7], 11u16.to_be_bytes());
        assert_eq!(&out[7..18], b"example.com");
        assert_eq!(out[18], 0x00);
        assert_eq!(read_tunnel_request(&mut &out[1..]).await.unwrap(), dom);
        assert_eq!(dom.host_port_string(), "example.com:80");

        let mut v6 = [0u8; 16];
        v6[15] = 1;
        let ip6 = TunnelRequest::new(TunnelAddr::Ipv6(v6), 8443).unwrap();
        let mut out = Vec::new();
        ip6.encode_header(&mut out).unwrap();
        assert_eq!(&out[..5], &[0x02, 0x01, 0x03, 0x20, 0xFB]);
        assert_eq!(out.len(), 5 + 16 + 1);
        assert_eq!(read_tunnel_request(&mut &out[1..]).await.unwrap(), ip6);
        assert_eq!(ip6.host_port_string(), "[::1]:8443");
    }

    #[tokio::test]
    async fn header_carries_rule_id() {
        let req = parse_host_port("127.0.0.1:5432").unwrap();
        let mut out = Vec::new();
        req.encode_header_with_kind_and_rule(STREAM_KIND_TUNNEL, Some("rule-1"), &mut out)
            .unwrap();
        assert_eq!(out[0], STREAM_KIND_TUNNEL);
        let (parsed, rule) = read_tunnel_request_with_rule(&mut &out[1..]).await.unwrap();
        assert_eq!(parsed, req);
        assert_eq!(rule.as_deref(), Some("rule-1"));

        // A header without the trailing rule-length byte is rejected.
        let mut no_rule = out.clone();
        no_rule.truncate(no_rule.len() - 1 - "rule-1".len());
        assert_eq!(
            read_tunnel_request_with_rule(&mut &no_rule[1..])
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );

        let mut too_long = Vec::new();
        let big = "a".repeat(MAX_RULE_ID_LEN + 1);
        assert!(matches!(
            req.encode_header_with_kind_and_rule(STREAM_KIND_TUNNEL, Some(&big), &mut too_long),
            Err(TunnelError::RuleIdTooLong(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_headers() {
        // bad version / bad addr_type / truncated / port zero
        for mut raw in [
            &[0x02, 0x01, 0x01, 0x01, 0xBB, 1, 2, 3, 4][..],
            &[0x01, 0x09, 1, 0xBB, 1, 2, 3, 4][..],
            &[0x01, 0x00, 1, 0xBB, 1, 2, 3, 4][..],
        ] {
            assert_eq!(
                read_tunnel_request(&mut raw).await.unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
        let mut truncated = &[0x01, 0x01, 1, 0xBB, 1, 2, 3][..];
        assert_eq!(
            read_tunnel_request(&mut truncated)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        let mut domlen_bad = &[0x01, 0x02, 0, 0, 80, 0, 255][..]; // truncated domain
        assert!(read_tunnel_request(&mut domlen_bad).await.is_err());
        assert!(TunnelRequest::new(TunnelAddr::Ipv4([1, 1, 1, 1]), 0).is_err());
        assert!(TunnelRequest::new(TunnelAddr::Domain(String::new()), 80).is_err());
        assert!(TunnelRequest::new(TunnelAddr::Domain("a".repeat(256)), 80).is_err());
        let mut out = Vec::new();
        assert!(TunnelRequest::new(TunnelAddr::Domain("x".repeat(255)), 80)
            .unwrap()
            .encode_header(&mut out)
            .is_ok());
        assert!(out.len() <= MAX_TUNNEL_HEADER_LEN);
    }

    #[test]
    fn status_byte_mapping() {
        for (s, b) in [
            (TunnelStatus::Ok, 0u8),
            (TunnelStatus::ConnectFailed, 1),
            (TunnelStatus::InvalidRequest, 2),
            (TunnelStatus::Timeout, 3),
            (TunnelStatus::PolicyDenied, 4),
        ] {
            assert_eq!(s.to_byte(), b);
            assert_eq!(TunnelStatus::from_byte(b), Some(s));
        }
        assert_eq!(TunnelStatus::from_byte(9), None);
    }

    #[test]
    fn parse_host_port_accepts_valid_targets() {
        let ip4 = parse_host_port("10.0.0.5:443").unwrap();
        assert_eq!(ip4.addr, TunnelAddr::Ipv4([10, 0, 0, 5]));
        assert_eq!(ip4.port, 443);
        assert_eq!(ip4.host_port_string(), "10.0.0.5:443");

        let dom = parse_host_port("db.internal:5432").unwrap();
        assert_eq!(dom.addr, TunnelAddr::Domain("db.internal".into()));
        assert_eq!(dom.port, 5432);

        let v6 = parse_host_port("[::1]:8080").unwrap();
        assert_eq!(v6.addr, TunnelAddr::Ipv6(Ipv6Addr::LOCALHOST.octets()));
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.host_port_string(), "[::1]:8080");
    }

    #[test]
    fn parse_host_port_rejects_invalid_targets() {
        for bad in [
            "",
            "localhost",
            "localhost:0",
            "localhost:65536",
            "localhost:http",
            ":80",
            "host:",
            "::1:80",
            "[::1]",
            "[::1]:",
            "[not-ipv6]:80",
            "http://example.com:80",
            "user@example.com:80",
            " example.com:80",
            "example.com:80 ",
            "exa mple.com:80",
            "example.com/path:80",
            ".example.com:80",
            "a..b:80",
        ] {
            assert!(parse_host_port(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn reverse_header_uses_requested_kind() {
        let req = parse_host_port("127.0.0.1:5432").unwrap();
        let mut out = Vec::new();
        req.encode_header_with_kind(crate::consts::STREAM_KIND_REVERSE, &mut out)
            .unwrap();
        assert_eq!(out[0], crate::consts::STREAM_KIND_REVERSE);
        assert_eq!(read_tunnel_request(&mut &out[1..]).await.unwrap(), req);
    }
}
