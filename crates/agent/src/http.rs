use std::net::{Ipv4Addr, Ipv6Addr};

use hvproxy_proto::tunnel::{TunnelAddr, TunnelRequest};
use url::{Host, Url};

/// Header names dropped when rewriting a proxy request for origin-form forwarding.
const DROPPED_HEADERS: [&str; 3] = ["proxy-connection", "proxy-authorization", "connection"];

/// A parsed proxy request head.
#[derive(Debug, PartialEq, Eq)]
pub enum ProxyRequest {
    Connect {
        target: TunnelRequest,
    },
    Http {
        target: TunnelRequest,
        rewritten_head: Vec<u8>,
    },
}

impl ProxyRequest {
    pub fn target(&self) -> &TunnelRequest {
        match self {
            Self::Connect { target } | Self::Http { target, .. } => target,
        }
    }
}

/// Errors from parsing a proxy request head.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Incomplete,
    BadRequest(&'static str),
}

/// Index of the first `\r\n\r\n` in `buf`, i.e. the start of the header terminator.
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parses a complete proxy request head (CONNECT authority or absolute-URI request).
pub fn parse_request_head(head: &[u8]) -> Result<ProxyRequest, ParseError> {
    if !head.ends_with(b"\r\n\r\n") {
        return Err(ParseError::Incomplete);
    }
    let text = std::str::from_utf8(head)
        .map_err(|_| ParseError::BadRequest("request head is not valid UTF-8"))?;
    // Drop the terminating empty line (`\r\n\r\n`), leaving request line and header lines.
    let prefix = &text[..text.len() - 4];
    let mut lines = prefix.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ParseError::BadRequest("missing request line"))?;

    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ParseError::BadRequest("request line must have three parts"));
    };
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(ParseError::BadRequest("request line has empty fields"));
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(ParseError::BadRequest("unsupported HTTP version"));
    }

    let mut kept_headers = Vec::new();
    for line in lines {
        let Some((name, _value)) = line.split_once(':') else {
            return Err(ParseError::BadRequest("header line missing colon"));
        };
        let lower = name.trim().to_ascii_lowercase();
        if DROPPED_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        kept_headers.push(line);
    }

    if method == "CONNECT" {
        let target = parse_connect_authority(target)?;
        return Ok(ProxyRequest::Connect { target });
    }

    let url = Url::parse(target).map_err(|_| ParseError::BadRequest("invalid request target"))?;
    if url.scheme() != "http" {
        return Err(ParseError::BadRequest("unsupported URL scheme"));
    }
    let addr = match url.host() {
        Some(Host::Ipv4(ip)) => TunnelAddr::Ipv4(ip.octets()),
        Some(Host::Ipv6(ip)) => TunnelAddr::Ipv6(ip.octets()),
        Some(Host::Domain(domain)) => TunnelAddr::Domain(domain.to_string()),
        None => return Err(ParseError::BadRequest("missing host in request target")),
    };
    let port = url
        .port_or_known_default()
        .ok_or(ParseError::BadRequest("missing port in request target"))?;
    let target = TunnelRequest::new(addr, port)
        .map_err(|_| ParseError::BadRequest("invalid tunnel target"))?;

    let path = url.path();
    let path = if path.is_empty() { "/" } else { path };
    let path_and_query = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    let mut rewritten = format!("{method} {path_and_query} {version}\r\n");
    for line in kept_headers {
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("Connection: close\r\n\r\n");

    Ok(ProxyRequest::Http {
        target,
        rewritten_head: rewritten.into_bytes(),
    })
}

/// Parses a CONNECT authority: `[IPv6]:port` or `host:port`.
fn parse_connect_authority(target: &str) -> Result<TunnelRequest, ParseError> {
    if target.is_empty() || target.contains("://") {
        return Err(ParseError::BadRequest("invalid CONNECT target"));
    }
    let (host, port_str, bracketed) = if let Some(rest) = target.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or(ParseError::BadRequest("unterminated IPv6 literal"))?;
        let after = &rest[end + 1..];
        let port_str = after
            .strip_prefix(':')
            .ok_or(ParseError::BadRequest("missing port in CONNECT target"))?;
        (&rest[..end], port_str, true)
    } else {
        let (host, port_str) = target
            .rsplit_once(':')
            .ok_or(ParseError::BadRequest("missing port in CONNECT target"))?;
        if host.contains(':') {
            return Err(ParseError::BadRequest(
                "unbracketed IPv6 literal in CONNECT target",
            ));
        }
        (host, port_str, false)
    };
    if host.is_empty() {
        return Err(ParseError::BadRequest("empty host in CONNECT target"));
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::BadRequest("invalid port in CONNECT target"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| ParseError::BadRequest("invalid port in CONNECT target"))?;
    let addr = if bracketed {
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| ParseError::BadRequest("invalid IPv6 host in CONNECT target"))?;
        TunnelAddr::Ipv6(ip.octets())
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        TunnelAddr::Ipv4(ip.octets())
    } else {
        TunnelAddr::Domain(host.to_string())
    };
    TunnelRequest::new(addr, port).map_err(|_| ParseError::BadRequest("invalid CONNECT target"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvproxy_proto::tunnel::{TunnelAddr, TunnelRequest};

    fn req(head: &str) -> Result<ProxyRequest, ParseError> {
        parse_request_head(head.as_bytes())
    }

    #[test]
    fn connect_forms() {
        assert_eq!(
            req("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"),
            Ok(ProxyRequest::Connect {
                target: TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 443).unwrap()
            })
        );
        assert_eq!(
            req("CONNECT 10.0.0.1:8080 HTTP/1.1\r\n\r\n"),
            Ok(ProxyRequest::Connect {
                target: TunnelRequest::new(TunnelAddr::Ipv4([10, 0, 0, 1]), 8080).unwrap()
            })
        );
        assert_eq!(
            req("CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
            Ok(ProxyRequest::Connect {
                target: TunnelRequest::new(
                    TunnelAddr::Ipv6(std::net::Ipv6Addr::LOCALHOST.octets()),
                    443
                )
                .unwrap()
            })
        );
        for bad in [
            "CONNECT example.com HTTP/1.1\r\n\r\n",
            "CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:70000 HTTP/1.1\r\n\r\n",
            "CONNECT [::1] HTTP/1.1\r\n\r\n",
            "CONNECT ::1:443 HTTP/1.1\r\n\r\n",
            "CONNECT :443 HTTP/1.1\r\n\r\n",
            "CONNECT http://example.com:443 HTTP/1.1\r\n\r\n",
        ] {
            assert!(matches!(req(bad), Err(ParseError::BadRequest(_))), "{bad}");
        }
    }

    #[test]
    fn absolute_uri_is_rewritten_to_origin_form() {
        let head = "GET http://example.com/a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic xx\r\nConnection: keep-alive\r\nX-Keep: 1\r\n\r\n";
        let Ok(ProxyRequest::Http {
            target,
            rewritten_head,
        }) = req(head)
        else {
            panic!("expected Http")
        };
        assert_eq!(
            target,
            TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 80).unwrap()
        );
        assert_eq!(
            String::from_utf8(rewritten_head).unwrap(),
            "GET /a/b?x=1 HTTP/1.1\r\nHost: example.com\r\nX-Keep: 1\r\nConnection: close\r\n\r\n"
        );
        let Ok(ProxyRequest::Http {
            target,
            rewritten_head,
        }) = req("GET http://example.com:8080/ HTTP/1.1\r\n\r\n")
        else {
            panic!()
        };
        assert_eq!(
            target,
            TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 8080).unwrap()
        );
        assert_eq!(
            String::from_utf8(rewritten_head).unwrap(),
            "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"
        );
        let Ok(ProxyRequest::Http { target, .. }) = req("GET http://[::1]:8080/x HTTP/1.1\r\n\r\n")
        else {
            panic!()
        };
        assert_eq!(
            target,
            TunnelRequest::new(
                TunnelAddr::Ipv6(std::net::Ipv6Addr::LOCALHOST.octets()),
                8080
            )
            .unwrap()
        );
        let Ok(ProxyRequest::Http { target, .. }) = req("GET http://10.0.0.1/ HTTP/1.1\r\n\r\n")
        else {
            panic!()
        };
        assert_eq!(
            target,
            TunnelRequest::new(TunnelAddr::Ipv4([10, 0, 0, 1]), 80).unwrap()
        );
    }

    #[test]
    fn malformed_and_non_http_forms_are_rejected() {
        for bad in [
            "GET /path HTTP/1.1\r\n\r\n",
            "GET https://example.com/ HTTP/1.1\r\n\r\n",
            "GET ftp://example.com/ HTTP/1.1\r\n\r\n",
            "GET http://example.com/ HTTP/9.9\r\n\r\n",
            "GET http://example.com/\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n",
            "   \r\n\r\n",
        ] {
            assert!(
                matches!(req(bad), Err(ParseError::BadRequest(_))),
                "{bad:?}"
            );
        }
        assert_eq!(
            req("GET http://example.com/ HTTP/1.1\r\nHost: a\r\n"),
            Err(ParseError::Incomplete)
        );
    }

    #[test]
    fn find_header_end_handles_fragmentation() {
        let mut buf = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        assert_eq!(find_header_end(&buf), None);
        buf.extend_from_slice(b"\r\n");
        let pos = find_header_end(&buf).unwrap();
        assert_eq!(&buf[pos..], b"\r\n\r\n");
        assert_eq!(pos + 4, buf.len());
        assert_eq!(find_header_end(b"\r\n\r\nBODY"), Some(0));
    }
}
