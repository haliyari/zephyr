use base64::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    Socks5,
    Socks5h,
    Http,
}

impl UpstreamScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            UpstreamScheme::Socks5 => "socks5",
            UpstreamScheme::Socks5h => "socks5h",
            UpstreamScheme::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            UpstreamScheme::Socks5 | UpstreamScheme::Socks5h => 1080,
            UpstreamScheme::Http => 8080,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    raw_url: String,
}

impl UpstreamProxy {
    /// Parse an upstream proxy URL such as:
    /// - `socks5://1:11@185.121.131.11:443`
    /// - `socks5h://user:pass@proxy.example.com:1080`
    /// - `socks5://127.0.0.1:1080`
    /// - `http://user:pass@127.0.0.1:8080`
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("Upstream proxy URL cannot be empty".to_string());
        }

        let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
            format!(
                "Invalid upstream proxy '{}': expected scheme like socks5://, socks5h://, or http://",
                input
            )
        })?;

        let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
            "socks5" | "socks" => UpstreamScheme::Socks5,
            "socks5h" => UpstreamScheme::Socks5h,
            "http" => UpstreamScheme::Http,
            other => {
                return Err(format!(
                    "Unsupported upstream proxy scheme '{}': supported schemes are socks5, socks5h, http",
                    other
                ));
            }
        };

        // Strip any trailing path if present
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err("Upstream proxy host is missing".to_string());
        }

        // Split on the LAST '@' so passwords containing '@' still parse cleanly
        let (userinfo_opt, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };

        let (username, password) = if let Some(userinfo) = userinfo_opt {
            match userinfo.split_once(':') {
                Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
                None => (Some(percent_decode(userinfo)), Some(String::new())),
            }
        } else {
            (None, None)
        };

        let (host, port) = parse_host_port(hostport, scheme.default_port())?;
        if host.is_empty() {
            return Err("Upstream proxy host cannot be empty".to_string());
        }
        if port == 0 {
            return Err("Upstream proxy port must be between 1 and 65535".to_string());
        }

        Ok(Self {
            scheme,
            host,
            port,
            username,
            password,
            raw_url: trimmed.to_string(),
        })
    }

    /// Return the original URL for passing to `ureq::Proxy::new`.
    pub fn as_ureq_url(&self) -> &str {
        &self.raw_url
    }

    /// Display proxy address safely without leaking the password to terminal logs.
    pub fn redacted_display(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.username {
            Some(user) => format!(
                "{}://{}:***@{}:{}",
                self.scheme.as_str(),
                user,
                host_fmt,
                self.port
            ),
            None => format!("{}://{}:{}", self.scheme.as_str(), host_fmt, self.port),
        }
    }
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        // Bracketed IPv6 literal: [::1]:1080 or [::1]
        let (addr, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("Malformed IPv6 host '{}'", hostport))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid upstream proxy port '{}'", p_str))?
        } else {
            return Err(format!("Malformed host:port '{}'", hostport));
        };
        Ok((addr.to_string(), port))
    } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid upstream proxy port '{}'", p_str))?;
        Ok((h.to_string(), port))
    } else {
        Ok((hostport.to_string(), default_port))
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Establish a TCP connection to `target_host:target_port`, either directly or tunneled
/// through an optional upstream SOCKS5 / HTTP CONNECT proxy.
pub async fn connect_tcp(
    target_host: &str,
    target_port: u16,
    upstream: Option<&UpstreamProxy>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    match upstream {
        None => {
            let target = format!("{}:{}", target_host, target_port);
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(&target))
                .await
                .map_err(|_| format!("TCP connect to {} timed out", target))?
                .map_err(|e| format!("TCP connect to {} failed: {}", target, e))?;
            let _ = tcp.set_nodelay(true);
            Ok(tcp)
        }
        Some(proxy) => tokio::time::timeout(
            timeout,
            connect_via_upstream_inner(proxy, target_host, target_port),
        )
        .await
        .map_err(|_| {
            format!(
                "Timed out connecting to {}:{} via upstream {}",
                target_host,
                target_port,
                proxy.redacted_display()
            )
        })?,
    }
}

async fn connect_via_upstream_inner(
    proxy: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut tcp = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|e| {
            format!(
                "Failed to connect to upstream proxy {}: {}",
                proxy.redacted_display(),
                e
            )
        })?;
    let _ = tcp.set_nodelay(true);

    match proxy.scheme {
        UpstreamScheme::Socks5 | UpstreamScheme::Socks5h => {
            handshake_socks5(&mut tcp, proxy, target_host, target_port).await?;
        }
        UpstreamScheme::Http => {
            handshake_http_connect(&mut tcp, proxy, target_host, target_port).await?;
        }
    }

    Ok(tcp)
}

async fn handshake_socks5(
    stream: &mut TcpStream,
    proxy: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    // 1. Greeting (RFC 1928)
    let has_auth = proxy.username.is_some();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02] // NO AUTH (0x00) + USERNAME/PASSWORD (0x02)
    } else {
        &[0x05, 0x01, 0x00] // NO AUTH only
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| format!("SOCKS5 greeting write failed: {}", e))?;

    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .await
        .map_err(|e| format!("SOCKS5 greeting read failed: {}", e))?;
    if choice[0] != 0x05 {
        return Err(format!(
            "Upstream proxy returned invalid SOCKS version: 0x{:02x}",
            choice[0]
        ));
    }

    // 2. Authentication (RFC 1929) if selected
    match choice[1] {
        0x00 => {} // No auth required
        0x02 => {
            let user = proxy
                .username
                .as_deref()
                .ok_or_else(|| "Upstream SOCKS5 proxy requires authentication".to_string())?;
            let pass = proxy.password.as_deref().unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 username/password cannot exceed 255 bytes".to_string());
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01); // subnegotiation version
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());

            stream
                .write_all(&auth_req)
                .await
                .map_err(|e| format!("SOCKS5 auth write failed: {}", e))?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| format!("SOCKS5 auth read failed: {}", e))?;
            if auth_resp[1] != 0x00 {
                return Err(format!(
                    "Upstream SOCKS5 authentication rejected (status 0x{:02x})",
                    auth_resp[1]
                ));
            }
        }
        0xff => {
            return Err(
                "Upstream SOCKS5 proxy rejected offered authentication methods".to_string(),
            );
        }
        method => {
            return Err(format!(
                "Upstream SOCKS5 proxy selected unsupported auth method 0x{:02x}",
                method
            ));
        }
    }

    // 3. CONNECT request
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0

    if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        if target_host.len() > 255 {
            return Err("Target hostname exceeds 255 bytes for SOCKS5".to_string());
        }
        req.push(0x03);
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write failed: {}", e))?;

    // 4. Read CONNECT reply & drain BND.ADDR + BND.PORT completely
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT reply read failed: {}", e))?;
    if hdr[0] != 0x05 {
        return Err(format!(
            "Invalid SOCKS5 reply version: 0x{:02x}",
            hdr[0]
        ));
    }
    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!(
            "Upstream SOCKS5 CONNECT to {}:{} failed: {} (0x{:02x})",
            target_host, target_port, reason, hdr[1]
        ));
    }

    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6]; // IPv4 (4) + port (2)
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 reply drain failed: {}", e))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("SOCKS5 reply domain len read failed: {}", e))?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 reply domain drain failed: {}", e))?;
        }
        0x04 => {
            let mut rest = [0u8; 18]; // IPv6 (16) + port (2)
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 reply drain failed: {}", e))?;
        }
        atyp => {
            return Err(format!(
                "Upstream SOCKS5 reply returned unknown ATYP 0x{:02x}",
                atyp
            ));
        }
    }

    Ok(())
}

async fn handshake_http_connect(
    stream: &mut TcpStream,
    proxy: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let authority = if target_host.contains(':') {
        format!("[{}]:{}", target_host, target_port)
    } else {
        format!("{}:{}", target_host, target_port)
    };

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nSSTPVERSION: 1.0\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(user) = &proxy.username {
        let pass = proxy.password.as_deref().unwrap_or("");
        let creds = BASE64_STANDARD.encode(format!("{}:{}", user, pass));
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", creds));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTP CONNECT write failed: {}", e))?;

    // Read byte-by-byte until "\r\n\r\n" so we never over-read subsequent TLS records.
    let mut resp = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") && resp.len() < 8192 {
        let n = stream
            .read(&mut b)
            .await
            .map_err(|e| format!("HTTP CONNECT response read failed: {}", e))?;
        if n == 0 {
            break;
        }
        resp.push(b[0]);
    }

    let resp_str = String::from_utf8_lossy(&resp);
    let status_line = resp_str.lines().next().unwrap_or("");
    let ok = status_line.starts_with("HTTP/1.")
        && status_line
            .split_whitespace()
            .nth(1)
            .map(|code| code == "200")
            .unwrap_or(false);
    if !ok {
        return Err(format!(
            "Upstream HTTP proxy rejected CONNECT to {}: {}",
            authority, status_line
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_upstream_proxy_variants() {
        let p = UpstreamProxy::parse("socks5://1:11@185.121.131.11:443").unwrap();
        assert_eq!(p.scheme, UpstreamScheme::Socks5);
        assert_eq!(p.username.as_deref(), Some("1"));
        assert_eq!(p.password.as_deref(), Some("11"));
        assert_eq!(p.host, "185.121.131.11");
        assert_eq!(p.port, 443);
        assert_eq!(p.redacted_display(), "socks5://1:***@185.121.131.11:443");

        let p2 = UpstreamProxy::parse("socks5h://u%40ser:p@ss@proxy.local:1080/").unwrap();
        assert_eq!(p2.scheme, UpstreamScheme::Socks5h);
        assert_eq!(p2.username.as_deref(), Some("u@ser"));
        assert_eq!(p2.password.as_deref(), Some("p@ss"));
        assert_eq!(p2.host, "proxy.local");
        assert_eq!(p2.port, 1080);

        let p3 = UpstreamProxy::parse("http://[::1]:8080").unwrap();
        assert_eq!(p3.scheme, UpstreamScheme::Http);
        assert_eq!(p3.host, "::1");
        assert_eq!(p3.port, 8080);
        assert_eq!(p3.username, None);
        assert_eq!(p3.redacted_display(), "http://[::1]:8080");

        assert!(UpstreamProxy::parse("ftp://1.2.3.4:21").is_err());
        assert!(UpstreamProxy::parse("1.2.3.4:1080").is_err());
    }

    #[tokio::test]
    async fn test_socks5_upstream_with_user_pass_auth_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();

            // 1. Read greeting
            let mut g = [0u8; 4];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
            // Select username/password auth (0x02)
            s.write_all(&[0x05, 0x02]).await.unwrap();

            // 2. Read RFC 1929 auth ("1" / "11")
            let mut ah = [0u8; 2];
            s.read_exact(&mut ah).await.unwrap();
            assert_eq!(ah[0], 0x01);
            let mut user = vec![0u8; ah[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"1");
            assert_eq!(pass, b"11");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            // 3. Read CONNECT request for domain target
            let mut req_hdr = [0u8; 4];
            s.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            s.read_exact(&mut dlen).await.unwrap();
            let mut domain = vec![0u8; dlen[0] as usize];
            s.read_exact(&mut domain).await.unwrap();
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.unwrap();
            assert_eq!(domain, b"public-vpn-1.opengw.net");
            assert_eq!(u16::from_be_bytes(port), 443);

            // Send success reply + tunneled payload immediately
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00])
                .await
                .unwrap();
            s.write_all(b"TUNNEL_OK").await.unwrap();
        });

        let proxy =
            UpstreamProxy::parse(&format!("socks5://1:11@127.0.0.1:{}", proxy_addr.port())).unwrap();
        let mut stream = connect_tcp(
            "public-vpn-1.opengw.net",
            443,
            Some(&proxy),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"TUNNEL_OK");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_http_connect_upstream_with_basic_auth_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8(req).unwrap();
            assert!(text.starts_with("CONNECT 1.2.3.4:443 HTTP/1.1\r\n"));
            let expected_auth = format!(
                "Proxy-Authorization: Basic {}\r\n",
                BASE64_STANDARD.encode("1:11")
            );
            assert!(text.contains(&expected_auth));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nHTTP_TUNNEL_OK")
                .await
                .unwrap();
        });

        let proxy =
            UpstreamProxy::parse(&format!("http://1:11@127.0.0.1:{}", proxy_addr.port())).unwrap();
        let mut stream =
            connect_tcp("1.2.3.4", 443, Some(&proxy), Duration::from_secs(5))
                .await
                .unwrap();

        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"HTTP_TUNNEL_OK");
        server_task.await.unwrap();
    }
}
