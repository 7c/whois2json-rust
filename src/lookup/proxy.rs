//! Native cross-protocol proxy support for Rust (socks4, socks4a, socks5,
//! socks5h, http, https) for BOTH port-43 WHOIS TCP and RDAP HTTP/HTTPS.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
    Http,
    Https,
}

impl ProxyScheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyScheme::Socks4 => "socks4",
            ProxyScheme::Socks4a => "socks4a",
            ProxyScheme::Socks5 => "socks5",
            ProxyScheme::Socks5h => "socks5h",
            ProxyScheme::Http => "http",
            ProxyScheme::Https => "https",
        }
    }

    fn default_port(&self) -> u16 {
        match self {
            ProxyScheme::Http => 80,
            ProxyScheme::Https => 443,
            _ => 1080,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub raw_url: String,
}

impl ProxyConfig {
    /// Format as `scheme://host:port` with credentials stripped (safe for logs / --dry).
    pub fn redacted_url(&self) -> String {
        if self.host.contains(':') {
            format!("{}://[{}]:{}", self.scheme.as_str(), self.host, self.port)
        } else {
            format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        }
    }

    fn has_auth(&self) -> bool {
        self.username.is_some() || self.password.is_some()
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strictly parse and validate a proxy URL across socks4/4a/5/5h/http/https.
pub fn parse_proxy(raw: &str) -> Result<ProxyConfig, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("proxy URL cannot be empty".into());
    }
    if !trimmed.contains("://") {
        return Err(format!(
            "invalid proxy URL \"{raw}\": missing scheme (expected socks4://, socks4a://, socks5://, socks5h://, http://, or https://)"
        ));
    }
    let u = Url::parse(trimmed).map_err(|e| format!("invalid proxy URL \"{raw}\": {e}"))?;
    let scheme = match u.scheme().to_ascii_lowercase().as_str() {
        "socks4" => ProxyScheme::Socks4,
        "socks4a" => ProxyScheme::Socks4a,
        "socks5" => ProxyScheme::Socks5,
        "socks5h" => ProxyScheme::Socks5h,
        "http" => ProxyScheme::Http,
        "https" => ProxyScheme::Https,
        other => {
            return Err(format!(
                "unsupported proxy scheme \"{other}\" (expected socks4, socks4a, socks5, socks5h, http, https)"
            ));
        }
    };
    let host_raw = u
        .host_str()
        .ok_or_else(|| format!("invalid proxy URL \"{raw}\": missing host"))?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() {
        return Err(format!("invalid proxy URL \"{raw}\": missing host"));
    }
    let port = match u.port() {
        Some(0) => return Err(format!("invalid proxy port 0 in \"{raw}\" (must be 1..65535)")),
        Some(p) => p,
        None => scheme.default_port(),
    };
    let username = if !u.username().is_empty() || u.password().is_some() {
        Some(percent_decode(u.username()))
    } else {
        None
    };
    let password = u.password().map(percent_decode);

    Ok(ProxyConfig {
        scheme,
        host,
        port,
        username,
        password,
        raw_url: trimmed.to_string(),
    })
}

static GLOBAL_PROXY: OnceLock<RwLock<Option<ProxyConfig>>> = OnceLock::new();

fn proxy_lock() -> &'static RwLock<Option<ProxyConfig>> {
    GLOBAL_PROXY.get_or_init(|| RwLock::new(None))
}

/// Configure the process-wide default proxy URL (pass `None` or `Some("")` to clear).
pub fn set_proxy(raw: Option<&str>) -> Result<(), String> {
    let parsed = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(parse_proxy(s)?),
        None => None,
    };
    *proxy_lock().write().unwrap() = parsed;
    Ok(())
}

/// Return the active global proxy URL (if configured).
pub fn get_proxy() -> Option<String> {
    proxy_lock()
        .read()
        .unwrap()
        .as_ref()
        .map(|p| p.raw_url.clone())
}

/// Return the parsed global proxy configuration (if configured).
pub fn get_parsed_proxy() -> Option<ProxyConfig> {
    proxy_lock().read().unwrap().clone()
}

/// Split `host`, `host:port`, or `[::1]:43` into `(host, port)` with a default port.
pub fn split_host_port(addr: &str, fallback_port: u16) -> (String, u16) {
    let s = addr.trim();
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            let host = s[1..end].to_string();
            let rest = &s[end + 1..];
            if let Some(pstr) = rest.strip_prefix(':') {
                if let Ok(p) = pstr.parse::<u16>() {
                    if p > 0 {
                        return (host, p);
                    }
                }
            }
            return (host, fallback_port);
        }
    }
    if let Some(idx) = s.rfind(':') {
        if s.find(':') == Some(idx) {
            if let Ok(p) = s[idx + 1..].parse::<u16>() {
                if p > 0 {
                    return (s[..idx].to_string(), p);
                }
            }
        }
    }
    (s.to_string(), fallback_port)
}

/// Bidirectional stream supporting plain TCP and nested TLS (e.g. HTTPS over HTTPS proxy).
pub enum ProxyStream {
    Tcp(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, ProxyStream>>),
}

impl Read for ProxyStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ProxyStream::Tcp(s) => s.read(buf),
            ProxyStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ProxyStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            ProxyStream::Tcp(s) => s.write(buf),
            ProxyStream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            ProxyStream::Tcp(s) => s.flush(),
            ProxyStream::Tls(s) => s.flush(),
        }
    }
}

fn tls_client_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

fn wrap_tls(stream: ProxyStream, host: &str) -> Result<ProxyStream, String> {
    let server_name: ServerName<'static> = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_string()).map_err(|e| format!("invalid TLS server name {host}: {e}"))?
    };
    let conn = ClientConnection::new(tls_client_config(), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut owned = StreamOwned::new(conn, stream);
    while owned.conn.is_handshaking() {
        owned
            .conn
            .complete_io(&mut owned.sock)
            .map_err(|e| format!("TLS handshake failed with {host}: {e}"))?;
    }
    Ok(ProxyStream::Tls(Box::new(owned)))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn proxy_auth_header(p: &ProxyConfig) -> Option<String> {
    if !p.has_auth() {
        return None;
    }
    let creds = format!(
        "{}:{}",
        p.username.as_deref().unwrap_or(""),
        p.password.as_deref().unwrap_or("")
    );
    Some(format!("Basic {}", base64_encode(creds.as_bytes())))
}

fn read_http_head(stream: &mut ProxyStream) -> Result<String, String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 16384 {
        let n = stream.read(&mut byte).map_err(|e| format!("proxy read error: {e}"))?;
        if n == 0 {
            return Err("proxy connection closed before HTTP response headers completed".into());
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    Err("proxy HTTP response header too large".into())
}

fn dial_proxy_transport(p: &ProxyConfig, timeout: Duration) -> Result<ProxyStream, String> {
    let addr = format!("{}:{}", p.host, p.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve proxy {}:{}: {e}", p.host, p.port))?
        .next()
        .ok_or_else(|| format!("cannot resolve proxy {}:{}", p.host, p.port))?;
    let dial_timeout = timeout.min(Duration::from_secs(10));
    let tcp = TcpStream::connect_timeout(&addr, dial_timeout)
        .map_err(|e| format!("connect proxy {}:{}: {e}", p.host, p.port))?;
    tcp.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let stream = ProxyStream::Tcp(tcp);
    if p.scheme == ProxyScheme::Https {
        wrap_tls(stream, &p.host)
    } else {
        Ok(stream)
    }
}

fn handshake_socks4(
    stream: &mut ProxyStream,
    p: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), String> {
    let mut use_4a = p.scheme == ProxyScheme::Socks4a;
    let mut ipv4: Option<[u8; 4]> = None;

    if let Ok(IpAddr::V4(v4)) = dest_host.parse::<IpAddr>() {
        ipv4 = Some(v4.octets());
        use_4a = false;
    } else if !use_4a {
        if let Ok(addrs) = (dest_host, dest_port).to_socket_addrs() {
            for a in addrs {
                if let IpAddr::V4(v4) = a.ip() {
                    ipv4 = Some(v4.octets());
                    break;
                }
            }
        }
        if ipv4.is_none() {
            use_4a = true;
        }
    }

    let mut req = Vec::with_capacity(32 + dest_host.len());
    req.push(0x04);
    req.push(0x01);
    req.extend_from_slice(&dest_port.to_be_bytes());
    match (use_4a, ipv4) {
        (false, Some(octets)) => req.extend_from_slice(&octets),
        _ => req.extend_from_slice(&[0, 0, 0, 1]),
    }
    if let Some(ref u) = p.username {
        req.extend_from_slice(u.as_bytes());
    }
    req.push(0x00);
    if use_4a || ipv4.is_none() {
        req.extend_from_slice(dest_host.as_bytes());
        req.push(0x00);
    }

    stream.write_all(&req).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).map_err(|e| e.to_string())?;
    if resp[0] != 0x00 || resp[1] != 0x5a {
        return Err(format!("SOCKS4 proxy rejected connection (code 0x{:02x})", resp[1]));
    }
    Ok(())
}

fn handshake_socks5(
    stream: &mut ProxyStream,
    p: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), String> {
    let methods: &[u8] = if p.has_auth() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(methods).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut mresp = [0u8; 2];
    stream.read_exact(&mut mresp).map_err(|e| e.to_string())?;
    if mresp[0] != 0x05 {
        return Err(format!("invalid SOCKS5 version reply: {}", mresp[0]));
    }
    match mresp[1] {
        0x00 => {}
        0x02 => {
            let u = p.username.as_deref().unwrap_or("").as_bytes();
            let pw = p.password.as_deref().unwrap_or("").as_bytes();
            if u.len() > 255 || pw.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".into());
            }
            let mut auth = Vec::with_capacity(3 + u.len() + pw.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(pw.len() as u8);
            auth.extend_from_slice(pw);
            stream.write_all(&auth).map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
            let mut aresp = [0u8; 2];
            stream.read_exact(&mut aresp).map_err(|e| e.to_string())?;
            if aresp[1] != 0x00 {
                return Err("SOCKS5 authentication failed".into());
            }
        }
        0xff => return Err("SOCKS5 proxy rejected authentication methods".into()),
        other => return Err(format!("unsupported SOCKS5 auth method: 0x{other:02x}")),
    }

    let mut req = Vec::with_capacity(10 + dest_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = dest_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if dest_host.len() > 255 {
            return Err("SOCKS5 hostname exceeds 255 bytes".into());
        }
        req.push(0x03);
        req.push(dest_host.len() as u8);
        req.extend_from_slice(dest_host.as_bytes());
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[0] != 0x05 {
        return Err(format!("invalid SOCKS5 reply version: {}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed (reply code 0x{:02x})", head[1]));
    }
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut lb = [0u8; 1];
            stream.read_exact(&mut lb).map_err(|e| e.to_string())?;
            lb[0] as usize + 2
        }
        other => return Err(format!("unsupported SOCKS5 reply ATYP: 0x{other:02x}")),
    };
    let mut discard = vec![0u8; skip];
    stream.read_exact(&mut discard).map_err(|e| e.to_string())?;
    Ok(())
}

fn handshake_http_connect(
    stream: &mut ProxyStream,
    p: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), String> {
    let authority = if dest_host.contains(':') {
        format!("[{dest_host}]:{dest_port}")
    } else {
        format!("{dest_host}:{dest_port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = proxy_auth_header(p) {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let head = read_http_head(stream)?;
    let status_line = head.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(format!("HTTP CONNECT proxy rejected tunnel ({status_line})"));
    }
    Ok(())
}

/// Establish a tunneled stream to `dest_host:dest_port` via any supported proxy scheme.
pub fn connect_via_proxy(
    p: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<ProxyStream, String> {
    let mut stream = dial_proxy_transport(p, timeout)?;
    match p.scheme {
        ProxyScheme::Socks4 | ProxyScheme::Socks4a => {
            handshake_socks4(&mut stream, p, dest_host, dest_port)?;
        }
        ProxyScheme::Socks5 | ProxyScheme::Socks5h => {
            handshake_socks5(&mut stream, p, dest_host, dest_port)?;
        }
        ProxyScheme::Http | ProxyScheme::Https => {
            handshake_http_connect(&mut stream, p, dest_host, dest_port)?;
        }
    }
    Ok(stream)
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel])
            .map_err(|e| e.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_line, 16)
            .map_err(|e| format!("invalid chunk size \"{size_line}\": {e}"))?;
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > raw.len() {
            out.extend_from_slice(&raw[pos..]);
            break;
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Execute an HTTP/HTTPS GET request routed through `proxy` (following up to `max_redirects`).
/// Returns `(status_code, body, retry_after_header)`.
pub fn proxied_http_get(
    target_url: &str,
    p: &ProxyConfig,
    timeout: Duration,
    max_redirects: usize,
) -> Result<(u16, String, Option<String>), String> {
    let mut current = target_url.to_string();
    for _hop in 0..=max_redirects {
        let u = Url::parse(&current).map_err(|e| format!("invalid URL {current}: {e}"))?;
        let is_https = u.scheme() == "https";
        let dest_host = u
            .host_str()
            .ok_or_else(|| format!("URL missing host: {current}"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let dest_port = u.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
        let host_hdr = match u.port() {
            Some(port) if dest_host.contains(':') => format!("[{dest_host}]:{port}"),
            Some(port) => format!("{dest_host}:{port}"),
            None if dest_host.contains(':') => format!("[{dest_host}]"),
            None => dest_host.clone(),
        };

        let (mut stream, req_target, add_proxy_auth) =
            if !is_https && matches!(p.scheme, ProxyScheme::Http | ProxyScheme::Https) {
                (dial_proxy_transport(p, timeout)?, current.clone(), true)
            } else {
                let s = connect_via_proxy(p, &dest_host, dest_port, timeout)?;
                let s = if is_https { wrap_tls(s, &dest_host)? } else { s };
                let mut path_q = u.path().to_string();
                if path_q.is_empty() {
                    path_q.push('/');
                }
                if let Some(q) = u.query() {
                    path_q.push('?');
                    path_q.push_str(q);
                }
                (s, path_q, false)
            };

        let mut req = format!(
            "GET {req_target} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/rdap+json\r\nUser-Agent: whois2json/3\r\nConnection: close\r\n"
        );
        if add_proxy_auth {
            if let Some(auth) = proxy_auth_header(p) {
                req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
            }
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let head = read_http_head(&mut stream)?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut location: Option<String> = None;
        let mut retry_after: Option<String> = None;
        let mut chunked = false;
        let mut content_len: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "location" {
                    location = Some(vl.to_string());
                } else if kl == "retry-after" {
                    retry_after = Some(vl.to_string());
                } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "content-length" {
                    content_len = vl.parse().ok();
                }
            }
        }

        if (300..400).contains(&code) {
            if let Some(loc) = location {
                let next = u.join(&loc).map_err(|e| format!("bad redirect {loc}: {e}"))?;
                current = next.to_string();
                continue;
            }
        }

        let mut raw_body = Vec::new();
        if let Some(len) = content_len {
            raw_body.resize(len, 0);
            stream.read_exact(&mut raw_body).map_err(|e| e.to_string())?;
        } else {
            let _ = stream.read_to_end(&mut raw_body);
        }
        let body_bytes = if chunked {
            decode_chunked(&raw_body)?
        } else {
            raw_body
        };
        return Ok((code, String::from_utf8_lossy(&body_bytes).into_owned(), retry_after));
    }
    Err(format!("too many redirects fetching {target_url}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proxy_schemes_and_redaction() {
        let p = parse_proxy("socks5://alice:s3cr3t@127.0.0.1:1080").unwrap();
        assert_eq!(p.scheme, ProxyScheme::Socks5);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.as_deref(), Some("s3cr3t"));
        assert_eq!(p.redacted_url(), "socks5://127.0.0.1:1080");

        assert_eq!(parse_proxy("http://proxy.local").unwrap().port, 80);
        assert_eq!(parse_proxy("https://proxy.local").unwrap().port, 443);
        assert_eq!(parse_proxy("socks4://proxy.local").unwrap().port, 1080);
        assert_eq!(parse_proxy("socks4a://proxy.local").unwrap().port, 1080);
        assert_eq!(parse_proxy("socks5h://proxy.local").unwrap().port, 1080);

        assert!(parse_proxy("ftp://127.0.0.1:21").is_err());
        assert!(parse_proxy("127.0.0.1:1080").is_err());
        assert!(parse_proxy("").is_err());
    }
}
