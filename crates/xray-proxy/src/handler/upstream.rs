use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use xray_transport::http_head::{MAX_HANDSHAKE_HEAD, parse_http_head};
use xray_vless::protocol::Address;
use zeroize::Zeroizing;

use super::timeouts::OUTBOUND_ESTABLISH_TIMEOUT;
use crate::config::{OutboundConfig, OutboundProtocol, Security, Transport};
use crate::error::{ProxyError, ProxyResult};
use crate::inbound::AsyncStream;
use crate::outbound::Destination;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings<'a> {
    address: &'a str,
    port: u16,
    user: Option<&'a str>,
    pass: Option<&'a str>,
    #[serde(default, rename = "level")]
    _level: u32,
    #[serde(rename = "email")]
    _email: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy<'a> {
    #[serde(borrow)]
    servers: [Server<'a>; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server<'a> {
    address: &'a str,
    port: u16,
    #[serde(default, borrow)]
    users: Vec<User<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User<'a> {
    user: &'a str,
    pass: &'a str,
    #[serde(default, rename = "level")]
    _level: u32,
    #[serde(rename = "email")]
    _email: Option<&'a str>,
}

impl<'a> Settings<'a> {
    fn parse(value: &'a serde_json::Value) -> ProxyResult<Self> {
        let invalid = || {
            ProxyError::Config(
                "upstream requires address/port and at most one user/pass pair".into(),
            )
        };
        if value.get("servers").is_none() {
            return Self::deserialize(value).map_err(|_| invalid());
        }
        let [server] = Legacy::deserialize(value).map_err(|_| invalid())?.servers;
        let (user, pass) = match server.users.as_slice() {
            [] => (None, None),
            [account] => (Some(account.user), Some(account.pass)),
            _ => return Err(invalid()),
        };
        Ok(Self {
            address: server.address,
            port: server.port,
            user,
            pass,
            _level: 0,
            _email: None,
        })
    }
}

pub(crate) struct Upstream {
    protocol: OutboundProtocol,
    address: String,
    port: u16,
    auth: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

fn valid_domain(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl Upstream {
    pub(crate) fn family_name(&self) -> &'static str {
        self.protocol.as_str()
    }

    pub(crate) fn from_config(
        config: &OutboundConfig,
        protocol: OutboundProtocol,
    ) -> ProxyResult<Self> {
        if config
            .mux
            .as_ref()
            .is_some_and(|m| m.effective_concurrency().is_some())
        {
            return Err(ProxyError::Config("upstream does not support mux".into()));
        }
        if let Some(s) = &config.stream_settings
            && (s.network != Transport::Tcp
                || s.security_kind().map_err(ProxyError::Config)? != Security::None
                || s.tls_settings.is_some()
                || s.reality_settings.is_some()
                || s.tcp_settings.is_some()
                || s.ws_settings.is_some()
                || s.httpupgrade_settings.is_some()
                || s.xhttp_settings.is_some()
                || s.address.is_some()
                || s.port.is_some())
        {
            return Err(ProxyError::Config(
                "upstream requires plain TCP with security none".into(),
            ));
        }
        let settings = Settings::parse(&config.settings)?;
        let address = settings.address;
        if settings.port == 0
            || (!valid_domain(address) && address.parse::<std::net::IpAddr>().is_err())
        {
            return Err(ProxyError::Config(
                "invalid upstream address or port".into(),
            ));
        }
        let auth = match (settings.user, settings.pass) {
            (None, None) => None,
            (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
                if protocol == OutboundProtocol::Socks {
                    if user.len() > 255 || pass.len() > 255 {
                        return Err(ProxyError::Config(
                            "SOCKS5 credentials exceed 255 bytes".into(),
                        ));
                    }
                    let mut frame = Zeroizing::new(Vec::with_capacity(3 + user.len() + pass.len()));
                    frame.extend_from_slice(&[1, user.len() as u8]);
                    frame.extend_from_slice(user.as_bytes());
                    frame.push(pass.len() as u8);
                    frame.extend_from_slice(pass.as_bytes());
                    Some(frame)
                } else {
                    if user.contains(':') || user.chars().chain(pass.chars()).any(char::is_control)
                    {
                        return Err(ProxyError::Config("invalid Basic credentials".into()));
                    }
                    let pair = Zeroizing::new(format!("{user}:{pass}"));
                    Some(Zeroizing::new(
                        STANDARD.encode(pair.as_bytes()).into_bytes(),
                    ))
                }
            }
            _ => {
                return Err(ProxyError::Config(
                    "upstream requires both user and pass".into(),
                ));
            }
        };
        Ok(Self {
            protocol,
            address: address.into(),
            port: settings.port,
            auth,
        })
    }

    pub(crate) async fn connect(&self, dest: &Destination) -> ProxyResult<Box<dyn AsyncStream>> {
        if dest.port == 0 || matches!(&dest.address,Address::Domain(host) if !valid_domain(host)) {
            return Err(ProxyError::Protocol("invalid upstream destination".into()));
        }
        tokio::time::timeout(OUTBOUND_ESTABLISH_TIMEOUT, async {
            let mut stream = TcpStream::connect((self.address.as_str(), self.port)).await?;
            stream.set_nodelay(true)?;
            if self.protocol == OutboundProtocol::Socks {
                self.socks(&mut stream, dest).await?;
                Ok(Box::new(stream) as Box<dyn AsyncStream>)
            } else {
                self.http(stream, dest).await
            }
        })
        .await
        .map_err(|_| ProxyError::Timeout)?
    }

    async fn socks(&self, s: &mut TcpStream, dest: &Destination) -> ProxyResult<()> {
        let method = if self.auth.is_some() { 2 } else { 0 };
        s.write_all(&[5, 1, method]).await?;
        let mut reply = [0; 2];
        s.read_exact(&mut reply).await?;
        if reply != [5, method] {
            return Err(ProxyError::Protocol("SOCKS5 method rejected".into()));
        }
        if let Some(auth) = &self.auth {
            s.write_all(auth).await?;
            s.read_exact(&mut reply).await?;
            if reply != [1, 0] {
                return Err(ProxyError::Protocol("SOCKS5 authentication failed".into()));
            }
        }
        let mut request = vec![5, 1, 0];
        let bytes: &[u8] = match &dest.address {
            Address::IPv4(ip) => {
                request.push(1);
                ip
            }
            Address::IPv6(ip) => {
                request.push(4);
                ip
            }
            Address::Domain(host) => {
                request.extend_from_slice(&[3, host.len() as u8]);
                host.as_bytes()
            }
        };
        request.extend_from_slice(bytes);
        request.extend_from_slice(&dest.port.to_be_bytes());
        s.write_all(&request).await?;
        let mut header = [0; 4];
        s.read_exact(&mut header).await?;
        if header[0] != 5 || header[2] != 0 {
            return Err(ProxyError::Protocol("invalid SOCKS5 reply".into()));
        }
        if header[1] != 0 {
            return Err(ProxyError::SocksReply(header[1]));
        }
        let len = match header[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(s.read_u8().await?),
            _ => 0,
        };
        if len == 0 {
            return Err(ProxyError::Protocol("invalid SOCKS5 bound address".into()));
        }
        s.read_exact(&mut [0; 257][..len + 2]).await?;
        Ok(())
    }

    async fn http(
        &self,
        mut s: TcpStream,
        dest: &Destination,
    ) -> ProxyResult<Box<dyn AsyncStream>> {
        let mut request =
            Zeroizing::new(format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n").into_bytes());
        if let Some(auth) = &self.auth {
            request.reserve(auth.len() + 40);
            request.extend_from_slice(b"Proxy-Authorization: Basic ");
            request.extend_from_slice(auth);
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        s.write_all(&request).await?;
        let mut reader = BufReader::new(s).take(MAX_HANDSHAKE_HEAD as u64);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if reader.read_until(b'\n', &mut head).await? == 0 {
                return Err(ProxyError::Protocol(
                    "truncated or oversized HTTP CONNECT response".into(),
                ));
            }
        }
        let invalid = || ProxyError::Protocol("invalid HTTP CONNECT response".into());
        if !matches!(parse_http_head(&head, MAX_HANDSHAKE_HEAD), Ok(Some(_))) {
            return Err(invalid());
        }
        let mut parts = head.split(|b| matches!(b, b' ' | b'\r'));
        if !matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
            return Err(invalid());
        }
        let status = http::StatusCode::from_bytes(parts.next().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if status != http::StatusCode::OK {
            return Err(ProxyError::Connection(format!(
                "HTTP CONNECT failed: {}",
                status.as_u16()
            )));
        }
        Ok(Box::new(reader.into_inner()))
    }
}
