//! End-to-end contracts for local proxy listeners and routed tunnels.

use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use xray_proxy::{ProxyServer, ShutdownOutcome};

async fn start(config: serde_json::Value) -> (ProxyServer, SocketAddr) {
    let server = ProxyServer::new(serde_json::from_value(config).unwrap());
    server.start().await.unwrap();
    let addr = server.listen_addrs().await[0];
    (server, addr)
}

async fn start_all(config: serde_json::Value) -> (ProxyServer, Vec<SocketAddr>) {
    let server = ProxyServer::new(serde_json::from_value(config).unwrap());
    server.start().await.unwrap();
    let addrs = server.listen_addrs().await;
    (server, addrs)
}

async fn socks(addr: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    socket
}

async fn tunnel(protocol: &str, addr: SocketAddr, target: SocketAddr) -> TcpStream {
    if protocol == "socks" {
        let mut socket = socks(addr).await;
        let mut request = socks_header([5, 1, 0], target.ip());
        request.extend_from_slice(&target.port().to_be_bytes());
        socket.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[5, 0]);
        socket
    } else {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(socket.read_u8().await.unwrap());
            assert!(reply.len() < 4096);
        }
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        socket
    }
}

async fn routed(protocol: &str) {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (server, addr) = start(json!({
        "inbounds": [{"protocol":protocol,"tag":"in","listen":"127.0.0.1","port":0,
            "sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http"]}}],
        "outbounds":[{"protocol":"blackhole","tag":"other"},{"protocol":"freedom","tag":"web"}],
        "routing":{"rules":[{"type":"field","protocol":["http"],"outboundTag":"web"}]}
    }))
    .await;
    let mut client = tunnel(protocol, addr, target.local_addr().unwrap()).await;
    let payload = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    client.write_all(payload).await.unwrap();
    client.shutdown().await.unwrap();
    let (mut remote, _) = target.accept().await.unwrap();
    let mut data = Vec::new();
    remote.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, payload);
    remote.write_all(b"reply").await.unwrap();
    remote.shutdown().await.unwrap();
    data.clear();
    client.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"reply");
    server.stop().await.unwrap();
}

#[tokio::test]
async fn socks_sniffs_after_success_and_replays_once() {
    timeout(Duration::from_secs(3), routed("socks"))
        .await
        .unwrap();
}

#[tokio::test]
async fn http_sniffs_after_success_and_replays_once() {
    timeout(Duration::from_secs(3), routed("http"))
        .await
        .unwrap();
}

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn socks_header(prefix: [u8; 3], ip: IpAddr) -> Vec<u8> {
    let mut header = prefix.to_vec();
    match ip {
        IpAddr::V4(ip) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            header.push(4);
            header.extend_from_slice(&ip.octets());
        }
    }
    header
}

fn ipv6_loopback<T>(result: std::io::Result<T>) -> Option<T> {
    match result {
        Ok(socket) => Some(socket),
        Err(err) if std::env::var_os("CI").is_some() => panic!("IPv6 loopback required: {err}"),
        Err(_) => None,
    }
}

async fn udp_round_trip(control_ip: IpAddr, destination: IpAddr) {
    timeout(Duration::from_secs(5), async {
        if control_ip == V6 && ipv6_loopback(TcpListener::bind((V6, 0)).await).is_none() {
            return;
        }
        if (control_ip == V6 || destination == V6) && ipv6_loopback(UdpSocket::bind((V6, 0)).await).is_none() {
            return;
        }
        let (server, addr) = start(json!({
            "inbounds":[{"protocol":"socks","tag":"in","listen":control_ip,"port":0,"settings":{"udp":true}}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        })).await;
        assert_eq!(addr.ip(), control_ip);
        let mut control = socks(addr).await;
        control.write_all(&[5,3,0,1,0,0,0,0,0,0]).await.unwrap();
        let expected = socks_header([5,0,0], control_ip);
        let mut reply = vec![0; expected.len()];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, expected);
        let relay = SocketAddr::new(control_ip, control.read_u16().await.unwrap());
        assert_ne!(relay.port(), 0);
        let target = UdpSocket::bind((destination,0)).await.unwrap();
        let client = UdpSocket::bind((control_ip,0)).await.unwrap();
        let mut packet = socks_header([0,0,0], destination);
        packet.extend_from_slice(&target.local_addr().unwrap().port().to_be_bytes());
        packet.extend_from_slice(b"datagram");
        client.send_to(&packet,relay).await.unwrap();
        let mut buf = [0;64];
        let (n,peer) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"datagram");
        target.send_to(&buf[..n],peer).await.unwrap();
        let (n,from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(from,relay);
        assert_eq!(&buf[..n],packet);
        drop(control);
        server.stop().await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn ipv6_control_uses_ipv6_udp_relay_for_ipv4_destination() {
    udp_round_trip(V6, V4).await;
}

#[tokio::test]
async fn ipv6_control_uses_ipv6_udp_relay_for_ipv6_destination() {
    udp_round_trip(V6, V6).await;
}

#[tokio::test]
async fn ipv4_control_uses_ipv4_udp_relay_for_ipv4_destination() {
    udp_round_trip(V4, V4).await;
}

#[tokio::test]
async fn ipv4_control_uses_ipv4_udp_relay_for_ipv6_destination() {
    udp_round_trip(V4, V6).await;
}

async fn direct_tunnel(protocol: &str, target: TcpListener) -> (ProxyServer, TcpStream, TcpStream) {
    let destination = target.local_addr().unwrap();
    let (server, addr) = start(json!({
        "inbounds":[{"protocol":protocol,"tag":"in","listen":destination.ip(),"port":0}],
        "outbounds":[{"protocol":"freedom","tag":"direct"}]
    }))
    .await;
    assert_eq!(addr.ip(), destination.ip());
    let client = tunnel(protocol, addr, destination).await;
    let (origin, _) = target.accept().await.unwrap();
    (server, client, origin)
}

async fn ipv6_tunnel(protocol: &str) {
    timeout(Duration::from_secs(5), async {
        let Some(target) = ipv6_loopback(TcpListener::bind((V6, 0)).await) else {
            return;
        };
        let (server, mut client, mut origin) = direct_tunnel(protocol, target).await;
        exchange(&mut client, &mut origin).await;
        drop((client, origin));
        server.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_tunnels_ipv6_loopback() {
    ipv6_tunnel("http").await;
}

#[tokio::test]
async fn socks_connect_tunnels_ipv6_loopback() {
    ipv6_tunnel("socks").await;
}

#[tokio::test]
async fn graceful_stop_drains_active_tunnel_and_allows_restart() {
    timeout(Duration::from_secs(8), async {
        let target = TcpListener::bind((V4, 0)).await.unwrap();
        let (server, mut client, mut origin) = direct_tunnel("socks", target).await;
        let finish = async {
            while !server.listen_addrs().await.is_empty() {
                tokio::task::yield_now().await;
            }
            exchange(&mut client, &mut origin).await;
            drop((client, origin));
        };
        let (outcome, ()) = tokio::join!(server.stop_with_grace(Duration::from_secs(5)), finish);
        assert_eq!(outcome.unwrap(), ShutdownOutcome::Clean);
        server.start().await.unwrap();
        let addr = server.listen_addrs().await[0];
        drop(socks(addr).await);
        server.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn graceful_stop_reports_forced_when_active_tunnel_outlasts_budget() {
    timeout(Duration::from_secs(5), async {
        let target = TcpListener::bind((V4, 0)).await.unwrap();
        let (server, client, origin) = direct_tunnel("socks", target).await;
        let addr = server.listen_addrs().await[0];
        let budget = Duration::from_millis(100);
        let started = tokio::time::Instant::now();
        let outcome = server.stop_with_grace(budget).await.unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert!(started.elapsed() >= budget);
        assert!(server.listen_addrs().await.is_empty());
        #[cfg(unix)]
        let _rebound = xray_transport::tcp::TcpServer::bind(&addr.to_string())
            .await
            .expect("forced shutdown must release the TCP listener");
        #[cfg(not(unix))]
        assert!(TcpStream::connect(addr).await.is_err());
        drop((client, origin));
    })
    .await
    .unwrap();
}

async fn chained(protocol: &str, listener: &str) {
    let mut settings = json!({"users":[{"user":"demo","pass":"fixture"}]});
    if listener == "socks" {
        settings["auth"] = json!("password");
    }
    let (upstream, proxy) = start(json!({
        "inbounds":[{"protocol":listener,"listen":"127.0.0.1","tag":"up","settings":settings}],
        "outbounds":[{"protocol":"freedom","tag":"direct"}]
    }))
    .await;
    let (local, addr) = start(json!({
        "inbounds":[{"protocol":"socks","listen":"127.0.0.1","tag":"in"}],
        "outbounds":[{"protocol":protocol,"tag":"proxy","settings":{
            "address":"127.0.0.1","port":proxy.port(),"user":"demo","pass":"fixture"
        }}]
    }))
    .await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tunnel("socks", addr, target.local_addr().unwrap()).await;
    let (mut origin, _) = target.accept().await.unwrap();
    exchange(&mut client, &mut origin).await;
    drop((client, origin));
    local.stop().await.unwrap();
    upstream.stop().await.unwrap();
}

async fn exchange(client: &mut TcpStream, origin: &mut TcpStream) {
    let mut data = [0; 4];
    client.write_all(b"ping").await.unwrap();
    origin.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ping");
    origin.write_all(b"pong").await.unwrap();
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"pong");
}

#[tokio::test]
async fn authenticated_upstreams_including_mixed_port() {
    for (protocol, listener) in [("socks", "socks"), ("http", "http"), ("http", "socks")] {
        timeout(Duration::from_secs(5), chained(protocol, listener))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn socks_chain_preserves_upstream_failure_codes() {
    timeout(Duration::from_secs(5), async {
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (local, addr) = start(json!({
            "inbounds":[{"protocol":"socks","listen":"127.0.0.1","tag":"in"}],
            "outbounds":[{"protocol":"socks","tag":"via","settings":{
                "address":"127.0.0.1","port":peer.local_addr().unwrap().port()
            }}]
        }))
        .await;
        for code in [5, 2, 3, 4, 6, 7, 8, 255] {
            let mut client = socks(addr).await;
            let request = [5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
            client.write_all(&request).await.unwrap();
            let (mut server, _) = peer.accept().await.unwrap();
            let mut greeting = [0; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            server.write_all(&[5, 0]).await.unwrap();
            let mut buf = [0; 10];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, request);
            server
                .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf[1], if code > 8 { 1 } else { code });
        }
        local.stop().await.unwrap();
    })
    .await
    .unwrap();
}

fn listener_config(v6only: bool) -> serde_json::Value {
    json!({
        "inbounds":[{"protocol":"socks","tag":"in","listen":"::","port":0,
            "streamSettings":{"sockopt":{"v6only":v6only}},
            "settings":{"udp":true}}],
        "outbounds":[{"protocol":"blackhole","tag":"other"},{"protocol":"freedom","tag":"direct"}],
        "routing":{"rules":[{"type":"field","ip":["127.0.0.1"],"outboundTag":"direct"}]}
    })
}

#[tokio::test]
async fn ipv6_only_proxy_leaves_the_ipv4_port_available() {
    if ipv6_loopback(TcpListener::bind((V6, 0)).await).is_none() {
        return;
    }
    for attempt in 1..=3 {
        let (server, addr) = start(listener_config(true)).await;
        let ipv4 = TcpListener::bind((V4, addr.port())).await;
        server.stop().await.unwrap();
        match ipv4 {
            Ok(_) => return,
            Err(err) if attempt < 3 && err.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(err) => panic!("IPv6-only proxy on {addr} must leave IPv4 available: {err}"),
        }
    }
}

#[tokio::test]
async fn wildcard_listener_respects_explicit_family_and_routes_mapped_loopback() {
    if ipv6_loopback(TcpListener::bind((V6, 0)).await).is_none() {
        return;
    }
    timeout(Duration::from_secs(12), async {
        for v6only in [true, false] {
            let (server, addr) = start(listener_config(v6only)).await;
            for ip in [V6, V4] {
                let proxy = SocketAddr::new(ip, addr.port());
                if v6only && ip == V4 {
                    continue;
                }
                let origin = TcpListener::bind((V4, 0)).await.unwrap();
                let mut client = tunnel("socks", proxy, origin.local_addr().unwrap()).await;
                let (mut remote, _) = origin.accept().await.unwrap();
                exchange(&mut client, &mut remote).await;
                let mut udp = socks(proxy).await;
                udp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let expected = socks_header([5, 0, 0], ip);
                let mut reply = vec![0; expected.len()];
                udp.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, expected);
                assert_ne!(udp.read_u16().await.unwrap(), 0);
            }
            server.stop().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn nested_download_cannot_silently_accept_listener_options() {
    use xray_proxy::config::Config;
    for section in ["inbounds", "outbounds"] {
        let mut value = listener_config(true);
        value[section][0]["streamSettings"] = json!({
            "xhttpSettings":{"downloadSettings":{"sockopt":{"v6only":true}}}
        });
        let config: Config = serde_json::from_value(value).unwrap();
        assert!(config.compile().unwrap_err().to_string().contains("v6only"));
        assert!(!config.validate_detailed().is_empty());
    }
}

#[tokio::test]
async fn duplicate_inbound_tags_fail_validate_and_start_with_conflict_indices() {
    use xray_proxy::config::Config;
    for (tags, swap) in [
        ([None, None], false),
        ([None, None], true),
        ([Some("dup"), Some("dup")], false),
        ([Some("dup"), Some("dup")], true),
    ] {
        let mut inbounds = vec![
            json!({"protocol":"socks","listen":"127.0.0.1","port":0}),
            json!({"protocol":"http","listen":"127.0.0.1","port":0}),
        ];
        for (inbound, tag) in inbounds.iter_mut().zip(tags) {
            if let Some(tag) = tag {
                inbound["tag"] = json!(tag);
            }
        }
        if swap {
            inbounds.swap(0, 1);
        }
        let config: Config = serde_json::from_value(json!({
            "inbounds": inbounds,
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]
        }))
        .unwrap();
        let compile_error = config.compile().unwrap_err().to_string();
        assert!(compile_error.contains("inbounds[0]"), "{compile_error}");
        assert!(compile_error.contains("inbounds[1]"), "{compile_error}");
        if tags[0].is_none() {
            assert!(compile_error.contains("empty"), "{compile_error}");
        } else {
            assert!(compile_error.contains("dup"), "{compile_error}");
        }
        let issues = config.validate_detailed();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].path, "config");
        assert_eq!(issues[0].message, compile_error);
        let start_error = ProxyServer::new(config)
            .start()
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(start_error, compile_error);
    }
}

fn sniffing_multi_config(socks_first: bool, sniffing_protocol: &str) -> serde_json::Value {
    let inbound = |protocol: &str| {
        let mut entry = json!({
            "protocol": protocol,
            "tag": format!("{protocol}-in"),
            "listen": "127.0.0.1",
            "port": 0
        });
        if protocol == sniffing_protocol {
            entry["sniffing"] =
                json!({"enabled": true, "routeOnly": true, "destOverride": ["http"]});
        }
        entry
    };
    let inbounds = if socks_first {
        vec![inbound("socks"), inbound("http")]
    } else {
        vec![inbound("http"), inbound("socks")]
    };
    json!({
        "inbounds": inbounds,
        "outbounds": [{"protocol":"blackhole","tag":"other"},{"protocol":"freedom","tag":"web"}],
        "routing": {"rules": [{"type":"field","protocol":["http"],"outboundTag":"web"}]}
    })
}

async fn assert_sniff_policy(addr: SocketAddr, protocol: &str, sniffs: bool) {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tunnel(protocol, addr, target.local_addr().unwrap()).await;
    let payload = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let _ = client.write_all(payload).await;
    if sniffs {
        let (mut remote, _) = timeout(Duration::from_secs(2), target.accept())
            .await
            .unwrap()
            .unwrap();
        let mut received = vec![0; payload.len()];
        timeout(Duration::from_secs(2), remote.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
    } else {
        let accepted = timeout(Duration::from_millis(150), target.accept()).await;
        assert!(
            accepted.is_err(),
            "{protocol} listener applied another inbound's sniffing"
        );
    }
    drop(client);
}

#[tokio::test]
async fn multi_inbound_listeners_keep_own_protocol_and_sniffing_across_order() {
    timeout(Duration::from_secs(8), async {
        for socks_first in [true, false] {
            for sniffing_protocol in ["socks", "http"] {
                let (server, addrs) =
                    start_all(sniffing_multi_config(socks_first, sniffing_protocol)).await;
                assert_eq!(addrs.len(), 2);
                let (socks_addr, http_addr) = if socks_first {
                    (addrs[0], addrs[1])
                } else {
                    (addrs[1], addrs[0])
                };
                assert_sniff_policy(socks_addr, "socks", sniffing_protocol == "socks").await;
                assert_sniff_policy(http_addr, "http", sniffing_protocol == "http").await;
                server.stop().await.unwrap();
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn single_empty_tag_remains_valid_alongside_a_named_inbound() {
    timeout(Duration::from_secs(5), async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (server, addrs) = start_all(json!({
            "inbounds": [
                {"protocol":"socks","listen":"127.0.0.1","port":0},
                {"protocol":"http","tag":"http-in","listen":"127.0.0.1","port":0}
            ],
            "outbounds": [{"protocol":"freedom","tag":"direct"}]
        }))
        .await;
        assert_eq!(addrs.len(), 2);
        for (protocol, addr) in [("socks", addrs[0]), ("http", addrs[1])] {
            let mut client = tunnel(protocol, addr, target.local_addr().unwrap()).await;
            let (mut origin, _) = target.accept().await.unwrap();
            exchange(&mut client, &mut origin).await;
            drop((client, origin));
        }
        server.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn v6only_requires_a_supported_ipv6_listener() {
    use xray_proxy::config::Config;
    let mut value = listener_config(true);
    let options = value["inbounds"][0]["streamSettings"].take();
    value["outbounds"][0]["streamSettings"] = options;
    let config: Config = serde_json::from_value(value).unwrap();
    assert!(config.compile().unwrap_err().to_string().contains("v6only"));
    let mut value = listener_config(true);
    value["inbounds"][0]["settings"]["ip"] = json!("127.0.0.1");
    assert!(
        serde_json::from_value::<Config>(value)
            .unwrap()
            .compile()
            .is_err()
    );
    let mut value = listener_config(false);
    value["inbounds"][0]["listen"] = json!("::1");
    assert!(
        serde_json::from_value::<Config>(value)
            .unwrap()
            .compile()
            .is_err()
    );
    for listen in ["127.0.0.1", "proxy.sock"] {
        let mut value = listener_config(true);
        value["inbounds"][0]["listen"] = json!(listen);
        let config: Config = serde_json::from_value(value).unwrap();
        assert!(config.compile().is_err());
    }
    for options in [
        json!({"v6only":"false"}),
        json!({"v6only":false,"unknown":1}),
    ] {
        let mut value = listener_config(true);
        value["inbounds"][0]["streamSettings"]["sockopt"] = options;
        assert!(serde_json::from_value::<Config>(value).is_err());
    }
}

fn free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn failed_start_releases_earlier_binds_without_yielding() {
    timeout(Duration::from_secs(5), async {
        let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let first_port = free_local_port();
        let server = ProxyServer::new(
            serde_json::from_value(json!({
                "inbounds": [
                    {"protocol":"socks","tag":"first","listen":"127.0.0.1","port":first_port},
                    {"protocol":"socks","tag":"second","listen":"127.0.0.1","port":occupied_port}
                ],
                "outbounds": [{"protocol":"freedom","tag":"direct"}]
            }))
            .unwrap(),
        );
        let error = server.start().await.unwrap_err().to_string();
        assert!(error.contains("failed to bind"), "{error}");
        let rebound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first_port));
        assert!(rebound.is_ok(), "first listener still bound: {rebound:?}");
        assert_eq!(server.status().await.state, "stopped");
        drop(rebound);
        drop(occupied);

        let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let api_port = occupied.local_addr().unwrap().port();
        let first_port = free_local_port();
        let server = ProxyServer::new(
            serde_json::from_value(json!({
                "inbounds": [
                    {"protocol":"socks","tag":"in","listen":"127.0.0.1","port":first_port}
                ],
                "outbounds": [{"protocol":"freedom","tag":"direct"}],
                "api": {"listen": format!("127.0.0.1:{api_port}")}
            }))
            .unwrap(),
        );
        let error = server.start().await.unwrap_err().to_string();
        assert!(error.contains("failed to bind API"), "{error}");
        let rebound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first_port));
        assert!(
            rebound.is_ok(),
            "inbound listener survived API bind failure: {rebound:?}"
        );
        assert_eq!(server.status().await.state, "stopped");
        drop(rebound);
        drop(occupied);
    })
    .await
    .unwrap();
}

async fn try_echo_once(client: &mut TcpStream, origin: &mut TcpStream) -> bool {
    timeout(Duration::from_millis(500), async {
        let mut buf = [0u8; 4];
        client.write_all(b"ping").await.ok()?;
        origin.read_exact(&mut buf).await.ok()?;
        if &buf != b"ping" {
            return None;
        }
        origin.write_all(b"pong").await.ok()?;
        client.read_exact(&mut buf).await.ok()?;
        if &buf != b"pong" {
            return None;
        }
        Some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

#[cfg(unix)]
#[tokio::test]
async fn failed_start_unlinks_unix_socket_bound_before_error() {
    timeout(Duration::from_secs(5), async {
        let dir =
            std::env::temp_dir().join(format!("xun-failed-start-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("listener.sock");
        let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let server = ProxyServer::new(
            serde_json::from_value(json!({
                "inbounds": [
                    {"protocol":"socks","tag":"unix","listen": path.to_string_lossy()},
                    {"protocol":"socks","tag":"second","listen":"127.0.0.1","port":occupied_port}
                ],
                "outbounds": [{"protocol":"freedom","tag":"direct"}]
            }))
            .unwrap(),
        );
        assert!(server.start().await.is_err());
        assert!(
            !path.exists(),
            "failed start left the unix socket path behind"
        );
        let rebound = tokio::net::UnixListener::bind(&path);
        assert!(
            rebound.is_ok(),
            "unix socket could not be rebound: {rebound:?}"
        );
        assert_eq!(server.status().await.state, "stopped");
        drop(rebound);
        drop(occupied);
        let _ = std::fs::remove_dir_all(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forced_stops_cancel_and_reap_relay_tasks_before_next_run() {
    timeout(Duration::from_secs(10), async {
        let target = TcpListener::bind((V4, 0)).await.unwrap();
        let (server, mut client, mut origin) = direct_tunnel("socks", target).await;
        assert!(try_echo_once(&mut client, &mut origin).await);

        server.stop().await.unwrap();
        assert_eq!(server.stats().await.connections_active, 0);
        assert_eq!(server.status().await.state, "stopped");
        assert!(
            !try_echo_once(&mut client, &mut origin).await,
            "zero-budget stop left the previous relay echoing"
        );
        drop((client, origin));

        server.start().await.unwrap();
        assert_eq!(server.stats().await.connections_active, 0);
        let addr = server.listen_addrs().await[0];
        let target = TcpListener::bind((V4, 0)).await.unwrap();
        let mut client = tunnel("socks", addr, target.local_addr().unwrap()).await;
        let (mut origin, _) = target.accept().await.unwrap();
        assert!(try_echo_once(&mut client, &mut origin).await);

        let started = tokio::time::Instant::now();
        let outcome = server
            .stop_with_grace(Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Forced);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert_eq!(server.stats().await.connections_active, 0);
        assert_eq!(server.status().await.state, "stopped");
        assert!(
            !try_echo_once(&mut client, &mut origin).await,
            "timed-out drain left the previous relay echoing"
        );
        drop((client, origin));

        server.start().await.unwrap();
        let outcome = server
            .stop_with_grace(Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Clean);
    })
    .await
    .unwrap();
}

async fn api_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").expect("response shape");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    (status, body.to_string())
}

fn api_server_config(api_port: u16) -> serde_json::Value {
    json!({
        "inbounds": [{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":0}],
        "outbounds": [{"protocol":"freedom","tag":"direct"}],
        "api": {"listen": format!("127.0.0.1:{api_port}")}
    })
}

#[tokio::test]
async fn api_stop_cancels_inflight_connections_before_returning() {
    timeout(Duration::from_secs(5), async {
        let api_port = free_local_port();
        let server = ProxyServer::new(serde_json::from_value(api_server_config(api_port)).unwrap());
        server.start().await.unwrap();
        let api_addr = SocketAddr::new(V4, api_port);
        let mut stream = TcpStream::connect(api_addr).await.unwrap();
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let outcome = server
            .stop_with_grace(Duration::from_millis(500))
            .await
            .unwrap();
        assert_eq!(outcome, ShutdownOutcome::Clean);
        assert_eq!(server.status().await.state, "stopped");

        let _ = stream.write_all(b"\r\n").await;
        let mut response = Vec::new();
        let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut response))
            .await
            .expect("API connection stayed open after stop returned");
        assert!(
            response.is_empty(),
            "API responded after stop returned: {:?}",
            String::from_utf8_lossy(&response)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn readyz_stays_probeable_during_drain_and_tunnel_completes_cleanly() {
    timeout(Duration::from_secs(8), async {
        let api_port = free_local_port();
        let target = TcpListener::bind((V4, 0)).await.unwrap();
        let server = ProxyServer::new(serde_json::from_value(api_server_config(api_port)).unwrap());
        server.start().await.unwrap();
        let addr = server.listen_addrs().await[0];
        let mut client = tunnel("socks", addr, target.local_addr().unwrap()).await;
        let (mut origin, _) = target.accept().await.unwrap();
        let api_addr = SocketAddr::new(V4, api_port);

        let stop = server.stop_with_grace(Duration::from_secs(5));
        let probe = async {
            while server.status().await.state != "stopping" {
                tokio::task::yield_now().await;
            }
            let (status, body) = api_get(api_addr, "/readyz").await;
            assert_eq!(status, 503, "{body}");
            assert!(body.contains("stopping"), "{body}");
            assert!(
                try_echo_once(&mut client, &mut origin).await,
                "established tunnel stopped echoing during drain"
            );
            drop((client, origin));
        };
        let (outcome, ()) = tokio::join!(stop, probe);
        assert_eq!(outcome.unwrap(), ShutdownOutcome::Clean);
        assert_eq!(server.status().await.state, "stopped");
    })
    .await
    .unwrap();
}
