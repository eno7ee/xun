//! Simple REALITY client connection test
//!
//! Usage: cargo run --example test_client

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use xray_reality::config::RealityClientConfig;
use xray_reality::handshake::{HandshakeResult, RealityConnector};

// Server public key (corresponds to private key in config)
//PrivateKey: 4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE
const SERVER_PUBLIC_KEY: &str = "ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4";

#[tokio::main]
async fn main() {
    println!("=== XUN Client Connection Test ===\n");

    println!("[1] Testing raw TCP connection...");
    let addr: SocketAddr = "127.0.0.1:10443".parse().unwrap();

    match TcpStream::connect(addr).await {
        Ok(_) => println!("    ✓ TCP connection OK"),
        Err(e) => {
            println!("    ✗ TCP connection failed: {}", e);
            return;
        }
    }

    println!("\n[2] Testing REALITY handshake...");
    let config = RealityClientConfig {
        public_key: SERVER_PUBLIC_KEY.to_string(),
        server_name: "addons.mozilla.org".to_string(),
        short_id: "abcd1234".to_string(),
        fingerprint: "chrome".to_string(),
        post_quantum: false,
        mldsa65_verify: None,
    };

    println!("    Public key: {}", SERVER_PUBLIC_KEY);
    println!("    Server name: addons.mozilla.org");
    println!("    Short ID: abcd1234");

    let connector = match RealityConnector::new(config) {
        Ok(c) => {
            println!("    ✓ Connector created");
            c.with_timeout(Duration::from_secs(10))
        }
        Err(e) => {
            eprintln!("    ✗ Failed to create connector: {}", e);
            return;
        }
    };

    println!("\n[3] Connecting to {}...", addr);
    match connector.connect(addr).await {
        Ok(HandshakeResult::Success { .. }) => {
            println!("✅ SUCCESS: Handshake completed!");
        }
        Ok(HandshakeResult::RealCertificate) => {
            println!("⚠️ REAL CERTIFICATE: peer is a plain TLS server (fallback target)");
        }
        Ok(HandshakeResult::Failed { reason }) => {
            println!("❌ FAILED: {}", reason);
        }
        Err(e) => {
            println!("❌ ERROR: {}", e);
            println!("\n[4] Debug: Testing raw TLS handshake...");
            test_raw_handshake().await;
        }
    }
}

async fn test_raw_handshake() {
    let addr: SocketAddr = "127.0.0.1:10443".parse().unwrap();
    let mut stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            println!("    Connection failed: {}", e);
            return;
        }
    };

    let hello: Vec<u8> = vec![
        0x16, 0x03, 0x01, 0x00, 0x05, // TLS record header
        0x01, 0x00, 0x00, 0x01, 0x00, // Minimal handshake
    ];

    if let Err(e) = stream.write_all(&hello).await {
        println!("    Write failed: {}", e);
        return;
    }

    let mut buf = [0u8; 256];
    match stream.read(&mut buf).await {
        Ok(n) => {
            println!("Received {} bytes", n);
            if n > 0 {
                println!("    Content type: 0x{:02x}", buf[0]);
                if buf[0] == 0x15 {
                    println!("    Alert level: {}", buf[5]);
                    println!("    Alert desc: {}", buf[6]);
                }
            }
        }
        Err(e) => println!("    Read failed: {}", e),
    }
}
