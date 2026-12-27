//! TLS wire fixtures shared by the sniffing end-to-end tests.

#![allow(dead_code)]

/// The wire subset the sniff gate parses: a full TLS record wrapping a
/// ClientHello whose only extension is a server_name entry.
pub fn client_hello(sni: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(0);
    entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni.as_bytes());
    let mut body = Vec::new();
    body.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    body.extend_from_slice(&entry);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&body);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    let len = hello.len();
    handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    handshake.extend_from_slice(&hello);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}
