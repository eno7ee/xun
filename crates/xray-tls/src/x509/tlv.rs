//! Minimal DER tag-length-value reader.
//!
//! The X.509 layer needs the *raw* bytes of a few fields — the TBS
//! certificate, the issuer name and the subject name — because signature
//! verification must run over the bytes the peer actually signed, and name
//! matching must compare the peer's encoding rather than a re-encoding
//!. Re-encoding is not byte-stable: a certificate whose names
//! use a non-canonical string form would otherwise stop matching its
//! issuer.

/// A DER tag-length-value triple.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    /// Identifier octet.
    pub(crate) tag: u8,
    /// The complete encoding: identifier, length and content.
    pub(crate) full: &'a [u8],
    /// The content octets.
    pub(crate) content: &'a [u8],
}

/// The input is not well-formed DER.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TlvError;

impl core::fmt::Display for TlvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("malformed DER")
    }
}

/// Read one TLV from the front of `input`.
pub(crate) fn read_tlv(input: &[u8]) -> Result<Tlv<'_>, TlvError> {
    if input.is_empty() {
        return Err(TlvError);
    }
    let tag = input[0];
    let mut offset = 1;

    // High tag number form: the identifier continues in following octets.
    if tag & 0x1f == 0x1f {
        loop {
            if offset >= input.len() {
                return Err(TlvError);
            }
            let byte = input[offset];
            offset += 1;
            if byte & 0x80 == 0 {
                break;
            }
        }
    }

    if offset >= input.len() {
        return Err(TlvError);
    }
    let first = input[offset];
    offset += 1;
    let length = if first < 0x80 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        // Indefinite length is not valid DER; four length octets cover any
        // certificate field.
        if count == 0 || count > 4 || offset + count > input.len() {
            return Err(TlvError);
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | input[offset] as usize;
            offset += 1;
        }
        value
    };

    if input.len() - offset < length {
        return Err(TlvError);
    }
    Ok(Tlv {
        tag,
        full: &input[..offset + length],
        content: &input[offset..offset + length],
    })
}

/// Split a constructed value into its children.
pub(crate) fn children(content: &[u8]) -> Result<Vec<Tlv<'_>>, TlvError> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let tlv = read_tlv(rest)?;
        rest = &rest[tlv.full.len()..];
        out.push(tlv);
    }
    Ok(out)
}

/// Wrap DER content octets in a SEQUENCE header.
///
/// The length is written in the minimal form DER requires, so wrapping the
/// content of a DER value reproduces its complete encoding byte for byte.
/// This is how the contents-only fields of the built-in root set — the
/// subject name and the `subjectPublicKeyInfo` — are turned back into
/// parseable values.
pub(crate) fn der_sequence(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(0x30);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    }
    out.extend_from_slice(content);
    out
}
