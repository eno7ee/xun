//! VLESS header addon encoding (protobuf `Addons` message).
//!
//! Wire format: field 1 (`Flow`, string), field 2 (`Seed`, bytes). Only the
//! subset of the protobuf wire format that peers emit is decoded; unknown
//! fields are skipped so forward-compatible additions do not break parsing.

use crate::error::{VlessError, VlessResult};

/// Flow value selecting XTLS Vision.
pub const FLOW_VISION: &str = "xtls-rprx-vision";

/// Parsed VLESS header addons.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VlessAddons {
    /// Requested flow (e.g. [`FLOW_VISION`]); empty when absent.
    pub flow: String,
    /// Optional opaque seed bytes.
    pub seed: Vec<u8>,
}

impl VlessAddons {
    /// Addons carrying only a flow value.
    pub fn flow(flow: impl Into<String>) -> Self {
        Self {
            flow: flow.into(),
            seed: Vec::new(),
        }
    }

    /// Encode into protobuf bytes.
    ///
    /// Empty addons encode to an empty slice; peers write a zero addon-length
    /// byte instead of an empty message.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.flow.is_empty() {
            put_length_delimited(&mut out, 1, self.flow.as_bytes());
        }
        if !self.seed.is_empty() {
            put_length_delimited(&mut out, 2, &self.seed);
        }
        out
    }

    /// Parse addons from raw protobuf bytes.
    pub fn parse(data: &[u8]) -> VlessResult<Self> {
        let mut addons = Self::default();
        let mut rest = data;
        while !rest.is_empty() {
            let tag = u32::try_from(read_varint(&mut rest)?)
                .map_err(|_| VlessError::Protocol("addon tag varint exceeds u32".into()))?;
            let (field, wire) = (tag >> 3, tag & 0x7);
            match wire {
                2 => {
                    let len = usize::try_from(read_varint(&mut rest)?)
                        .map_err(|_| VlessError::Protocol("addon length exceeds usize".into()))?;
                    if rest.len() < len {
                        return Err(VlessError::BufferTooShort {
                            needed: len,
                            available: rest.len(),
                        });
                    }
                    let (value, tail) = rest.split_at(len);
                    rest = tail;
                    match field {
                        1 => {
                            addons.flow = String::from_utf8(value.to_vec()).map_err(|_| {
                                VlessError::Protocol("addon flow is not valid UTF-8".into())
                            })?;
                        }
                        2 => addons.seed = value.to_vec(),
                        _ => {}
                    }
                }
                0 => {
                    read_varint(&mut rest)?;
                }
                1 => {
                    if rest.len() < 8 {
                        return Err(VlessError::BufferTooShort {
                            needed: 8,
                            available: rest.len(),
                        });
                    }
                    rest = &rest[8..];
                }
                5 => {
                    if rest.len() < 4 {
                        return Err(VlessError::BufferTooShort {
                            needed: 4,
                            available: rest.len(),
                        });
                    }
                    rest = &rest[4..];
                }
                other => {
                    return Err(VlessError::Protocol(format!(
                        "unsupported addon wire type: {other}"
                    )));
                }
            }
        }
        Ok(addons)
    }
}

fn put_length_delimited(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_varint(out, ((field << 3) | 2) as u64);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn read_varint(buf: &mut &[u8]) -> VlessResult<u64> {
    let mut result: u64 = 0;
    for i in 0..10 {
        let Some(&byte) = buf.first() else {
            return Err(VlessError::BufferTooShort {
                needed: i + 1,
                available: i,
            });
        };
        *buf = &buf[1..];
        result |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(result);
        }
    }
    Err(VlessError::Protocol("addon varint too long".into()))
}
