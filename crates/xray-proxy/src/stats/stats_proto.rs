//! Hand-written protobuf (proto3) codecs for the gRPC StatsService wire
//! face, following the `geodata.rs` precedent.
//!
//! Message shapes are pinned to the stats service
//! `.proto` (see
//! `docs/design/grpc-stats-service.md`); the `GetUsersStats` pair
//! is served here as well. Encoding follows
//! proto3 implicit-presence rules — default-valued scalars are omitted —
//! while decoding accepts unknown fields (skipped) and missing fields
//! (defaults), matching generated-protobuf tolerance. Map entries always
//! carry both key and value (decoders treat a missing side as the default
//! either way).

/// Decoding failure with a human-readable reason (surfaced as gRPC
/// `Internal`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DecodeError(pub(crate) &'static str);

pub(crate) const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
pub(crate) const WIRE_LEN: u64 = 2;
const WIRE_FIXED32: u64 = 5;

fn put_uvarint(out: &mut Vec<u8>, mut value: u64) {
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

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u64) {
    put_uvarint(out, (u64::from(field) << 3) | wire);
}

/// `int64`/`uint32`/`uint64`/`bool` field; `value == 0` is omitted (proto3
/// implicit presence).
fn put_int(out: &mut Vec<u8>, field: u32, value: u64) {
    if value != 0 {
        put_tag(out, field, WIRE_VARINT);
        put_uvarint(out, value);
    }
}

fn put_bool(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        put_tag(out, field, WIRE_VARINT);
        put_uvarint(out, 1);
    }
}

/// Length-delimited field; `value` is written unconditionally (callers
/// gate on emptiness for proto3 implicit-presence scalars, and never gate
/// for repeated elements or embedded messages).
fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_tag(out, field, WIRE_LEN);
    put_uvarint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn put_string(out: &mut Vec<u8>, field: u32, value: &str) {
    put_bytes(out, field, value.as_bytes());
}

/// String field for proto3 implicit-presence scalars: empty is omitted.
/// Unconditional writes stay reserved for repeated elements and map-entry
/// keys, which are always on the wire.
fn put_string_scalar(out: &mut Vec<u8>, field: u32, value: &str) {
    if !value.is_empty() {
        put_string(out, field, value);
    }
}

/// Unconditional varint field: map-entry values are always written,
/// whatever the value (map entries carry both sides).
fn put_int_raw(out: &mut Vec<u8>, field: u32, value: u64) {
    put_tag(out, field, WIRE_VARINT);
    put_uvarint(out, value);
}

fn put_message(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_bytes(out, field, value);
}

/// Cursor over an encoded message.
///
/// Shared with the geodata decoder (`geodata.rs`), which parses the same
/// wire subset; structural failures surface as [`DecodeError`] and callers
/// add their own context.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes consumed from the message buffer.
    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(crate) fn uvarint(&mut self) -> Result<u64, DecodeError> {
        let first = *self
            .buf
            .get(self.pos)
            .ok_or(DecodeError("truncated varint"))?;
        self.pos += 1;
        if first < 128 {
            return Ok(u64::from(first));
        }
        let mut value = u64::from(first & 0x7f);
        for shift in (7..64).step_by(7) {
            let Some(&byte) = self.buf.get(self.pos) else {
                return Err(DecodeError("truncated varint"));
            };
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(DecodeError("varint overflows 64 bits"))
    }

    /// Next field header as `(field number, wire type)`.
    pub(crate) fn tag(&mut self) -> Result<(u32, u64), DecodeError> {
        let tag = self.uvarint()?;
        let field = u32::try_from(tag >> 3).map_err(|_| DecodeError("field number overflow"))?;
        if field == 0 {
            return Err(DecodeError("field number 0 is reserved"));
        }
        Ok((field, tag & 0x7))
    }

    /// Payload of a length-delimited field.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.uvarint()?;
        let end = self
            .pos
            .checked_add(len as usize)
            .ok_or(DecodeError("length overflow"))?;
        let Some(bytes) = self.buf.get(self.pos..end) else {
            return Err(DecodeError("truncated length-delimited field"));
        };
        self.pos = end;
        Ok(bytes)
    }

    pub(crate) fn string(&mut self) -> Result<String, DecodeError> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DecodeError("invalid UTF-8 in string"))
    }

    /// Borrowed UTF-8 string payload; the lifetime ties to the message
    /// buffer (used by the geodata section decoder).
    pub(crate) fn str(&mut self) -> Result<&'a str, DecodeError> {
        let bytes = self.bytes()?;
        std::str::from_utf8(bytes).map_err(|_| DecodeError("invalid UTF-8 in string"))
    }

    /// Skip an unknown field of any supported wire type.
    pub(crate) fn skip(&mut self, wire: u64) -> Result<(), DecodeError> {
        match wire {
            WIRE_VARINT => self.uvarint().map(|_| ()),
            WIRE_FIXED64 => self
                .buf
                .get(self.pos..self.pos + 8)
                .map(|_| self.pos += 8)
                .ok_or(DecodeError("truncated fixed64")),
            WIRE_LEN => self.bytes().map(|_| ()),
            WIRE_FIXED32 => self
                .buf
                .get(self.pos..self.pos + 4)
                .map(|_| self.pos += 4)
                .ok_or(DecodeError("truncated fixed32")),
            _ => Err(DecodeError("unsupported wire type (groups?)")),
        }
    }
}

/// Generate a message's `decode` body: the passed field arms run against
/// `message`/`reader`, and every unmatched field is skipped (protobuf
/// unknown-field semantics). The loop and the skip rule have one home, so
/// they cannot drift between messages.
macro_rules! decode_fields {
    ($message:ident, $reader:ident, $buf:ident; $($pattern:pat => $apply:block),* $(,)?) => {
        pub(crate) fn decode($buf: &[u8]) -> Result<Self, DecodeError> {
            let mut $message = Self::default();
            let mut $reader = Reader::new($buf);
            while !$reader.at_end() {
                let (field, wire) = $reader.tag()?;
                match (field, wire) {
                    $($pattern => $apply,)*
                    _ => $reader.skip(wire)?,
                }
            }
            Ok($message)
        }
    };
}

/// `GetStatsRequest` — also the request shape of `GetStatsOnline` and
/// `GetStatsOnlineIpList` (`command.proto`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetStatsRequest {
    pub(crate) name: String,
    pub(crate) reset: bool,
}

impl GetStatsRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string_scalar(&mut out, 1, &self.name);
        put_bool(&mut out, 2, self.reset);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.name = reader.string()?; },
        (2, WIRE_VARINT) => { message.reset = reader.uvarint()? != 0; },
    );
}

/// `Stat` — a named counter value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Stat {
    pub(crate) name: String,
    pub(crate) value: i64,
}

impl Stat {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string_scalar(&mut out, 1, &self.name);
        // int64: negative values encode as 10-byte two's-complement varints.
        put_int(&mut out, 2, self.value as u64);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.name = reader.string()?; },
        (2, WIRE_VARINT) => { message.value = reader.uvarint()? as i64; },
    );
}

/// `GetStatsResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetStatsResponse {
    pub(crate) stat: Option<Stat>,
}

impl GetStatsResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(stat) = &self.stat {
            put_message(&mut out, 1, &stat.encode());
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.stat = Some(Stat::decode(reader.bytes()?)?); },
    );
}

/// `QueryStatsRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct QueryStatsRequest {
    pub(crate) pattern: String,
    pub(crate) reset: bool,
}

impl QueryStatsRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string_scalar(&mut out, 1, &self.pattern);
        put_bool(&mut out, 2, self.reset);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.pattern = reader.string()?; },
        (2, WIRE_VARINT) => { message.reset = reader.uvarint()? != 0; },
    );
}

/// `QueryStatsResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct QueryStatsResponse {
    pub(crate) stat: Vec<Stat>,
}

impl QueryStatsResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for stat in &self.stat {
            put_message(&mut out, 1, &stat.encode());
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.stat.push(Stat::decode(reader.bytes()?)?); },
    );
}

/// `SysStatsRequest` — empty message (`encode` yields no bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SysStatsRequest;

impl SysStatsRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    /// The message has no fields, so every field a client sends is unknown
    /// and ignored (protobuf unknown-field semantics).
    pub(crate) fn decode(_buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self)
    }
}

/// `SysStatsResponse` — runtime figures; rs fills `uptime`
/// and `alloc` (RSS approximation) and leaves the rest at zero (registered
/// approximation, `docs/design/grpc-stats-service.md`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SysStatsResponse {
    pub(crate) num_goroutine: u32,
    pub(crate) num_gc: u32,
    pub(crate) alloc: u64,
    pub(crate) total_alloc: u64,
    pub(crate) sys: u64,
    pub(crate) mallocs: u64,
    pub(crate) frees: u64,
    pub(crate) live_objects: u64,
    pub(crate) pause_total_ns: u64,
    pub(crate) uptime: u32,
}

impl SysStatsResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_int(&mut out, 1, u64::from(self.num_goroutine));
        put_int(&mut out, 2, u64::from(self.num_gc));
        put_int(&mut out, 3, self.alloc);
        put_int(&mut out, 4, self.total_alloc);
        put_int(&mut out, 5, self.sys);
        put_int(&mut out, 6, self.mallocs);
        put_int(&mut out, 7, self.frees);
        put_int(&mut out, 8, self.live_objects);
        put_int(&mut out, 9, self.pause_total_ns);
        put_int(&mut out, 10, u64::from(self.uptime));
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_VARINT) => { message.num_goroutine = reader.uvarint()? as u32; },
        (2, WIRE_VARINT) => { message.num_gc = reader.uvarint()? as u32; },
        (3, WIRE_VARINT) => { message.alloc = reader.uvarint()?; },
        (4, WIRE_VARINT) => { message.total_alloc = reader.uvarint()?; },
        (5, WIRE_VARINT) => { message.sys = reader.uvarint()?; },
        (6, WIRE_VARINT) => { message.mallocs = reader.uvarint()?; },
        (7, WIRE_VARINT) => { message.frees = reader.uvarint()?; },
        (8, WIRE_VARINT) => { message.live_objects = reader.uvarint()?; },
        (9, WIRE_VARINT) => { message.pause_total_ns = reader.uvarint()?; },
        (10, WIRE_VARINT) => { message.uptime = reader.uvarint()? as u32; },
    );
}

/// `GetStatsOnlineIpListResponse` — the `ips` map is carried as sorted
/// `(ip, last_seen)` pairs for deterministic encoding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetStatsOnlineIpListResponse {
    pub(crate) name: String,
    pub(crate) ips: Vec<(String, i64)>,
}

impl GetStatsOnlineIpListResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string_scalar(&mut out, 1, &self.name);
        for (key, value) in &self.ips {
            let mut entry = Vec::new();
            // Map entries always carry both sides regardless of defaults.
            put_string(&mut entry, 1, key);
            put_int_raw(&mut entry, 2, *value as u64);
            put_message(&mut out, 2, &entry);
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.name = reader.string()?; },
        (2, WIRE_LEN) => { message.ips.push(decode_map_entry(reader.bytes()?)?); },
    );
}

/// One `map<string, int64>` entry (`key` field 1, `value` field 2).
fn decode_map_entry(buf: &[u8]) -> Result<(String, i64), DecodeError> {
    let mut key = String::new();
    let mut value = 0i64;
    let mut reader = Reader::new(buf);
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, WIRE_LEN) => key = reader.string()?,
            (2, WIRE_VARINT) => value = reader.uvarint()? as i64,
            _ => reader.skip(wire)?,
        }
    }
    Ok((key, value))
}

/// `GetAllOnlineUsersRequest` — empty message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct GetAllOnlineUsersRequest;

impl GetAllOnlineUsersRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    /// The message has no fields, so every field a client sends is unknown
    /// and ignored (protobuf unknown-field semantics).
    pub(crate) fn decode(_buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self)
    }
}

/// `GetAllOnlineUsersResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetAllOnlineUsersResponse {
    pub(crate) users: Vec<String>,
}

impl GetAllOnlineUsersResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for user in &self.users {
            put_string(&mut out, 1, user);
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.users.push(reader.string()?); },
    );
}

/// `OnlineIPEntry` — one tracked IP with its last-seen unix seconds
/// (`GetUsersStatsResponse.users[].ips`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct OnlineIpEntry {
    pub(crate) ip: String,
    pub(crate) last_seen: i64,
}

impl OnlineIpEntry {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Repeated message elements carry their string field regardless of
        // emptiness; `last_seen` is a proto3 implicit-presence scalar.
        put_string(&mut out, 1, &self.ip);
        put_int(&mut out, 2, self.last_seen as u64);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.ip = reader.string()?; },
        (2, WIRE_VARINT) => { message.last_seen = reader.uvarint()? as i64; },
    );
}

/// `TrafficUserStat` — one user's uplink/downlink totals.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct TrafficUserStat {
    pub(crate) uplink: i64,
    pub(crate) downlink: i64,
}

impl TrafficUserStat {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_int(&mut out, 1, self.uplink as u64);
        put_int(&mut out, 2, self.downlink as u64);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_VARINT) => { message.uplink = reader.uvarint()? as i64; },
        (2, WIRE_VARINT) => { message.downlink = reader.uvarint()? as i64; },
    );
}

/// `UserStat` — one online user: email, tracked IPs, and the traffic
/// totals when the caller asked for them (`None` mirrors an unset message
/// field, which is absent from the wire).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct UserStat {
    pub(crate) email: String,
    pub(crate) ips: Vec<OnlineIpEntry>,
    pub(crate) traffic: Option<TrafficUserStat>,
}

impl UserStat {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string_scalar(&mut out, 1, &self.email);
        for entry in &self.ips {
            put_message(&mut out, 2, &entry.encode());
        }
        if let Some(traffic) = &self.traffic {
            put_message(&mut out, 3, &traffic.encode());
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.email = reader.string()?; },
        (2, WIRE_LEN) => { message.ips.push(OnlineIpEntry::decode(reader.bytes()?)?); },
        (3, WIRE_LEN) => { message.traffic = Some(TrafficUserStat::decode(reader.bytes()?)?); },
    );
}

/// `GetUsersStatsRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetUsersStatsRequest {
    pub(crate) include_traffic: bool,
    pub(crate) reset: bool,
}

impl GetUsersStatsRequest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bool(&mut out, 1, self.include_traffic);
        put_bool(&mut out, 2, self.reset);
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_VARINT) => { message.include_traffic = reader.uvarint()? != 0; },
        (2, WIRE_VARINT) => { message.reset = reader.uvarint()? != 0; },
    );
}

/// `GetUsersStatsResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GetUsersStatsResponse {
    pub(crate) users: Vec<UserStat>,
}

impl GetUsersStatsResponse {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for user in &self.users {
            put_message(&mut out, 1, &user.encode());
        }
        out
    }

    decode_fields!(message, reader, buf;
        (1, WIRE_LEN) => { message.users.push(UserStat::decode(reader.bytes()?)?); },
    );
}
