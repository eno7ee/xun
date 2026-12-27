//! Bounded soak workload helpers and pure checks for parsing, scheduling,
//! silent-idle EOF validation, and release polling.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::common::socks::connect_async;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const SOAK_DEFAULT_SECS: u64 = 330;
pub const SOAK_MIN_SECS: u64 = 60;
pub const SOAK_REAL_IDLE_MIN_SECS: u64 = 330;
pub const SOAK_RSS_WARMUP_SECS: u64 = 10;
pub const SOAK_CONN_IDLE: Duration = Duration::from_secs(300);
pub const IDLE_EOF_EARLY_SLACK: Duration = Duration::from_secs(5);
pub const IDLE_EOF_MAX: Duration = Duration::from_secs(325);
pub const SOAK_POST_IDLE_START: Duration = Duration::from_secs(340);
pub const CHURN_OP_BUDGET: Duration = Duration::from_secs(15);
pub const HALF_CLOSE_EOF_BUDGET: Duration = Duration::from_secs(5);
pub const UDP_OP_BUDGET: Duration = Duration::from_secs(10);

const LOW_WATERMARK_PRE_IDLE_LIMIT_MS: u64 = 280_000;

pub fn parse_soak_secs(raw: Option<&str>) -> Result<u64, String> {
    let Some(raw) = raw else {
        return Ok(SOAK_DEFAULT_SECS);
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid SOAK_SECS {raw:?}: expected an integer number of seconds"
        ));
    }
    let secs: u64 = raw
        .parse()
        .map_err(|error| format!("invalid SOAK_SECS {raw:?}: {error}"))?;
    if secs < SOAK_MIN_SECS {
        return Err(format!(
            "SOAK_SECS={secs} is below the minimum {SOAK_MIN_SECS}s"
        ));
    }
    Ok(secs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowWatermarkLoad {
    AllLongConnections,
    ActiveAfterSilentClose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LowWatermarkPlan {
    pub times: [Duration; 3],
    pub load: LowWatermarkLoad,
}

pub fn plan_low_watermarks(total_secs: u64, observe_idle: bool) -> LowWatermarkPlan {
    let total_ms = total_secs * 1000;
    let quarters = [
        Duration::from_millis(total_ms / 4),
        Duration::from_millis(total_ms / 2),
        Duration::from_millis(total_ms * 3 / 4),
    ];
    if !observe_idle {
        return LowWatermarkPlan {
            times: quarters,
            load: LowWatermarkLoad::AllLongConnections,
        };
    }
    if total_ms * 3 / 4 <= LOW_WATERMARK_PRE_IDLE_LIMIT_MS {
        return LowWatermarkPlan {
            times: quarters,
            load: LowWatermarkLoad::AllLongConnections,
        };
    }
    let start_ms = SOAK_POST_IDLE_START.as_millis() as u64;
    let span_ms = total_ms.saturating_sub(start_ms);
    LowWatermarkPlan {
        times: [
            Duration::from_millis(start_ms + span_ms / 4),
            Duration::from_millis(start_ms + span_ms / 2),
            Duration::from_millis(start_ms + span_ms * 3 / 4),
        ],
        load: LowWatermarkLoad::ActiveAfterSilentClose,
    }
}

#[derive(Default)]
pub struct FailFast {
    slot: Mutex<Option<String>>,
}

impl FailFast {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail(&self, message: impl Into<String>) {
        let mut slot = self.slot.lock().expect("fail-fast slot");
        if slot.is_none() {
            *slot = Some(message.into());
        }
    }

    pub fn take(&self) -> Option<String> {
        self.slot.lock().expect("fail-fast slot").take()
    }

    pub fn check(&self) {
        if let Some(message) = self.take() {
            panic!("{message}");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChurnKind {
    Normal,
    HalfClose,
    AbortedGreeting,
    AbortedConnect,
}

impl ChurnKind {
    pub fn for_step(step: u64) -> Self {
        match step % 8 {
            5 => Self::HalfClose,
            6 => Self::AbortedGreeting,
            7 => Self::AbortedConnect,
            _ => Self::Normal,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChurnStats {
    pub rounds: u64,
    pub normal: u64,
    pub half_close: u64,
    pub aborted_handshake: u64,
    pub recovery: u64,
}

impl ChurnStats {
    pub fn observe(&mut self, kind: ChurnKind) {
        self.rounds += 1;
        match kind {
            ChurnKind::Normal => self.normal += 1,
            ChurnKind::HalfClose => {
                self.half_close += 1;
                self.recovery += 1;
            }
            ChurnKind::AbortedGreeting | ChurnKind::AbortedConnect => {
                self.aborted_handshake += 1;
                self.recovery += 1;
            }
        }
    }

    pub fn add(&mut self, other: Self) {
        self.rounds += other.rounds;
        self.normal += other.normal;
        self.half_close += other.half_close;
        self.aborted_handshake += other.aborted_handshake;
        self.recovery += other.recovery;
    }
}

pub async fn churn_normal(socks_addr: SocketAddr, echo_addr: SocketAddr) -> Result<(), String> {
    let mut sock = connect_async(socks_addr, echo_addr).await?;
    super::round_trip(&mut sock).await?;
    sock.shutdown()
        .await
        .map_err(|error| format!("normal shutdown: {error}"))?;
    Ok(())
}

async fn expect_eof(sock: &mut TcpStream, label: &str) -> Result<(), String> {
    let mut buf = [0u8; 16];
    let read = timeout(HALF_CLOSE_EOF_BUDGET, sock.read(&mut buf))
        .await
        .map_err(|_| format!("{label}: server did not close the connection"))?
        .map_err(|error| format!("{label}: read error: {error}"))?;
    if read != 0 {
        return Err(format!("{label}: expected clean EOF, got {read} bytes"));
    }
    Ok(())
}

async fn half_close_once(socks_addr: SocketAddr, echo_addr: SocketAddr) -> Result<(), String> {
    let mut sock = connect_async(socks_addr, echo_addr).await?;
    super::round_trip(&mut sock).await?;
    sock.shutdown()
        .await
        .map_err(|error| format!("half-close shutdown: {error}"))?;
    expect_eof(&mut sock, "half-close").await
}

async fn aborted_greeting(socks_addr: SocketAddr) -> Result<(), String> {
    let mut sock = TcpStream::connect(socks_addr)
        .await
        .map_err(|error| format!("aborted greeting connect: {error}"))?;
    sock.write_all(&[0x05])
        .await
        .map_err(|error| format!("aborted greeting write: {error}"))?;
    sock.shutdown()
        .await
        .map_err(|error| format!("aborted greeting shutdown: {error}"))?;
    expect_eof(&mut sock, "aborted greeting").await
}

async fn aborted_connect(socks_addr: SocketAddr) -> Result<(), String> {
    let mut sock = TcpStream::connect(socks_addr)
        .await
        .map_err(|error| format!("aborted connect dial: {error}"))?;
    sock.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| format!("aborted connect greeting: {error}"))?;
    let mut method = [0u8; 2];
    sock.read_exact(&mut method)
        .await
        .map_err(|error| format!("aborted connect method reply: {error}"))?;
    if method != [0x05, 0x00] {
        return Err(format!("aborted connect greeting rejected: {method:?}"));
    }
    sock.write_all(&[0x05, 0x01, 0x00, 0x01, 127])
        .await
        .map_err(|error| format!("aborted connect partial request: {error}"))?;
    sock.shutdown()
        .await
        .map_err(|error| format!("aborted connect shutdown: {error}"))?;
    expect_eof(&mut sock, "aborted connect").await
}

pub async fn run_churn(
    kind: ChurnKind,
    socks_addr: SocketAddr,
    echo_addr: SocketAddr,
) -> Result<(), String> {
    match kind {
        ChurnKind::Normal => churn_normal(socks_addr, echo_addr).await,
        ChurnKind::HalfClose => {
            half_close_once(socks_addr, echo_addr).await?;
            churn_normal(socks_addr, echo_addr).await
        }
        ChurnKind::AbortedGreeting => {
            aborted_greeting(socks_addr).await?;
            churn_normal(socks_addr, echo_addr).await
        }
        ChurnKind::AbortedConnect => {
            aborted_connect(socks_addr).await?;
            churn_normal(socks_addr, echo_addr).await
        }
    }
}

pub fn validate_idle_eof(last_activity: Instant, observed: Instant) -> Result<Duration, String> {
    let elapsed = observed
        .checked_duration_since(last_activity)
        .ok_or_else(|| {
            format!("idle EOF observed before last activity ({last_activity:?} -> {observed:?})")
        })?;
    let earliest = SOAK_CONN_IDLE.saturating_sub(IDLE_EOF_EARLY_SLACK);
    if elapsed < earliest {
        return Err(format!(
            "silent connection closed after {elapsed:?}, earlier than {earliest:?} (CONN_IDLE {SOAK_CONN_IDLE:?} minus slack {IDLE_EOF_EARLY_SLACK:?})"
        ));
    }
    if elapsed > IDLE_EOF_MAX {
        return Err(format!(
            "silent connection closed after {elapsed:?}, later than {IDLE_EOF_MAX:?}"
        ));
    }
    Ok(elapsed)
}

pub async fn watch_silent_eof(
    mut sock: TcpStream,
    last_activity: Instant,
) -> Result<Duration, String> {
    let deadline = last_activity + IDLE_EOF_MAX;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let mut buf = [0u8; 16];
    match timeout(remaining, sock.read(&mut buf)).await {
        Err(_) => Err(format!(
            "silent connection still open past {IDLE_EOF_MAX:?} after last activity"
        )),
        Ok(Err(error)) => Err(format!("silent connection read error: {error}")),
        Ok(Ok(0)) => validate_idle_eof(last_activity, Instant::now()),
        Ok(Ok(read)) => Err(format!(
            "silent connection delivered {read} unexpected bytes"
        )),
    }
}

#[derive(Debug)]
pub struct FdReleaseTracker {
    required: u32,
    consecutive: u32,
}

impl FdReleaseTracker {
    pub fn new(required: u32) -> Self {
        assert!(
            required > 0,
            "fd release tracker requires at least one sample"
        );
        Self {
            required,
            consecutive: 0,
        }
    }

    pub fn observe(&mut self, fds: u64, limit: u64) -> bool {
        if fds <= limit {
            self.consecutive += 1;
        } else {
            self.consecutive = 0;
        }
        self.consecutive >= self.required
    }

    pub fn consecutive(&self) -> u32 {
        self.consecutive
    }
}

pub async fn wait_fd_release<S, Fut>(
    limit: u64,
    required: u32,
    interval: Duration,
    max_wait: Duration,
    mut sample: S,
) -> Result<u64, String>
where
    S: FnMut() -> Fut,
    Fut: Future<Output = Result<u64, String>>,
{
    let mut tracker = FdReleaseTracker::new(required);
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let fds = sample().await?;
        if tracker.observe(fds, limit) {
            return Ok(fds);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "fd count did not stay at or below {limit} for {required} consecutive checks within {max_wait:?} (last {fds}, consecutive {})",
                tracker.consecutive()
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

pub async fn udp_roundtrip_checked(
    udp: &UdpSocket,
    socks_addr: SocketAddr,
    dest: SocketAddr,
    payload: &[u8],
) -> Result<(), String> {
    timeout(UDP_OP_BUDGET, async {
        let mut control = TcpStream::connect(socks_addr)
            .await
            .map_err(|error| format!("udp socks connect: {error}"))?;
        control
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|error| format!("udp greeting: {error}"))?;
        let mut method = [0u8; 2];
        control
            .read_exact(&mut method)
            .await
            .map_err(|error| format!("udp method reply: {error}"))?;
        if method != [0x05, 0x00] {
            return Err(format!("udp method rejected: {method:?}"));
        }
        control
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|error| format!("udp associate request: {error}"))?;
        let mut reply = [0u8; 10];
        control
            .read_exact(&mut reply)
            .await
            .map_err(|error| format!("udp associate reply: {error}"))?;
        if reply[1] != 0x00 {
            return Err(format!("udp associate failed: REP {:#x}", reply[1]));
        }
        if reply[3] != 0x01 {
            return Err(format!("udp associate reply ATYP {:#x}", reply[3]));
        }
        let bnd_ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        let bnd_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay = if bnd_ip.is_unspecified() {
            SocketAddr::new(socks_addr.ip(), bnd_port)
        } else {
            SocketAddr::new(std::net::IpAddr::V4(bnd_ip), bnd_port)
        };
        let std::net::IpAddr::V4(dest_ip) = dest.ip() else {
            return Err("udp destination must be IPv4".to_string());
        };
        let mut frame = vec![0, 0, 0, 0x01];
        frame.extend_from_slice(&dest_ip.octets());
        frame.extend_from_slice(&dest.port().to_be_bytes());
        frame.extend_from_slice(payload);
        udp.send_to(&frame, relay)
            .await
            .map_err(|error| format!("udp send: {error}"))?;
        let mut buf = vec![0u8; 65_535];
        let (read, from) = udp
            .recv_from(&mut buf)
            .await
            .map_err(|error| format!("udp recv: {error}"))?;
        if from != relay {
            return Err(format!("udp reply from {from}, expected {relay}"));
        }
        if read < 10 {
            return Err(format!("udp reply too short: {read} bytes"));
        }
        if buf[..3] != [0, 0, 0] || buf[3] != 0x01 {
            return Err(format!("udp reply header invalid: {:02x?}", &buf[..4]));
        }
        let reply_ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
        let reply_port = u16::from_be_bytes([buf[8], buf[9]]);
        if SocketAddr::new(std::net::IpAddr::V4(reply_ip), reply_port) != dest {
            return Err("udp reply destination mismatch".to_string());
        }
        if &buf[10..read] != payload {
            return Err("udp reply payload mismatch".to_string());
        }
        drop(control);
        Ok(())
    })
    .await
    .map_err(|_| format!("udp session timed out after {UDP_OP_BUDGET:?}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn soak_secs_parsing_defaults_and_rejects_invalid_or_short() {
        assert_eq!(parse_soak_secs(None), Ok(330));
        assert_eq!(parse_soak_secs(Some("60")), Ok(60));
        assert_eq!(parse_soak_secs(Some("75")), Ok(75));
        assert_eq!(parse_soak_secs(Some("1800")), Ok(1800));
        for invalid in [
            Some(""),
            Some("59"),
            Some("0"),
            Some("-75"),
            Some("75s"),
            Some(" 75"),
            Some("75.0"),
            Some("+75"),
            Some("999999999999999999999999"),
        ] {
            assert!(
                parse_soak_secs(invalid).is_err(),
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn low_watermark_plans_keep_each_run_same_load() {
        let daily = plan_low_watermarks(75, false);
        assert_eq!(daily.load, LowWatermarkLoad::AllLongConnections);
        assert_eq!(
            daily.times,
            [
                Duration::from_millis(18_750),
                Duration::from_millis(37_500),
                Duration::from_millis(56_250),
            ]
        );
        assert!(
            daily
                .times
                .iter()
                .all(|time| *time < Duration::from_secs(75))
        );

        let release = plan_low_watermarks(330, true);
        assert_eq!(release.load, LowWatermarkLoad::AllLongConnections);
        assert_eq!(
            release.times,
            [
                Duration::from_millis(82_500),
                Duration::from_millis(165_000),
                Duration::from_millis(247_500),
            ]
        );
        let pre_close = SOAK_CONN_IDLE - IDLE_EOF_EARLY_SLACK - Duration::from_secs(20);
        assert!(release.times.iter().all(|time| *time <= pre_close));

        let extended = plan_low_watermarks(1800, true);
        assert_eq!(extended.load, LowWatermarkLoad::ActiveAfterSilentClose);
        assert_eq!(
            extended.times,
            [
                Duration::from_millis(705_000),
                Duration::from_millis(1_070_000),
                Duration::from_millis(1_435_000),
            ]
        );
        assert!(extended.times.iter().all(|time| *time > IDLE_EOF_MAX));
        assert!(
            extended
                .times
                .iter()
                .all(|time| *time < Duration::from_secs(1800))
        );

        let middle = plan_low_watermarks(400, true);
        assert_eq!(middle.load, LowWatermarkLoad::ActiveAfterSilentClose);
        assert!(middle.times.iter().all(|time| *time > IDLE_EOF_MAX));
        assert!(
            middle
                .times
                .iter()
                .all(|time| *time < Duration::from_secs(400))
        );
    }

    #[test]
    fn idle_eof_rejects_clearly_early_close_and_late_close() {
        let last = Instant::now();
        let earliest = SOAK_CONN_IDLE - IDLE_EOF_EARLY_SLACK;
        assert!(validate_idle_eof(last, last + earliest).is_ok());
        assert!(validate_idle_eof(last, last + SOAK_CONN_IDLE).is_ok());
        assert!(validate_idle_eof(last, last + IDLE_EOF_MAX).is_ok());
        let early = validate_idle_eof(last, last + earliest - Duration::from_millis(1))
            .expect_err("early close must be rejected");
        assert!(early.contains("earlier"), "{early}");
        let far_early = validate_idle_eof(last, last + Duration::from_secs(250))
            .expect_err("clearly early close must be rejected");
        assert!(far_early.contains("earlier"), "{far_early}");
        let late = validate_idle_eof(last, last + IDLE_EOF_MAX + Duration::from_millis(1))
            .expect_err("late close must be rejected");
        assert!(late.contains("later"), "{late}");
        assert!(validate_idle_eof(last, last - Duration::from_secs(1)).is_err());
    }

    #[tokio::test]
    async fn fd_release_rejects_stuck_and_transient_drop() {
        let mut stuck = VecDeque::from(vec![11, 12, 12, 13, 12]);
        let error = wait_fd_release(
            11,
            3,
            Duration::from_millis(1),
            Duration::from_millis(20),
            move || {
                let fds = stuck.pop_front().unwrap_or(12);
                async move { Ok(fds) }
            },
        )
        .await
        .expect_err("stuck fds must not qualify");
        assert!(error.contains("consecutive"), "{error}");

        let mut transient = VecDeque::from(vec![11, 11, 12, 11, 11, 12, 11, 11, 12]);
        let error = wait_fd_release(
            11,
            3,
            Duration::from_millis(1),
            Duration::from_millis(20),
            move || {
                let fds = transient.pop_front().unwrap_or(12);
                async move { Ok(fds) }
            },
        )
        .await
        .expect_err("transient dips must reset the consecutive counter");
        assert!(error.contains("consecutive"), "{error}");

        let mut success = VecDeque::from(vec![13, 11, 11, 11]);
        let fds = wait_fd_release(
            11,
            3,
            Duration::from_millis(1),
            Duration::from_millis(50),
            move || {
                let fds = success.pop_front().unwrap_or(11);
                async move { Ok(fds) }
            },
        )
        .await
        .expect("three consecutive qualifying samples must pass");
        assert_eq!(fds, 11);

        let error = wait_fd_release(
            11,
            3,
            Duration::from_millis(1),
            Duration::from_millis(50),
            || async { Err("status unreadable".to_string()) },
        )
        .await
        .expect_err("collection errors must fail the release poll");
        assert!(error.contains("status unreadable"), "{error}");
    }
}
