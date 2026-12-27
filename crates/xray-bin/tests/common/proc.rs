//! Process and kernel-socket sampling for the resource fixtures.
//!
//! Linux-only: `/proc/<pid>/status` and `/proc/<pid>/fd` always exist for a
//! child of the test process; UDP socket accounting comes from `iproute2`'s
//! `ss -m`, and a missing `ss` yields `None` so the caller can print a
//! skipped report line instead of failing a gate that is about the process.

#![allow(dead_code)]

use std::fmt;
use std::process::Command;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Schedule {
    pub run_ns: u64,
    pub wait_ns: u64,
}

pub type Threads = std::collections::BTreeMap<u32, Schedule>;

/// Sample CPU time and runnable wait for every thread of one process.
pub fn schedule(pid: u32) -> Option<Threads> {
    let mut threads = Threads::new();
    for thread in std::fs::read_dir(format!("/proc/{pid}/task")).ok()? {
        let thread = thread.ok()?;
        let tid = thread.file_name().to_str()?.parse().ok()?;
        let line = std::fs::read_to_string(thread.path().join("schedstat")).ok()?;
        let mut fields = line.split_whitespace();
        threads.insert(
            tid,
            Schedule {
                run_ns: fields.next()?.parse().ok()?,
                wait_ns: fields.next()?.parse().ok()?,
            },
        );
    }
    (!threads.is_empty()).then_some(threads)
}

/// Reject changed thread sets and counters that reset between samples.
pub fn schedule_delta(before: &Threads, after: &Threads) -> Option<Schedule> {
    if before.len() != after.len() {
        return None;
    }
    let mut delta = Schedule::default();
    for (tid, end) in after {
        let start = before.get(tid)?;
        delta.run_ns += end.run_ns.checked_sub(start.run_ns)?;
        delta.wait_ns += end.wait_ns.checked_sub(start.wait_ns)?;
    }
    Some(delta)
}

/// One `/proc/<pid>/status` sample of a spawned server.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub rss_kib: u64,
    pub peak_kib: u64,
    pub threads: u64,
    pub fds: u64,
}

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rss {} KiB, peak {} KiB, threads {}, fds {}",
            self.rss_kib, self.peak_kib, self.threads, self.fds
        )
    }
}

impl Snapshot {
    /// fds above the baseline, saturating at zero when the baseline is larger.
    pub fn fd_growth(&self, base: &Snapshot) -> u64 {
        self.fds.saturating_sub(base.fds)
    }
}

/// Read one `key: <value> kB` field of `/proc/<pid>/status`.
pub fn status_field(pid: u32, prefix: &str) -> u64 {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read server status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .parse()
                .unwrap_or_else(|e| panic!("parse {prefix}: {e}"));
        }
    }
    panic!("{prefix} not found in /proc/{pid}/status");
}

/// Sample RSS, peak RSS, thread count and fd count of `pid`.
pub fn snapshot(pid: u32) -> Snapshot {
    Snapshot {
        rss_kib: status_field(pid, "VmRSS:"),
        peak_kib: status_field(pid, "VmHWM:"),
        threads: status_field(pid, "Threads:"),
        fds: std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("read server fd directory")
            .count() as u64,
    }
}

/// Kernel accounting of one process's UDP sockets, summed from `ss -m`.
///
/// `*_request_kib` is the socket option the kernel booked (`rb`/`tb`,
/// which is what the kernel made of the requested size, doubling included);
/// `*_in_use_kib` is the memory currently charged (`r`/`t`), which tracks
/// traffic rather than the request.
#[derive(Clone, Copy)]
pub struct UdpSocketMemory {
    pub sockets: u64,
    pub rcv_request_kib: u64,
    pub snd_request_kib: u64,
    pub rcv_in_use_kib: u64,
    pub snd_in_use_kib: u64,
}

impl fmt::Display for UdpSocketMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} udp sockets, request rcv {} KiB snd {} KiB, in use rcv {} KiB snd {} KiB",
            self.sockets,
            self.rcv_request_kib,
            self.snd_request_kib,
            self.rcv_in_use_kib,
            self.snd_in_use_kib
        )
    }
}

impl UdpSocketMemory {
    /// Booked kernel memory per socket, both directions.
    pub fn request_kib_per_socket(&self) -> u64 {
        if self.sockets == 0 {
            return 0;
        }
        (self.rcv_request_kib + self.snd_request_kib) / self.sockets
    }
}

/// Sum `ss -m -u -a` over the UDP sockets owned by `pid`; `None` when the
/// `ss` binary is not installed.
pub fn udp_socket_memory(pid: u32) -> Option<UdpSocketMemory> {
    let output = match Command::new("ss").args(["-m", "-u", "-a", "-p"]).output() {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => panic!("run ss: {e}"),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let needle = format!("pid={pid},");
    let mut memory = UdpSocketMemory {
        sockets: 0,
        rcv_request_kib: 0,
        snd_request_kib: 0,
        rcv_in_use_kib: 0,
        snd_in_use_kib: 0,
    };
    let mut pending = false;
    for line in text.lines() {
        if line.contains(&needle) {
            pending = true;
            continue;
        }
        let Some(rest) = line.trim().strip_prefix("skmem:(") else {
            continue;
        };
        if !pending {
            continue;
        }
        pending = false;
        for token in rest.trim_end_matches(')').split(',') {
            let name: String = token
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            let value: u64 = token[name.len()..]
                .parse()
                .unwrap_or_else(|e| panic!("parse skmem {token}: {e}"));
            match name.as_str() {
                "r" => memory.rcv_in_use_kib += value / 1024,
                "rb" => memory.rcv_request_kib += value / 1024,
                "t" => memory.snd_in_use_kib += value / 1024,
                "tb" => memory.snd_request_kib += value / 1024,
                _ => {}
            }
        }
        memory.sockets += 1;
    }
    Some(memory)
}
