//! Memory usage benchmarks for xray-transport.
//!
//! These tests measure memory consumption under various connection loads
//! to verify the target: < 50MB for 1000 connections.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::time::sleep;

/// Number of connections for the memory test.
const TARGET_CONNECTIONS: usize = 1000;

/// Target memory limit in bytes (50MB).
const TARGET_MEMORY_LIMIT: usize = 50 * 1024 * 1024;

/// Get current process memory usage (RSS) in bytes.
#[cfg(target_os = "linux")]
fn get_memory_usage() -> Option<usize> {
    use std::fs;
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if line.starts_with("VmRSS:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let kb: usize = parts[1].parse().ok()?;
                return Some(kb * 1024);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn get_memory_usage() -> Option<usize> {
    use std::mem::MaybeUninit;

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "psapi")]
    unsafe extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            pmc: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }

    // SAFETY: the `extern` declarations mirror the Win32 signatures;
    // `pmc` is zeroed, its `cb` is set to its own size, and
    // `GetProcessMemoryInfo` fills it only on success (checked below).
    unsafe {
        let mut pmc = MaybeUninit::<ProcessMemoryCounters>::zeroed();
        let size = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        (*pmc.as_mut_ptr()).cb = size;

        if GetProcessMemoryInfo(GetCurrentProcess(), pmc.as_mut_ptr(), size) != 0 {
            Some((*pmc.as_ptr()).working_set_size)
        } else {
            None
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn get_memory_usage() -> Option<usize> {
    None
}

/// Format bytes as human-readable string.
fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.2} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

/// Memory test result.
#[derive(Debug)]
struct MemoryTestResult {
    connections: usize,
    baseline_memory: usize,
    peak_memory: usize,
    final_memory: usize,
    memory_per_connection: usize,
    passed: bool,
}

impl MemoryTestResult {
    fn print_report(&self) {
        println!("\n========== Memory Test Report ==========");
        println!("Connections:{}", self.connections);
        println!(
            "Baseline Memory:      {}",
            format_bytes(self.baseline_memory)
        );
        println!("Peak Memory:          {}", format_bytes(self.peak_memory));
        println!("Final Memory:         {}", format_bytes(self.final_memory));
        println!(
            "Memory Delta:         {}",
            format_bytes(self.peak_memory.saturating_sub(self.baseline_memory))
        );
        println!(
            "Per Connection:       {}",
            format_bytes(self.memory_per_connection)
        );
        println!(
            "Target:               {}",
            format_bytes(TARGET_MEMORY_LIMIT)
        );
        println!(
            "Status:               {}",
            if self.passed {
                "✅ PASSED"
            } else {
                "❌ FAILED"
            }
        );
        println!("=========================================\n");
    }
}

/// Run memory test with specified number of connections.
async fn run_memory_test(num_connections: usize) -> MemoryTestResult {
    let baseline_memory = get_memory_usage().unwrap_or(0);
    let mut peak_memory = baseline_memory;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let active_connections = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(num_connections + 1));

    let server_active = active_connections.clone();
    let _server_handle = tokio::spawn(async move {
        let mut handles = Vec::new();

        for _ in 0..num_connections {
            let (socket, _) = listener.accept().await.unwrap();
            let active = server_active.clone();

            let handle = tokio::spawn(async move {
                active.fetch_add(1, Ordering::SeqCst);
                let (mut reader, mut writer) = socket.into_split();
                let mut buf = [0u8; 64];

                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {
                            let _ = writer.write_all(&buf[..1]).await;
                        }
                        Err(_) => break,
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
            handles.push(handle);
        }

        handles
    });

    let mut client_streams = Vec::with_capacity(num_connections);
    let _client_barrier = barrier.clone();

    for _ in 0..num_connections {
        let stream = TcpStream::connect(server_addr).await.unwrap();
        client_streams.push(stream);

        if let Some(mem) = get_memory_usage() {
            peak_memory = peak_memory.max(mem);
        }
    }

    sleep(Duration::from_millis(100)).await;

    if let Some(mem) = get_memory_usage() {
        peak_memory = peak_memory.max(mem);
    }

    let final_memory = get_memory_usage().unwrap_or(peak_memory);
    let memory_delta = peak_memory.saturating_sub(baseline_memory);
    let memory_per_connection = memory_delta.checked_div(num_connections).unwrap_or(0);

    drop(client_streams);
    sleep(Duration::from_millis(100)).await;
    MemoryTestResult {
        connections: num_connections,
        baseline_memory,
        peak_memory,
        final_memory,
        memory_per_connection,
        passed: memory_delta < TARGET_MEMORY_LIMIT,
    }
}

#[tokio::main]
async fn main() {
    println!("Starting memory usage test...");
    println!(
        "Target: {} connections with< {} memory overhead\n",
        TARGET_CONNECTIONS,
        format_bytes(TARGET_MEMORY_LIMIT)
    );

    println!("Warmup:100 connections...");
    let _ = run_memory_test(100).await;

    for &count in &[100, 250, 500, 750, 1000] {
        println!("Testing {} connections...", count);
        let result = run_memory_test(count).await;
        result.print_report();

        sleep(Duration::from_millis(500)).await;
    }
}
