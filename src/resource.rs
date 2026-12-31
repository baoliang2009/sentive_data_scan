//! 轻量级跨平台系统资源采样与扫描节流（零新增第三方依赖）。
//!
//! 仅在全量扫描路径中调用：每 `SAMPLE_INTERVAL` 最多采样一次并缓存，
//! 避免高频读取系统指标或派生子进程；当 CPU 或可用内存突破阈值时自动休眠让步。

use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
const SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "windows"))]
const SAMPLE_INTERVAL: Duration = Duration::from_secs(3);

const BACKOFF_STEP: Duration = Duration::from_millis(500);
const MAX_BACKOFF_STEPS: usize = 20; // 单文件最多连续让步 10 秒，避免极端负载下饿死。

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceSnapshot {
    /// 估算的 CPU 占用百分比（0..=100）；无法获取时为 `None`。
    pub cpu_percent: Option<u8>,
    /// 当前可用内存（MB）；无法获取时为 `None`。
    pub free_memory_mb: Option<u64>,
}

impl ResourceSnapshot {
    pub fn is_overloaded(&self, max_cpu_percent: u8, min_free_memory_mb: u64) -> bool {
        let cpu_high =
            max_cpu_percent > 0 && self.cpu_percent.is_some_and(|cpu| cpu >= max_cpu_percent);
        let mem_low = min_free_memory_mb > 0
            && self
                .free_memory_mb
                .is_some_and(|free| free < min_free_memory_mb);
        cpu_high || mem_low
    }
}

#[derive(Default)]
pub struct ResourceMonitor {
    cache: Mutex<Option<(Instant, ResourceSnapshot)>>,
}

impl ResourceMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> ResourceSnapshot {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some((at, snap)) = *guard {
            if now.duration_since(at) < SAMPLE_INTERVAL {
                return snap;
            }
        }
        let snap = sample_system_resources();
        *guard = Some((now, snap));
        snap
    }

    /// 全量扫描每个文件处理后调用：资源紧张时自动退避，正常时按 `throttle_ms` 轻度让步。
    pub fn throttle(&self, max_cpu_percent: u8, min_free_memory_mb: u64, throttle_ms: u64) {
        if max_cpu_percent > 0 || min_free_memory_mb > 0 {
            let mut waited = 0usize;
            while waited < MAX_BACKOFF_STEPS {
                let snap = self.snapshot();
                if !snap.is_overloaded(max_cpu_percent, min_free_memory_mb) {
                    break;
                }
                if waited == 0 {
                    tracing::debug!(
                        cpu_percent = ?snap.cpu_percent,
                        free_memory_mb = ?snap.free_memory_mb,
                        max_cpu_percent,
                        min_free_memory_mb,
                        "系统资源紧张，全量扫描自动退避让步"
                    );
                }
                std::thread::sleep(BACKOFF_STEP);
                waited += 1;
            }
            if waited > 0 {
                return;
            }
        }
        if throttle_ms > 0 {
            std::thread::sleep(Duration::from_millis(throttle_ms));
        }
    }
}

fn loadavg_to_cpu_percent(load_1m: f64) -> Option<u8> {
    if !load_1m.is_finite() || load_1m < 0.0 {
        return None;
    }
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0)
        .max(1.0);
    let pct = ((load_1m / cores) * 100.0).round();
    Some(pct.clamp(0.0, 100.0) as u8)
}

#[cfg(target_os = "linux")]
fn parse_linux_loadavg(text: &str) -> Option<u8> {
    let first = text.split_whitespace().next()?;
    let load: f64 = first.parse().ok()?;
    loadavg_to_cpu_percent(load)
}

#[cfg(target_os = "linux")]
fn parse_linux_meminfo_available_mb(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn sample_system_resources() -> ResourceSnapshot {
    let cpu_percent = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| parse_linux_loadavg(&s));
    let free_memory_mb = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_linux_meminfo_available_mb(&s));
    ResourceSnapshot {
        cpu_percent,
        free_memory_mb,
    }
}

#[cfg(target_os = "macos")]
fn parse_macos_loadavg(text: &str) -> Option<u8> {
    let trimmed = text.trim().trim_matches(|c| c == '{' || c == '}');
    let first = trimmed.split_whitespace().next()?;
    let load: f64 = first.parse().ok()?;
    loadavg_to_cpu_percent(load)
}

#[cfg(target_os = "macos")]
fn parse_macos_vm_stat_free_mb(text: &str) -> Option<u64> {
    let mut page_size: u64 = 4096;
    let mut free_pages: u64 = 0;
    let mut inactive_pages: u64 = 0;
    let mut speculative_pages: u64 = 0;
    for line in text.lines() {
        if line.contains("page size of") {
            if let Some(val) = line
                .split("page size of")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u64>().ok())
            {
                page_size = val;
            }
        } else if let Some(rest) = line.strip_prefix("Pages free:") {
            free_pages = rest.trim().trim_end_matches('.').parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Pages inactive:") {
            inactive_pages = rest.trim().trim_end_matches('.').parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Pages speculative:") {
            speculative_pages = rest.trim().trim_end_matches('.').parse().unwrap_or(0);
        }
    }
    let total_pages = free_pages
        .saturating_add(inactive_pages)
        .saturating_add(speculative_pages);
    if total_pages == 0 {
        return None;
    }
    Some(total_pages.saturating_mul(page_size) / (1024 * 1024))
}

#[cfg(target_os = "macos")]
fn sample_system_resources() -> ResourceSnapshot {
    let cpu_percent = std::process::Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_macos_loadavg(&String::from_utf8_lossy(&o.stdout)));
    let free_memory_mb = std::process::Command::new("vm_stat")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_macos_vm_stat_free_mb(&String::from_utf8_lossy(&o.stdout)));
    ResourceSnapshot {
        cpu_percent,
        free_memory_mb,
    }
}

#[cfg(target_os = "windows")]
fn sample_system_resources() -> ResourceSnapshot {
    use std::os::windows::process::CommandExt;
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "$c=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; $m=(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory; \"$c|$m\"",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .ok();
    let Some(out) = output.filter(|o| o.status.success()) else {
        return ResourceSnapshot::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.trim().split('|');
    let cpu_percent = parts
        .next()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map(|v| v.round().clamp(0.0, 100.0) as u8);
    let free_memory_mb = parts
        .next()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|kb| kb / 1024);
    ResourceSnapshot {
        cpu_percent,
        free_memory_mb,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn sample_system_resources() -> ResourceSnapshot {
    ResourceSnapshot::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overload_detection_checks_cpu_and_memory() {
        let normal = ResourceSnapshot {
            cpu_percent: Some(35),
            free_memory_mb: Some(2048),
        };
        assert!(!normal.is_overloaded(70, 512));

        let cpu_busy = ResourceSnapshot {
            cpu_percent: Some(85),
            free_memory_mb: Some(2048),
        };
        assert!(cpu_busy.is_overloaded(70, 512));

        let mem_low = ResourceSnapshot {
            cpu_percent: Some(20),
            free_memory_mb: Some(256),
        };
        assert!(mem_low.is_overloaded(70, 512));

        let unknown = ResourceSnapshot::default();
        assert!(!unknown.is_overloaded(70, 512));
    }

    #[test]
    fn default_effective_threads_is_gentle() {
        let auto = crate::util::effective_threads(0);
        assert!(
            (1..=2).contains(&auto),
            "自动线程数应保守限制在 1..=2，当前={auto}"
        );
        assert_eq!(crate::util::effective_threads(4), 4);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn parses_macos_load_and_vm_stat() {
        assert!(parse_macos_loadavg("{ 1.25 1.10 0.95 }").is_some());
        let sample = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n\
                      Pages free:                               10240.\n\
                      Pages inactive:                           20480.\n\
                      Pages speculative:                         2048.\n";
        let mb = parse_macos_vm_stat_free_mb(sample).unwrap();
        assert_eq!(mb, 512);
    }
}
