//! 终端身份：`agent_id`、用户名、主机名、平台与版本。
//!
//! 服务端控制台的「终端 / 按用户」两页都依赖这些字段：
//! - `agent_id` 必须**跨重启稳定**，否则每次启动都会在服务端留下一条新终端；
//! - `username` 让「按用户」维度有意义，而不是全部回落到主机名。
//!
//! 因此 `agent_id` 首次生成后写进本地库的 `meta` 表，之后一直复用。

use anyhow::Result;

use crate::config::Config;
use crate::store::Store;

/// `meta` 表里保存 `agent_id` 的键名。
const AGENT_ID_KEY: &str = "agent_id";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub platform: String,
    pub version: String,
    pub mac_addr: String,
}

impl Identity {
    /// 读取（必要时生成）本机身份。
    ///
    /// 进程内缓存主机名、MAC 与用户名，避免 `process_remote_commands` 高频轮询时
    /// 反复派生 `getmac` / `ifconfig` / `whoami` 等系统子进程。
    pub fn load_or_create(store: &Store, config: &Config) -> Result<Self> {
        static CACHED_HOST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        static CACHED_MAC: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        static CACHED_USER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

        let hostname = if config.syslog.hostname.trim().is_empty() {
            CACHED_HOST.get_or_init(crate::mdns::local_hostname).clone()
        } else {
            config.syslog.hostname.trim().to_string()
        };
        let mac_addr = CACHED_MAC.get_or_init(read_primary_mac).clone();
        let agent_id = match store.get_meta(AGENT_ID_KEY)? {
            Some(existing) if !existing.trim().is_empty() => existing.trim().to_string(),
            _ => {
                let generated = generate_agent_id(&config.database_path(), &hostname, &mac_addr);
                store.set_meta(AGENT_ID_KEY, &generated)?;
                generated
            }
        };
        Ok(Self {
            agent_id,
            hostname,
            username: CACHED_USER.get_or_init(current_username).clone(),
            platform: platform_name(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            mac_addr,
        })
    }

    /// 仅按当前环境推断（不落库），用于 `sentinel syslog test` 这类一次性命令。
    pub fn ephemeral(config: &Config) -> Self {
        let hostname = if config.syslog.hostname.trim().is_empty() {
            crate::mdns::local_hostname()
        } else {
            config.syslog.hostname.trim().to_string()
        };
        Self {
            agent_id: String::new(),
            hostname,
            username: current_username(),
            platform: platform_name(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            mac_addr: String::new(),
        }
    }

    /// 完全不依赖配置的临时身份（用于只发一条测试报文、不需要归属的场景）。
    pub fn ephemeral_default() -> Self {
        Self {
            agent_id: String::new(),
            hostname: crate::mdns::local_hostname(),
            username: current_username(),
            platform: platform_name(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            mac_addr: String::new(),
        }
    }
}

/// 生成 32 字节（64 位 hex）的终端 ID。
///
/// 优先基于「主机名 + 网卡 MAC 地址」与本地库路径派生，避免母盘克隆导致不同机器
/// 主机名或系统 UUID 冲突，同时确保系统盘自动还原清空本地库后同一终端仍生成相同 `agent_id`；
/// 读取不到有效 MAC 时回退到操作系统机器标识或随机熵源。
fn generate_agent_id(db_path: &std::path::Path, hostname: &str, mac_addr: &str) -> String {
    let path_key = crate::util::path_to_key(db_path);
    let host_norm = hostname.trim().to_ascii_lowercase();
    if !mac_addr.trim().is_empty() && !host_norm.is_empty() && host_norm != "unknown" {
        return crate::util::sha256_hex_str(&format!(
            "datasentinel-agent-v2:{host_norm}|{mac_addr}|{path_key}"
        ));
    }
    if let Some(machine_id) = read_machine_id() {
        return crate::util::sha256_hex_str(&format!(
            "datasentinel-agent-v1:{machine_id}|{path_key}"
        ));
    }
    let mut seed = Vec::new();
    if let Ok(bytes) = read_random(32) {
        seed.extend_from_slice(&bytes);
    }
    seed.extend_from_slice(std::process::id().to_string().as_bytes());
    seed.extend_from_slice(
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos().to_be_bytes())
            .unwrap_or_default(),
    );
    let local = 0u8;
    seed.extend_from_slice(&(&local as *const u8 as usize).to_be_bytes());
    crate::util::sha256_hex(&seed)
}

#[cfg(target_os = "linux")]
fn read_machine_id() -> Option<String> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn read_machine_id() -> Option<String> {
    let output = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if line.contains("IOPlatformUUID") {
            if let Some(val) = line.split('"').nth(3) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn read_machine_id() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if line.contains("MachineGuid") {
            if let Some(val) = line.split_whitespace().last() {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_machine_id() -> Option<String> {
    None
}

/// 规范化 6 字节 MAC 地址为小写冒号分隔（例如 `00:1a:2b:3c:4d:5e`），并过滤全零和广播地址。
pub fn normalize_mac(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let normalized = parts.join(":").to_ascii_lowercase();
    if normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(normalized)
}

fn finalize_mac_list(mut macs: Vec<String>) -> String {
    macs.sort();
    macs.dedup();
    macs.into_iter().next().unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn read_primary_mac() -> String {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return String::new();
    };
    let mut physical = Vec::new();
    let mut fallback = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "lo" {
            continue;
        }
        let path = entry.path();
        let Ok(raw) = std::fs::read_to_string(path.join("address")) else {
            continue;
        };
        let Some(mac) = normalize_mac(&raw) else {
            continue;
        };
        if path.join("device").exists() {
            physical.push(mac);
        } else {
            fallback.push(mac);
        }
    }
    let chosen = if physical.is_empty() {
        fallback
    } else {
        physical
    };
    finalize_mac_list(chosen)
}

#[cfg(target_os = "macos")]
fn read_primary_mac() -> String {
    let Ok(output) = std::process::Command::new("ifconfig").output() else {
        return String::new();
    };
    if !output.status.success() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut macs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ether ") {
            if let Some(token) = rest.split_whitespace().next() {
                if let Some(mac) = normalize_mac(token) {
                    macs.push(mac);
                }
            }
        }
    }
    finalize_mac_list(macs)
}

#[cfg(target_os = "windows")]
fn read_primary_mac() -> String {
    use std::os::windows::process::CommandExt;
    let Ok(output) = std::process::Command::new("getmac")
        .args(["/fo", "csv", "/nh"])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return String::new();
    };
    if !output.status.success() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut macs = Vec::new();
    for line in text.lines() {
        let first = line
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if let Some(mac) = normalize_mac(first) {
            macs.push(mac);
        }
    }
    finalize_mac_list(macs)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_primary_mac() -> String {
    String::new()
}

fn read_random(len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buffer = vec![0u8; len];
    // 只读需要的字节：`fs::read` 会一直读到 EOF，而 /dev/urandom 永不 EOF。
    let mut file = std::fs::File::open("/dev/urandom")?;
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

/// 当前登录用户名。
///
/// 优先环境变量（SSH/终端里最准），其次 `whoami`；GUI 进程启动时环境可能
/// 很干净，所以命令行兜底是必要的。都拿不到时返回空串，服务端会回落到主机名。
pub fn current_username() -> String {
    #[cfg(windows)]
    const ENV_KEYS: &[&str] = &["USERNAME", "USER"];
    #[cfg(not(windows))]
    const ENV_KEYS: &[&str] = &["USER", "LOGNAME"];

    for key in ENV_KEYS {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    whoami().unwrap_or_default()
}

#[cfg(unix)]
fn whoami() -> Option<String> {
    let output = std::process::Command::new("whoami").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!name.is_empty()).then_some(name)
}

#[cfg(windows)]
fn whoami() -> Option<String> {
    use std::os::windows::process::CommandExt;
    // Windows 的 `whoami` 输出形如 `domain\user`，只保留用户名部分；加 CREATE_NO_WINDOW 防闪屏。
    let output = std::process::Command::new("whoami")
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let name = raw.rsplit('\\').next().unwrap_or(&raw).to_string();
    (!name.is_empty()).then_some(name)
}

/// 平台标识，例如 `macos-aarch64` / `windows-x86_64` / `linux-x86_64`。
pub fn platform_name() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_id_is_stable_across_loads() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("sentinel.db")).unwrap();
        let config = Config::default();

        let first = Identity::load_or_create(&store, &config).unwrap();
        assert_eq!(first.agent_id.len(), 64, "agent_id 应为 32 字节 hex");
        assert!(!first.agent_id.is_empty());

        // 第二次（模拟重启）必须复用同一个 ID，否则服务端会不断产生新终端。
        let second = Identity::load_or_create(&store, &config).unwrap();
        assert_eq!(first.agent_id, second.agent_id);
    }

    #[test]
    fn platform_name_is_not_empty() {
        let platform = platform_name();
        assert!(platform.contains('-'), "{platform}");
        assert!(platform.contains(std::env::consts::OS), "{platform}");
    }

    #[test]
    fn username_falls_back_without_panicking() {
        // 不保证一定有用户名，但必须能返回字符串而不是 panic。
        let name = current_username();
        assert!(!name.contains('\n'), "{name}");
    }
}
