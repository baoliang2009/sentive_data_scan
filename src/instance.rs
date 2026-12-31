//! 客户端单实例锁。
//!
//! `sentinel ui` 默认自带落盘监控，`sentinel daemon`（开机自启装的就是它）也
//! 会跑同一套监控。两者同时驻留会带来三个实际问题：
//!
//! 1. 同一文件被两个进程各扫一遍，CPU 与磁盘翻倍；
//! 2. 同一条命中被弹两次桌面通知，用户会以为是 bug；
//! 3. 两个进程争抢同一个 SQLite 台账的写锁，扫描变慢、偶发 `database is locked`。
//!
//! 这里用操作系统级的文件锁把「常驻实例」限制为一个。选 `File::try_lock`
//! （标准库，Unix 走 `flock`、Windows 走 `LockFileEx`）而不是「PID 文件 +
//! 存活探测」，是因为**进程退出或被 kill 时锁由内核自动释放**，崩溃残留不会
//! 造成「以后再也启动不了」，也不需要识别 PID 复用。
//!
//! 锁文件只用于加锁，不写内容：Windows 的 `LockFileEx` 是强制锁，被锁区间
//! 其他进程连读都会失败。诊断信息（PID/主机名/命令行）写到独立的
//! `sentinel.instance` 里，只影响提示文案，读取失败也不影响正确性。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const DEFAULT_INSTANCE_NAME: &str = "sentinel";

/// 正在持锁的那个实例的自述信息，仅用于告诉用户「是谁占着」。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstanceInfo {
    pub pid: Option<u32>,
    pub hostname: String,
    pub command: String,
}

impl InstanceInfo {
    /// 生成形如 `（PID 3210 · sentinel daemon · host01）` 的片段；无信息时为空串。
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(pid) = self.pid {
            parts.push(format!("PID {pid}"));
        }
        if !self.command.is_empty() {
            parts.push(self.command.clone());
        }
        if !self.hostname.is_empty() {
            parts.push(self.hostname.clone());
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("（{}）", parts.join(" · "))
        }
    }
}

/// 单实例锁的持有凭证。存活期间锁一直有效，`Drop` 时释放。
///
/// 调用方必须把它绑定到一个活到进程结束的变量上（例如 `let _guard = ...`），
/// 否则会在语句结束时立刻释放锁。
pub struct InstanceGuard {
    file: File,
    info_path: PathBuf,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // 先释放锁再删诊断文件：反过来的话，另一个进程可能已经拿到锁并写入
        // 自己的信息，却被我们删掉。
        let _ = self.file.unlock();
        if let Err(error) = std::fs::remove_file(&self.info_path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::debug!(error = %error, "删除实例信息文件失败");
            }
        }
    }
}

/// 申请单实例锁的结果。
pub enum Acquire {
    /// 拿到锁，本进程成为唯一常驻实例。
    Acquired(InstanceGuard),
    /// 已有实例持锁；附带它的自述信息（可能为空）。
    Busy(InstanceInfo),
}

/// 在数据目录上申请默认客户端单实例锁。
///
/// 返回 `Err` 仅表示「锁本身不可用」（目录不可写、文件系统不支持加锁等），
/// 此时调用方可以选择继续运行——单实例是防重复，不该变成新的启动失败点。
pub fn acquire(dir: &Path) -> Result<Acquire> {
    acquire_named(dir, DEFAULT_INSTANCE_NAME)
}

/// 在指定目录上按实例名称申请单实例锁（`{name}.lock` / `{name}.instance`）。
pub fn acquire_named(dir: &Path, name: &str) -> Result<Acquire> {
    crate::config::ensure_private_dir(dir)
        .with_context(|| format!("无法创建数据目录 {}", dir.display()))?;
    let lock_path = dir.join(format!("{name}.lock"));
    let info_file = format!("{name}.instance");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("无法打开单实例锁文件 {}", lock_path.display()))?;

    match file.try_lock() {
        Ok(()) => {
            // 与配置/数据库保持一致的 0600；目录已是 0700，这里只是纵深防御。
            let _ = crate::config::secure_file(&lock_path);
            let info_path = dir.join(&info_file);
            if let Err(error) = write_info(&info_path, name) {
                // 写不进去只是提示信息缺失，锁已经生效，不能因此判定失败。
                tracing::warn!(error = %error, "写入实例信息文件失败，单实例锁仍生效");
            }
            Ok(Acquire::Acquired(InstanceGuard { file, info_path }))
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(Acquire::Busy(read_info(dir, &info_file))),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(anyhow::anyhow!(error)
                .context(format!("无法锁定单实例锁文件 {}", lock_path.display())))
        }
    }
}

fn write_info(path: &Path, name: &str) -> std::io::Result<()> {
    let mut text = String::new();
    text.push_str(&format!("pid={}\n", std::process::id()));
    text.push_str(&format!("host={}\n", crate::mdns::local_hostname()));
    text.push_str(&format!("command={}\n", command_line(name)));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.flush()?;
    // 内含 PID 与主机名，不应对同机其他用户可读。
    let _ = crate::config::secure_file(path);
    Ok(())
}

fn command_line(name: &str) -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let text = if args.is_empty() {
        name.to_string()
    } else {
        format!("{name} {}", args.join(" "))
    };
    // 只用于展示，限制长度避免把超长 `--config` 路径整行打出来。
    text.chars().take(160).collect()
}

fn read_info(dir: &Path, info_file: &str) -> InstanceInfo {
    let mut info = InstanceInfo::default();
    let Ok(text) = std::fs::read_to_string(dir.join(info_file)) else {
        return info;
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "pid" => info.pid = value.parse().ok(),
            "host" => info.hostname = value.to_string(),
            "command" => info.command = value.to_string(),
            _ => {}
        }
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acquired(result: Acquire) -> Option<InstanceGuard> {
        match result {
            Acquire::Acquired(guard) => Some(guard),
            Acquire::Busy(_) => None,
        }
    }

    #[test]
    fn second_instance_is_rejected_until_first_releases() {
        let dir = tempfile::tempdir().unwrap();
        let first = acquired(acquire(dir.path()).unwrap()).expect("首次申请应成功");

        // 同一数据目录再申请必须被拒绝，并带回持锁进程的 PID。
        match acquire(dir.path()).unwrap() {
            Acquire::Busy(info) => {
                assert_eq!(info.pid, Some(std::process::id()));
                assert!(info.command.starts_with("sentinel"), "{}", info.command);
            }
            Acquire::Acquired(_) => panic!("第二个实例不应拿到锁"),
        }

        drop(first);
        assert!(
            acquired(acquire(dir.path()).unwrap()).is_some(),
            "释放后应能重新获得锁"
        );
    }

    #[test]
    fn different_data_dirs_do_not_conflict() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = acquired(acquire(a.path()).unwrap()).expect("A 应成功");
        assert!(
            acquired(acquire(b.path()).unwrap()).is_some(),
            "不同数据目录互不影响"
        );
        drop(first);
    }

    #[test]
    fn info_file_disappears_with_the_guard() {
        let dir = tempfile::tempdir().unwrap();
        let guard = acquired(acquire(dir.path()).unwrap()).unwrap();
        assert!(
            dir.path().join("sentinel.instance").is_file(),
            "持锁期间应写入实例信息"
        );
        drop(guard);
        assert!(
            !dir.path().join("sentinel.instance").exists(),
            "释放后应清理实例信息"
        );
        // 锁文件本身保留：删掉会引入 inode 竞态，留一个空文件无副作用。
        assert!(dir.path().join("sentinel.lock").is_file());
    }

    #[test]
    fn named_locks_are_isolated_in_same_dir() {
        let dir = tempfile::tempdir().unwrap();
        let client =
            acquired(acquire_named(dir.path(), "sentinel").unwrap()).expect("client 应成功");
        let server =
            acquired(acquire_named(dir.path(), "sentinel-server").unwrap()).expect("server 应成功");
        assert!(
            acquired(acquire_named(dir.path(), "sentinel-server").unwrap()).is_none(),
            "同目录同名服务端锁必须互斥"
        );
        drop(server);
        drop(client);
    }

    #[test]
    fn describe_is_readable() {
        let info = InstanceInfo {
            pid: Some(42),
            hostname: "host01".to_string(),
            command: "sentinel daemon".to_string(),
        };
        assert_eq!(info.describe(), "（PID 42 · sentinel daemon · host01）");
        assert_eq!(InstanceInfo::default().describe(), "");
    }
}
