//! `sentinel-server`：敏感数据告警汇总服务端。
//!
//! 职责：
//! 1. 接收各终端通过 syslog 上报的告警（UDP/TCP，RFC 5424）。
//! 2. 统一维护并下发检测规则，客户端按版本自动应用。
//! 3. 提供 Web 控制台：按用户/类型/级别/内容筛选查看。

pub mod api;
pub mod auth;
pub mod config;
pub mod http;
pub mod ingest;
pub mod report;
pub mod rules;
pub mod store;
pub mod syslog_forward;
pub mod tls;
pub mod webhook;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};

use crate::server::auth::Sessions;
use crate::server::config::ServerConfig;
use crate::server::store::ServerStore;

pub struct AuthState {
    pub sessions: Sessions,
    pub session_ttl: std::time::Duration,
    pub agent_token: String,
    pub allow_anonymous_rules: bool,
    password_hash: String,
    store: Option<Arc<ServerStore>>,
    throttle: api::LoginThrottle,
}

impl AuthState {
    pub fn new(config: &ServerConfig, password_hash: String, agent_token: String) -> Self {
        Self {
            sessions: Sessions::new(config.session_ttl()),
            session_ttl: config.session_ttl(),
            agent_token,
            allow_anonymous_rules: config.auth.allow_anonymous_rules,
            password_hash,
            store: None,
            throttle: api::LoginThrottle::new(),
        }
    }

    pub fn with_store(
        config: &ServerConfig,
        password_hash: String,
        agent_token: String,
        store: Arc<ServerStore>,
    ) -> Self {
        Self {
            store: Some(store),
            ..Self::new(config, password_hash, agent_token)
        }
    }

    pub fn verify(&self, password: &str) -> bool {
        self.verify_user("admin", password)
    }

    pub fn verify_user(&self, username: &str, password: &str) -> bool {
        if let Some(store) = &self.store {
            return store.verify_admin(username, password);
        }
        username.trim() == "admin" && auth::verify_password(password, &self.password_hash)
    }

    fn record_failure(&self, remote: &str) {
        self.throttle.record_failure(remote);
    }

    fn clear_failures(&self, remote: &str) {
        self.throttle.clear(remote);
    }

    /// 登录前先判断是否已被限流。
    pub fn locked(&self, remote: &str) -> bool {
        self.throttle.is_locked(remote)
    }
}

pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: Arc<ServerStore>,
    pub auth: Arc<AuthState>,
    pub ingest_stats: Arc<ingest::IngestStats>,
    pub webhook: Option<Arc<webhook::WebhookDispatcher>>,
    pub syslog_forward: Arc<syslog_forward::ServerSyslogForwarder>,
    pub started_at: Instant,
    pub stopped: Arc<AtomicBool>,
    pub config_path: PathBuf,
    pub retention_days: AtomicU64,
}

/// 启动服务端：加载配置、初始化凭据、拉起监听。
pub fn run(config_path: Option<PathBuf>) -> Result<()> {
    let (mut config, path) = ServerConfig::load(config_path.as_deref())?;
    let lock_dir = lock_dir_for(&config);
    let _instance_guard = match crate::instance::acquire_named(&lock_dir, "sentinel-server") {
        Ok(crate::instance::Acquire::Acquired(guard)) => Some(guard),
        Ok(crate::instance::Acquire::Busy(info)) => {
            anyhow::bail!(
                "已有 sentinel-server 实例在运行{}，本进程拒绝重复启动（单实例锁定）。",
                info.describe()
            );
        }
        Err(error) => {
            tracing::warn!(error = %error, "获取服务端单实例锁失败，继续启动");
            None
        }
    };
    let (password_hash, agent_token, token_generated) = ensure_credentials(&mut config, &path)?;

    let store = Arc::new(ServerStore::open(&config.database_path())?);
    store.ensure_default_admin(&config.auth.admins, &password_hash)?;
    ensure_server_autostart(&path, &lock_dir);
    let auth = Arc::new(AuthState::with_store(
        &config,
        password_hash,
        agent_token.clone(),
        Arc::clone(&store),
    ));

    println!("数据哨兵服务端已启动");
    println!("  配置文件：{}", path.display());
    println!("  数据库：{}", config.database_path().display());
    let scheme = if config.tls.cert.as_os_str().is_empty() {
        "http"
    } else {
        "https"
    };
    println!("  控制台：{scheme}://{}/", config.server.bind);
    if config.ingest.enabled {
        println!(
            "  syslog 接收：{} ({})",
            config.ingest.bind, config.ingest.protocol
        );
    }
    println!("  默认管理员：admin / admin123（可在控制台服务设置中添加或修改管理员）");
    println!("  Agent Token：{agent_token}");
    if token_generated {
        println!("    （已生成并写入配置 auth.agent_token）");
    }
    println!();

    // 保留期清理：启动时清一次（超过保留天数仅自动删除最早一天的日志），之后每小时一次。
    run_retention_cycle(&store, config.retention.event_days);

    let config = Arc::new(config);

    // 先加载 TLS、绑定控制台端口、再起 syslog 与 mDNS 广播。
    // 顺序很重要：证书有问题或端口被占用时应当直接失败退出，
    // 而不是先在后台拉起接收器与广播，留下一个“半启动”状态。
    let tls = if config.tls.cert.as_os_str().is_empty() {
        None
    } else {
        Some(tls::load(&config.tls.cert, &config.tls.key)?)
    };
    let listener = TcpListener::bind(&config.server.bind)
        .with_context(|| format!("无法监听 {}", config.server.bind))?;
    if tls.is_some() {
        println!(
            "  控制台已启用 HTTPS（证书：{}）",
            config.tls.cert.display()
        );
    }

    let webhook = webhook::WebhookDispatcher::spawn(&config.webhook);
    let syslog_forward = syslog_forward::ServerSyslogForwarder::spawn(&config.syslog_forward);
    let stats = if config.ingest.enabled {
        ingest::spawn_with_dispatchers(
            &config,
            Arc::clone(&store),
            webhook.clone(),
            Some(Arc::clone(&syslog_forward)),
        )?
    } else {
        Arc::new(ingest::IngestStats::default())
    };

    // mDNS 广播：让客户端 discovery = "mdns" 直接找到本机。
    // 放在 syslog 接收器启动之后，客户端拿到的地址就一定是可连的。
    let _advertiser = start_advertiser(&config);

    let state = Arc::new(AppState {
        config: Arc::clone(&config),
        store,
        auth,
        ingest_stats: stats,
        webhook,
        syslog_forward,
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: path,
        retention_days: AtomicU64::new(config.retention.event_days),
    });

    start_retention_worker(Arc::clone(&state));

    // 优雅退出：Ctrl-C / SIGTERM 时置位 stopped，让保留期线程退出，
    // 并让 mDNS 广播在进程结束前发出 goodbye 包。
    {
        let stopped = Arc::clone(&state.stopped);
        if let Err(error) = ctrlc::set_handler(move || {
            stopped.store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::info!("收到退出信号，服务端正在停止");
        }) {
            tracing::warn!(error = %error, "注册退出信号处理器失败");
        }
    }

    // 非阻塞 accept + 短轮询，才能在每个循环里看到 stopped 标志。
    // 直接 `for incoming in listener.incoming()` 会一直阻塞在 accept 上，
    // 装了信号处理器之后 Ctrl-C 会“看起来没反应”。
    if let Err(error) = listener.set_nonblocking(true) {
        tracing::warn!(error = %error, "无法将监听套接字设为非阻塞，退出信号可能延迟生效");
    }

    let http_pool = crate::util::ThreadPool::new("sentinel-server-http", 64, 2048);

    while !state.stopped.load(std::sync::atomic::Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let state = Arc::clone(&state);
                let tls = tls.clone();
                if !http_pool.try_execute(move || match tls {
                    Some(tls) => http::handle_tls_connection(stream, state, tls),
                    None => http::handle_connection(stream, state),
                }) {
                    // 仅在队列满 2048 时才拒绝新连接；正常并发由 64 个工作线程快速消费。
                    tracing::warn!("HTTP 线程池队列已满，已拒绝新连接");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => {
                tracing::debug!(error = %error, "接受连接失败");
                crate::util::backoff_after_accept_error(&error);
            }
        }
    }
    tracing::info!("服务端已停止");
    Ok(())
}

/// 保留的规则版本数量：足够覆盖回滚窗口，又不会让 `rule_sets` 无限增长。
const RETAIN_RULE_REVISIONS: usize = 50;

/// 按配置注册 mDNS 广播，失败只告警——发现是便利功能，不能阻断服务启动。
fn start_advertiser(config: &ServerConfig) -> Option<crate::mdns::Advertiser> {
    if !config.discover.enabled {
        tracing::info!("discover.enabled = false，客户端需手动填写服务端地址");
        return None;
    }
    if !config.ingest.enabled {
        // 广播的核心是 syslog 接收地址；没开接收就没有可广播的端口，
        // 播出去只会让客户端连到一个空端口。
        tracing::info!("ingest.enabled = false，跳过 mDNS 广播");
        return None;
    }
    let instance = if config.discover.instance.trim().is_empty() {
        crate::mdns::default_instance_name()
    } else {
        config.discover.instance.trim().to_string()
    };

    // 广播 syslog 监听地址，并附带控制台端口，便于 `syslog discover` 一并展示。
    let console_port = config
        .server
        .bind
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok());
    let mut extra = std::collections::HashMap::new();
    if let Some(port) = console_port {
        extra.insert("console".to_string(), port.to_string());
        if !config.tls.cert.as_os_str().is_empty() {
            extra.insert("console_tls".to_string(), "1".to_string());
        }
    }

    match crate::mdns::Advertiser::start_with(
        &config.discover.service,
        &instance,
        &config.ingest.bind,
        &config.ingest.protocol,
        &extra,
    ) {
        Ok(advertiser) => {
            println!(
                "  mDNS 广播：{}（客户端 discovery = \"mdns\" 即可自动发现）",
                advertiser.fullname()
            );
            Some(advertiser)
        }
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "mDNS 广播失败，客户端需手动配置地址");
            println!("  mDNS 广播失败（不影响服务端运行）：{error:#}");
            None
        }
    }
}

/// 服务端锁文件及自启禁用标记所在目录（与数据库同目录）。
pub fn lock_dir_for(config: &ServerConfig) -> PathBuf {
    config
        .database_path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn autostart_disabled_flag(lock_dir: &Path) -> PathBuf {
    lock_dir.join(".server_autostart_disabled")
}

fn ensure_server_autostart(config_path: &Path, lock_dir: &Path) {
    if autostart_disabled_flag(lock_dir).exists() || crate::autostart::is_server_installed() {
        return;
    }
    match crate::autostart::install_server(config_path, false) {
        Ok(()) => {
            tracing::info!("已自动为 sentinel-server 建立系统开机自启动任务");
        }
        Err(error) => {
            tracing::warn!(error = %error, "自动建立服务端开机自启任务失败，可稍后通过 `sentinel-server autostart install` 手动配置");
        }
    }
}

/// 确定凭据：不再生成一次性随机管理口令（默认由数据库初始化 admin/admin123），仅按需生成 Agent Token。
fn ensure_credentials(
    config: &mut ServerConfig,
    path: &std::path::Path,
) -> Result<(String, String, bool)> {
    let password_hash = config.auth.admin_password_hash.trim().to_string();

    // Agent Token：已配置则沿用；否则生成。
    let (agent_token, token_generated) = if config.auth.agent_token.trim().is_empty() {
        let token = auth::random_token();
        config.auth.agent_token = token.clone();
        write_back_token(path, &config.auth.agent_token)?;
        (token, true)
    } else {
        (config.auth.agent_token.trim().to_string(), false)
    };

    Ok((password_hash, agent_token, token_generated))
}

/// 使用进程内写锁 + 临时文件 `sync_all` + `rename` 原子更新 `server.toml`，避免并发写覆盖或断电截断。
pub fn update_server_toml(path: &Path, mutator: impl FnOnce(&str) -> String) -> Result<()> {
    use std::io::Write;
    static CONFIG_WRITE_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    let _guard = CONFIG_WRITE_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let updated = mutator(&raw);
    let tmp_path = path.with_extension(format!("toml.tmp.{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)
        .with_context(|| format!("创建临时配置文件失败 {}", tmp_path.display()))?;
    file.write_all(updated.as_bytes())?;
    file.sync_all()?;
    drop(file);
    let _ = crate::config::secure_file(&tmp_path);
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("原子替换配置文件失败 {}", path.display()))?;
    Ok(())
}

/// 只改写凭据行，保留用户写在配置里的注释。
fn write_back_token(path: &std::path::Path, token: &str) -> Result<()> {
    update_server_toml(path, |text| {
        crate::webui::tomlpatch_set_key(text, "auth", "agent_token", token)
    })
    .with_context(|| format!("无法回写凭据到 {}", path.display()))
}

fn run_retention_cycle(store: &ServerStore, retention_days: u64) {
    if retention_days == 0 {
        return;
    }
    match store.purge_oldest_expired_event_day(retention_days) {
        Ok(removed) if removed > 0 => {
            tracing::info!(
                retention_days,
                events = removed,
                "已自动删除超过保留期的最早一天告警日志"
            );
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "按保留期删除最早一天日志失败"),
    }
    let cutoff = crate::util::now_ts() - (retention_days as i64).saturating_mul(86_400);
    match store.purge_expired_auxiliary_data(cutoff, RETAIN_RULE_REVISIONS) {
        Ok(report) if report.total() > 0 => {
            tracing::info!(
                audit = report.audit,
                rule_sets = report.rule_sets,
                agents = report.agents,
                "已按保留期回收辅助表并执行 WAL checkpoint"
            );
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(error = %error, "按保留期回收辅助表失败"),
    }
}

fn start_retention_worker(state: Arc<AppState>) {
    std::thread::Builder::new()
        .name("sentinel-retention".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
            if state.stopped.load(Ordering::Relaxed) {
                break;
            }
            let days = state.retention_days.load(Ordering::Relaxed);
            run_retention_cycle(&state.store, days);
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_missing_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(&path, crate::server::config::DEFAULT_SERVER_CONFIG).unwrap();

        let mut config = ServerConfig::load(Some(&path)).unwrap().0;
        let (hash, token, generated) = ensure_credentials(&mut config, &path).unwrap();
        assert!(hash.is_empty(), "不再自动生成一次性管理口令");
        assert!(generated);
        assert!(!token.is_empty());

        // 回写后再次加载：不应再生成新 Token
        let reloaded = ServerConfig::load(Some(&path)).unwrap().0;
        assert_eq!(reloaded.auth.agent_token, token);
        let (_, _, generated_again) = ensure_credentials(&mut reloaded.clone(), &path).unwrap();
        assert!(!generated_again);
    }

    #[test]
    fn rewrite_preserves_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(&path, crate::server::config::DEFAULT_SERVER_CONFIG).unwrap();
        write_back_token(&path, "token-abc").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# Agent 上报与拉取规则使用的共享 Token。"));
        assert!(text.contains("agent_token = \"token-abc\""));
    }
}
