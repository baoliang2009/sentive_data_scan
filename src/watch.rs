use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use notify::event::{EventKind, ModifyKind};
use notify::{Event, RecursiveMode, Watcher};

use crate::config::Config;
use crate::notify::Notifier;
use crate::scan::Scanner;
use crate::util::format_duration;

/// 文件系统事件队列上限。
///
/// `notify` 的回调在独立线程里被高频调用；如果主线程正在执行一次长扫描，
/// 无界 channel 会让事件无限堆积（内存持续上涨，扫完还要消化海量积压）。
/// 这里给队列一个硬上限，满了就丢弃并计数——落盘监控本来就是“尽力而为”，
/// 丢事件后还有定时全量对账兜底。
const EVENT_QUEUE_CAPACITY: usize = 8192;

/// 「终端在线」心跳间隔。
///
/// 服务端只用 `agents.last_seen` 表示在线状态，5 分钟一次既能让控制台在
/// 一个刷新周期内看到机器上线/离线，又不会给 syslog 链路带来明显流量。
const HEARTBEAT_INTERVAL_SECS: u64 = 300;

/// 启动同步服务端配置/状态的首次宽限期（15 秒）。
const STARTUP_FIRST_GRACE: Duration = Duration::from_secs(15);
/// 首次 15 秒未拉取到服务端配置后的重试间隔（1 分钟）。
const STARTUP_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// 启动等待服务端连接的最大超时时间（5 分钟）；超时后不进行本次启动扫描。
const STARTUP_MAX_WAIT: Duration = Duration::from_secs(300);

fn startup_sync_interval(elapsed: Duration, base_interval: Duration) -> Duration {
    if elapsed < STARTUP_FIRST_GRACE {
        base_interval
    } else {
        STARTUP_RETRY_INTERVAL
    }
}

pub fn run(config: Arc<Config>, scanner: Arc<Scanner>, notifier: Notifier) -> Result<()> {
    run_with_config_path(config, scanner, notifier, None)
}

pub fn run_with_config_path(
    config: Arc<Config>,
    scanner: Arc<Scanner>,
    notifier: Notifier,
    config_path: Option<PathBuf>,
) -> Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = running.clone();
    if let Err(error) = ctrlc::set_handler(move || {
        running_flag.store(false, Ordering::SeqCst);
    }) {
        tracing::warn!(error = %error, "注册 Ctrl-C 处理器失败");
    }
    run_loop(config, scanner, notifier, running, config_path)
}

/// Run the watcher loop without installing a Ctrl-C handler.
///
/// Used when the watcher is embedded in a longer-lived foreground process such
/// as `sentinel ui`: the console keeps the default SIGINT behaviour, so Ctrl-C
/// still terminates the whole process instead of only stopping the watcher.
pub fn run_detached(config: Arc<Config>, scanner: Arc<Scanner>, notifier: Notifier) -> Result<()> {
    run_detached_with_config_path(config, scanner, notifier, None)
}

pub fn run_detached_with_config_path(
    config: Arc<Config>,
    scanner: Arc<Scanner>,
    notifier: Notifier,
    config_path: Option<PathBuf>,
) -> Result<()> {
    run_loop(
        config,
        scanner,
        notifier,
        Arc::new(AtomicBool::new(true)),
        config_path,
    )
}

fn build_watcher(
    watch_roots: &[PathBuf],
) -> Result<(
    notify::RecommendedWatcher,
    std::sync::mpsc::Receiver<notify::Result<Event>>,
    Arc<AtomicU64>,
)> {
    let (tx, rx) = std::sync::mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_in_callback = Arc::clone(&dropped);
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
        match tx.try_send(result) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                dropped_in_callback.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    })?;

    let mut watched = 0usize;
    for root in watch_roots {
        if !root.exists() {
            tracing::warn!(path = %root.display(), "监听目录不存在，已跳过");
            continue;
        }
        match watcher.watch(root, RecursiveMode::Recursive) {
            Ok(()) => {
                watched += 1;
                tracing::info!(path = %root.display(), "开始监听目录");
            }
            Err(error) => {
                let msg = error.to_string();
                if msg.contains("No space left on device")
                    || msg.contains("ENOSPC")
                    || msg.contains("MaxFilesWatch")
                {
                    tracing::warn!(
                        path = %root.display(),
                        error = %error,
                        "监听目录失败：已达系统 inotify 上限，请适当调大 fs.inotify.max_user_watches"
                    );
                } else {
                    tracing::warn!(path = %root.display(), error = %error, "监听目录失败");
                }
            }
        }
    }
    if watched == 0 && !watch_roots.is_empty() {
        tracing::warn!("没有成功监听任何目录，将只依赖定时对账");
    }
    Ok((watcher, rx, dropped))
}

fn canonical_watch_roots(config: &Config) -> Vec<PathBuf> {
    config
        .watch_roots()
        .into_iter()
        .map(|path| dunce::canonicalize(&path).unwrap_or(path))
        .collect()
}

fn scan_interval(config: &Config) -> Option<Duration> {
    if config.scan.full_scan_interval_hours == 0 {
        None
    } else {
        Some(Duration::from_secs(
            config.scan.full_scan_interval_hours.saturating_mul(3600),
        ))
    }
}

fn file_mtime(path: Option<&PathBuf>) -> Option<std::time::SystemTime> {
    path.and_then(|p| std::fs::metadata(p).ok()?.modified().ok())
}

fn ensure_sync_config(base_config: &Config, store: &crate::store::Store) -> (Config, bool) {
    if !base_config.server.enabled {
        return (base_config.clone(), false);
    }
    if !base_config.server.agent_token.trim().is_empty()
        || crate::sync::enrolled_token(store).is_some()
    {
        return (crate::sync::effective_config(base_config, store), true);
    }
    if let Ok(mut identity) = crate::identity::Identity::load_or_create(store, base_config) {
        match crate::sync::ensure_enrolled(base_config, store, &mut identity) {
            Ok(Some(crate::sync::EnrollState::Approved)) => {
                tracing::info!(
                    agent_id = %identity.agent_id,
                    "服务端已确认绑定，已自动获取通信凭据"
                );
                return (crate::sync::effective_config(base_config, store), true);
            }
            Ok(Some(crate::sync::EnrollState::Ready)) => {
                return (crate::sync::effective_config(base_config, store), true);
            }
            Ok(Some(crate::sync::EnrollState::Pending)) => {
                tracing::info!("终端已向服务端发起上线申请，等待控制台管理员确认绑定");
            }
            Ok(Some(crate::sync::EnrollState::Rejected)) => {
                tracing::warn!("服务端拒绝了当前终端的绑定申请");
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(error = %error, "自动向服务端申请上线失败，将在后续周期重试");
            }
        }
    }
    (base_config.clone(), false)
}

fn run_loop(
    mut base_config: Arc<Config>,
    mut scanner: Arc<Scanner>,
    notifier: Notifier,
    running: Arc<AtomicBool>,
    config_path: Option<PathBuf>,
) -> Result<()> {
    let mut last_config_mtime = file_mtime(config_path.as_ref());
    let store = Arc::clone(&scanner.store);
    let mut current_bundle = crate::sync::load_cached(&store);
    let mut policy_synced_from_server = false;
    let (startup_sync_cfg, startup_enrolled) = ensure_sync_config(&base_config, &store);
    match if startup_enrolled {
        crate::sync::fetch_policy(&startup_sync_cfg)
    } else {
        Ok(None)
    } {
        Ok(Some(bundle)) => {
            policy_synced_from_server = true;
            // 先校验新策略能否在当前客户端编译/应用，成功后才覆盖本地缓存；
            // 否则一个当前版本不认识的坏版本会把上一版可用缓存冲掉。
            let candidate = crate::sync::apply_bundle(&base_config, &bundle);
            let usable = crate::rules::RuleSet::build(&candidate.rules)
                .and_then(|_| crate::scan::validate_scan_config(&candidate));
            match usable {
                Ok(()) => {
                    if current_bundle.as_ref() != Some(&bundle) {
                        if let Err(error) = crate::sync::save_cached(&store, &bundle) {
                            tracing::warn!(error = %error, "缓存服务端策略失败");
                        }
                    }
                    current_bundle = Some(bundle);
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        revision = bundle.revision,
                        "服务端策略无法应用，沿用本地缓存/配置（不覆盖已缓存策略）"
                    );
                }
            }
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(error = %error, "启动拉取服务端策略失败，将使用本地缓存/配置");
        }
    }

    // 启动扫描前先把启动阶段拿到的策略拉取结果落缓存（若可用），
    // 后续失败时仍能用上一版缓存兜底。
    let mut active_config = if let Some(bundle) = &current_bundle {
        let merged = Arc::new(crate::sync::apply_bundle(&base_config, bundle));
        // 缓存里的策略可能来自更新版本的服务端（例如客户端不认识某个校验器）。
        // 编译不通过时必须退回本地配置，并且**不能**上报「已应用该版本」，
        // 否则服务端的同步状态会谎报为最新。
        match crate::rules::RuleSet::build(&merged.rules)
            .and_then(|rules| Scanner::new(Arc::clone(&merged), Arc::clone(&store), rules))
        {
            Ok(next_scanner) => {
                scanner = Arc::new(next_scanner);
                if let Ok(identity) = crate::identity::Identity::load_or_create(&store, &merged) {
                    let _ =
                        crate::sync::report_revision(&startup_sync_cfg, &identity, bundle.revision);
                }
                merged
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    revision = bundle.revision,
                    "缓存的策略无法应用，沿用本地配置（不上报该版本）"
                );
                Arc::clone(&base_config)
            }
        }
    } else {
        Arc::clone(&base_config)
    };
    let mut notifier = Arc::new(notifier);

    let (inc_tx, inc_rx) =
        std::sync::mpsc::sync_channel::<(Arc<Scanner>, Arc<Notifier>, Vec<PathBuf>)>(64);
    let _inc_worker = std::thread::Builder::new()
        .name("sentinel-inc-scan".to_string())
        .spawn(move || {
            while let Ok((sc, nf, due)) = inc_rx.recv() {
                let summary = sc.scan_paths(&due, true);
                if summary.new_findings > 0 {
                    log_summary(&summary, "增量扫描");
                }
                nf.notify_scan(&summary);
                sc.flush_syslog();
                // "编辑并保存"通常不会产生新的敏感值，但仍值得提醒一次。
                nf.notify_rescan(&due, &summary);
            }
        });

    let mut scan_roots = active_config.effective_roots();
    let mut watch_roots = canonical_watch_roots(&active_config);
    tracing::info!(
        scan_roots = ?scan_roots,
        watch_roots = ?watch_roots,
        "数据哨兵守护进程启动"
    );

    let mut watch_enabled = active_config.watch.enabled;
    let (mut _watcher, mut receiver) = if watch_enabled {
        let (w, rx, dropped) = build_watcher(&watch_roots)?;
        (Some(w), Some((rx, dropped)))
    } else {
        (None, None)
    };

    // 在启动扫描前先从服务端同步已上报状态：防止可自动还原的操作系统每次重启清空本地库后重复上传敏感文件。
    let mut state_synced_from_server = if startup_enrolled {
        match crate::identity::Identity::load_or_create(&store, &active_config) {
            Ok(identity) => {
                match crate::sync::sync_state_from_server(&startup_sync_cfg, &store, &identity) {
                    Ok(Some(n)) => {
                        if n > 0 {
                            tracing::info!(
                                count = n,
                                "已从服务端同步历史已上报状态，避免系统还原后重复上传"
                            );
                        }
                        true
                    }
                    Ok(None) => false,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "启动同步服务端状态失败，将在后续同步周期重试"
                        );
                        false
                    }
                }
            }
            Err(_) => false,
        }
    } else {
        false
    };

    let full_scan_running = Arc::new(AtomicBool::new(false));
    let want_startup_scan =
        (active_config.scan.scan_on_startup || scanner.rules_changed()) && !scan_roots.is_empty();
    // 若开启了服务端同步但启动时未拉取到服务端配置/状态：
    // 首次等待 15 秒；15 秒仍未拉取到则改为每 1 分钟尝试一次；
    // 最大等待 5 分钟，若 5 分钟仍未连接到服务端则跳过本次启动扫描。
    let startup_at = Instant::now();
    let mut pending_startup_scan = want_startup_scan
        && base_config.server.enabled
        && !(policy_synced_from_server && state_synced_from_server);
    let mut startup_scan_deferred = false;
    if want_startup_scan && !pending_startup_scan {
        if scanner.rules_changed() {
            tracing::info!("检测规则已变化，强制执行一次全量对账");
        }
        tracing::info!("开始启动对账扫描（后台线程）");
        spawn_background_scan(
            Arc::clone(&scanner),
            scan_roots.clone(),
            "启动扫描",
            Arc::clone(&full_scan_running),
        );
    } else if pending_startup_scan {
        tracing::info!(
            "尚未拉取到服务端配置，暂缓启动扫描（首次等待 15 秒，之后每 1 分钟重试，最长 5 分钟）"
        );
    } else if scan_roots.is_empty() {
        tracing::info!("当前未配置扫描目录，等待服务端下发策略");
    }

    // 启动时即检查是否有待执行的远程指令（如删除敏感文件 / 停止 / 卸载）
    if startup_enrolled
        && crate::sync::process_remote_commands(&startup_sync_cfg, &active_config, &store)
            != crate::sync::RemoteControlSignal::Continue
    {
        running.store(false, Ordering::SeqCst);
        return Ok(());
    }

    // 启动即报到：否则一台没有新命中的机器要等到下次落盘命中才会
    // 出现在服务端「终端」页。同时补传本地尚未成功上报的历史敏感记录。
    scanner.heartbeat();
    scanner.replay_unreported();

    let mut debounce = Duration::from_millis(active_config.watch.debounce_ms.max(200));
    let mut max_pending = active_config.watch.max_pending.max(100);
    let mut interval = scan_interval(&active_config);
    let mut sync_interval = Duration::from_secs(base_config.server.sync_interval_secs.max(5));
    let mut cmd_interval = Duration::from_secs(base_config.server.sync_interval_secs.clamp(5, 10));

    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut last_full_scan = Instant::now();
    let mut last_drop_log = Instant::now();
    let mut last_log_prune = Instant::now();
    // 基于 agent_id 错开初始相位（Jitter），避免大量终端同时开机导致服务端周期性并发尖峰。
    let jitter_secs = crate::identity::Identity::load_or_create(&store, &active_config)
        .map(|id| {
            id.agent_id
                .bytes()
                .fold(0u64, |acc, b| acc.wrapping_add(b as u64))
        })
        .unwrap_or(0);
    let heartbeat_interval = Duration::from_secs(HEARTBEAT_INTERVAL_SECS);
    let mut last_heartbeat =
        Instant::now() - Duration::from_secs(jitter_secs % (HEARTBEAT_INTERVAL_SECS / 2).max(1));
    let mut last_sync =
        Instant::now() - Duration::from_secs(jitter_secs % sync_interval.as_secs().clamp(1, 10));
    let mut last_cmd_poll = Instant::now()
        - Duration::from_secs((jitter_secs / 7) % cmd_interval.as_secs().clamp(1, 10));

    while running.load(Ordering::SeqCst) {
        if pending_startup_scan {
            if policy_synced_from_server && state_synced_from_server {
                pending_startup_scan = false;
                if !scan_roots.is_empty() {
                    tracing::info!("已从服务端拉取配置与状态，开始启动对账扫描（后台线程）");
                    spawn_background_scan(
                        Arc::clone(&scanner),
                        scan_roots.clone(),
                        "启动扫描",
                        Arc::clone(&full_scan_running),
                    );
                    last_full_scan = Instant::now();
                }
            } else if startup_at.elapsed() >= STARTUP_MAX_WAIT {
                pending_startup_scan = false;
                startup_scan_deferred = true;
                last_full_scan = Instant::now();
                tracing::warn!("超过 5 分钟未连接到服务端，跳过本次启动扫描");
            }
        }
        if let Some((receiver, dropped)) = receiver.as_ref() {
            match receiver.recv_timeout(Duration::from_millis(200)) {
                Ok(Ok(event)) => {
                    handle_event(event, &scanner, &mut pending);
                    // 监听器回调线程发来的事件在 mpsc 队列传输中可能会合并，
                    // 这里在收到事件时立即把该路径加入 pending；目录删除等
                    // 场景由 handle_event 递归清理（见下）。
                }
                Ok(Err(error)) => {
                    tracing::warn!(error = %error, "文件系统监听出错");
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let dropped_count = dropped.swap(0, Ordering::Relaxed);
            if dropped_count > 0 && last_drop_log.elapsed() >= Duration::from_secs(10) {
                tracing::warn!(
                    dropped = dropped_count,
                    capacity = EVENT_QUEUE_CAPACITY,
                    "文件系统事件队列已满，部分事件被丢弃"
                );
                last_drop_log = Instant::now();
            }
        } else {
            std::thread::sleep(Duration::from_millis(500));
        }

        // 尽量把已经到达的事件一次性消费掉，避免队列积压（有上限，不会失控）。
        if let Some((receiver, _)) = receiver.as_ref() {
            for _ in 0..EVENT_QUEUE_CAPACITY {
                match receiver.try_recv() {
                    Ok(Ok(event)) => handle_event(event, &scanner, &mut pending),
                    Ok(Err(error)) => {
                        tracing::warn!(error = %error, "文件系统监听出错");
                    }
                    Err(_) => break,
                }
            }
        }

        // 守护进程通常长期不重启，日志需要主动清理。这里不绑定“定时对账”
        // （`full_scan_interval_hours = 0` 时那条分支永不执行），而是每天清一次。
        if last_log_prune.elapsed() >= Duration::from_secs(86_400) {
            crate::config::prune_old_logs(
                &active_config.logs_dir(),
                crate::config::LOG_RETENTION_DAYS,
            );
            if let Err(error) = store.prune(active_config.storage.retention_days) {
                tracing::warn!(error = %error, "每日清理本地历史数据失败");
            }
            last_log_prune = Instant::now();
        }

        // 「终端在线」心跳：没有新命中的机器也要让服务端看见，并顺带补传未上报记录。
        if last_heartbeat.elapsed() >= heartbeat_interval {
            scanner.heartbeat();
            scanner.replay_unreported();
            last_heartbeat = Instant::now();
        }

        // 定期轮询服务端远程指令（如删除敏感文件），并检测本地 config.toml 是否被网页端保存更新。
        if last_cmd_poll.elapsed() >= cmd_interval {
            last_cmd_poll = Instant::now();
            let cur_mtime = file_mtime(config_path.as_ref());
            if cur_mtime != last_config_mtime {
                last_config_mtime = cur_mtime;
                if let Some(path) = config_path.as_deref() {
                    if let Ok((reloaded, _)) = Config::load(Some(path)) {
                        tracing::info!(path = %path.display(), "检测到本地配置已更新，正在热重载后台监控");
                        base_config = Arc::new(reloaded);
                        sync_interval =
                            Duration::from_secs(base_config.server.sync_interval_secs.max(5));
                        cmd_interval =
                            Duration::from_secs(base_config.server.sync_interval_secs.clamp(5, 10));
                        let merged = Arc::new(match &current_bundle {
                            Some(bundle) => crate::sync::apply_bundle(&base_config, bundle),
                            None => (*base_config).clone(),
                        });
                        if let Ok(next_scanner) = crate::rules::RuleSet::build(&merged.rules)
                            .and_then(|rules| {
                                Scanner::new(Arc::clone(&merged), Arc::clone(&store), rules)
                            })
                        {
                            scanner = Arc::new(next_scanner);
                            active_config = merged;
                            scan_roots = active_config.effective_roots();
                            interval = scan_interval(&active_config);
                            debounce =
                                Duration::from_millis(active_config.watch.debounce_ms.max(200));
                            max_pending = active_config.watch.max_pending.max(100);
                            notifier = Arc::new(Notifier::new(&active_config.notify));
                            let next_watch_roots = canonical_watch_roots(&active_config);
                            sync_watcher(
                                active_config.watch.enabled,
                                next_watch_roots,
                                &mut watch_enabled,
                                &mut watch_roots,
                                &mut _watcher,
                                &mut receiver,
                                &scanner,
                                &mut pending,
                            );
                            // 本地配置（扫描目录/白名单/定时策略）变化后立即对账一次，
                            // 避免等待下一个定时周期才生效。
                            if !scan_roots.is_empty() {
                                spawn_background_scan(
                                    Arc::clone(&scanner),
                                    scan_roots.clone(),
                                    "配置更新扫描",
                                    Arc::clone(&full_scan_running),
                                );
                                last_full_scan = Instant::now();
                            }
                        }
                        // 配置刚更新，立即触发一次策略拉取
                        last_sync = Instant::now() - sync_interval;
                    }
                }
            }
            let loop_sync_cfg = crate::sync::effective_config(&base_config, &store);
            if (!loop_sync_cfg.server.agent_token.trim().is_empty())
                && crate::sync::process_remote_commands(&loop_sync_cfg, &active_config, &store)
                    != crate::sync::RemoteControlSignal::Continue
            {
                running.store(false, Ordering::SeqCst);
                break;
            }
        }

        // 定期向服务端拉取统一策略（扫描路径、定时周期、白名单与规则），变化时热更新。
        // 启动阶段若首次 15 秒内未连上服务端，则改为每 1 分钟重试一次。
        let effective_sync_interval = if pending_startup_scan {
            startup_sync_interval(startup_at.elapsed(), sync_interval)
        } else {
            sync_interval
        };
        if last_sync.elapsed() >= effective_sync_interval {
            last_sync = Instant::now();
            let (sync_cfg, enrolled) = ensure_sync_config(&base_config, &store);
            if !enrolled {
                // 等待管理员确认绑定期间不拉取策略，避免产生无意义的 401 日志。
            } else {
                if !state_synced_from_server {
                    if let Ok(identity) =
                        crate::identity::Identity::load_or_create(&store, &active_config)
                    {
                        if let Ok(Some(_)) =
                            crate::sync::sync_state_from_server(&sync_cfg, &store, &identity)
                        {
                            state_synced_from_server = true;
                        }
                    }
                }
                match crate::sync::fetch_policy(&sync_cfg) {
                    Ok(Some(bundle)) if current_bundle.as_ref() != Some(&bundle) => {
                        policy_synced_from_server = true;
                        tracing::info!(revision = bundle.revision, "收到服务端新策略，正在热更新");
                        let merged = Arc::new(crate::sync::apply_bundle(&base_config, &bundle));
                        match crate::rules::RuleSet::build(&merged.rules).and_then(|rules| {
                            Scanner::new(Arc::clone(&merged), Arc::clone(&store), rules)
                        }) {
                            Ok(next_scanner) => {
                                scanner = Arc::new(next_scanner);
                                active_config = merged;
                                scan_roots = active_config.effective_roots();
                                interval = scan_interval(&active_config);
                                let next_watch_roots = canonical_watch_roots(&active_config);
                                sync_watcher(
                                    active_config.watch.enabled,
                                    next_watch_roots,
                                    &mut watch_enabled,
                                    &mut watch_roots,
                                    &mut _watcher,
                                    &mut receiver,
                                    &scanner,
                                    &mut pending,
                                );
                                let _ = crate::sync::save_cached(&store, &bundle);
                                if let Ok(identity) = crate::identity::Identity::load_or_create(
                                    &store,
                                    &active_config,
                                ) {
                                    let _ = crate::sync::report_revision(
                                        &sync_cfg,
                                        &identity,
                                        bundle.revision,
                                    );
                                }
                                current_bundle = Some(bundle);
                                if state_synced_from_server {
                                    pending_startup_scan = false;
                                    startup_scan_deferred = false;
                                }
                                if !scan_roots.is_empty() {
                                    spawn_background_scan(
                                        Arc::clone(&scanner),
                                        scan_roots.clone(),
                                        "策略更新扫描",
                                        Arc::clone(&full_scan_running),
                                    );
                                    last_full_scan = Instant::now();
                                }
                            }
                            Err(error) => {
                                tracing::warn!(error = %error, "应用服务端新策略失败，保留当前配置");
                            }
                        }
                    }
                    Ok(Some(_)) => {
                        policy_synced_from_server = true;
                        if startup_scan_deferred
                            && state_synced_from_server
                            && !scan_roots.is_empty()
                        {
                            startup_scan_deferred = false;
                            tracing::info!("网络已恢复并同步服务端配置，补执行对账扫描");
                            spawn_background_scan(
                                Arc::clone(&scanner),
                                scan_roots.clone(),
                                "恢复联网对账扫描",
                                Arc::clone(&full_scan_running),
                            );
                            last_full_scan = Instant::now();
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        if crate::sync::handle_auth_error(&base_config, &store, &error) {
                            state_synced_from_server = false;
                        }
                        tracing::warn!(error = %error, "拉取服务端策略失败");
                    }
                }
            }
        }

        if let Some(interval) = interval {
            if !scan_roots.is_empty() && last_full_scan.elapsed() >= interval {
                tracing::info!("开始定时对账扫描（后台线程）");
                spawn_background_scan(
                    Arc::clone(&scanner),
                    scan_roots.clone(),
                    "定时扫描",
                    Arc::clone(&full_scan_running),
                );
                last_full_scan = Instant::now();
            }
        }

        let now = Instant::now();
        let overflow = pending.len() >= max_pending;
        let mut due: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, at)| overflow || now.duration_since(**at) >= debounce)
            .map(|(path, _)| path.clone())
            .collect();
        // 即使积压，也只取一批：一次扫全部会长时间阻塞事件消费，形成正反馈。
        if due.len() > max_pending {
            due.truncate(max_pending);
        }
        if !due.is_empty() {
            for path in &due {
                pending.remove(path);
            }
            // 积压严重时 pending 自身也要收敛：虽然 due 会分批消费，但高
            // churn 目录可能持续灌入。只有超过 2 倍上限才压缩一次，避免
            // 每次都排序 2 万条记录；被丢弃的事件由定时全量对账兜底。
            let hard_limit = max_pending.saturating_mul(2);
            if pending.len() > hard_limit {
                let mut entries: Vec<(PathBuf, Instant)> = pending.drain().collect();
                entries.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
                entries.truncate(max_pending);
                pending.extend(entries);
                if pending.capacity() > max_pending.saturating_mul(4) {
                    pending.shrink_to_fit();
                }
                tracing::warn!(
                    kept = max_pending,
                    "待扫描队列超过上限，较早的落盘事件已丢弃（将由定时对账补齐）"
                );
            }
            due.sort();
            due.dedup();
            tracing::debug!(count = due.len(), "投递增量扫描任务");
            if inc_tx
                .try_send((Arc::clone(&scanner), Arc::clone(&notifier), due))
                .is_err()
            {
                tracing::debug!("增量扫描队列已满，部分落盘事件将由定时全量对账补齐");
            }
        }
    }

    tracing::info!("数据哨兵守护进程退出");
    Ok(())
}

/// 路径前缀（带分隔符），用于匹配目录下的全部台账记录。
fn path_to_prefix_string(path: &std::path::Path) -> String {
    let mut prefix = path.to_string_lossy().into_owned();
    if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
        prefix.push(std::path::MAIN_SEPARATOR);
    }
    prefix
}

fn handle_event(event: Event, scanner: &Scanner, pending: &mut HashMap<PathBuf, Instant>) {
    match event.kind {
        EventKind::Remove(_) => {
            for path in &event.paths {
                pending.remove(path);
                if scanner.is_internal_path(path) {
                    continue;
                }
                let prefix = path_to_prefix_string(path);
                if let Err(error) = scanner.store.remove_path_or_prefix(path, &prefix) {
                    tracing::debug!(path = %path.display(), error = %error, "清理已删除文件记录失败");
                }
            }
        }
        EventKind::Create(_)
        | EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Name(_))
        | EventKind::Modify(ModifyKind::Any) => {
            for path in &event.paths {
                if path.is_dir() {
                    if !scanner.is_internal_path(path) {
                        for entry in walkdir::WalkDir::new(path)
                            .follow_links(false)
                            .max_depth(8)
                            .into_iter()
                            .flatten()
                        {
                            let p = entry.path();
                            if entry.file_type().is_file() && scanner.is_watched_path(p) {
                                pending.insert(p.to_path_buf(), Instant::now());
                            }
                        }
                    }
                    continue;
                }
                if !scanner.is_watched_path(path) {
                    continue;
                }
                pending.insert(path.clone(), Instant::now());
            }
            // 跨目录重命名时平台可能只给新路径或给出已不存在的旧路径；
            // 清理不存在路径对应的台账，避免旧路径命中残留到全量对账。
            for path in &event.paths {
                if !path.exists() && !scanner.is_internal_path(path) && !path.is_dir() {
                    let _ = scanner.store.remove_file(path);
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_watcher(
    next_enabled: bool,
    next_roots: Vec<PathBuf>,
    watch_enabled: &mut bool,
    watch_roots: &mut Vec<PathBuf>,
    watcher: &mut Option<notify::RecommendedWatcher>,
    receiver: &mut Option<(
        std::sync::mpsc::Receiver<notify::Result<Event>>,
        Arc<AtomicU64>,
    )>,
    scanner: &Scanner,
    pending: &mut HashMap<PathBuf, Instant>,
) {
    if next_enabled == *watch_enabled && next_roots == *watch_roots {
        return;
    }
    if let Some((rx, _)) = receiver.as_ref() {
        while let Ok(Ok(event)) = rx.try_recv() {
            handle_event(event, scanner, pending);
        }
    }
    *watch_enabled = next_enabled;
    *watch_roots = next_roots;
    if !next_enabled {
        *watcher = None;
        *receiver = None;
        tracing::info!("实时文件监听已关闭");
        return;
    }
    match build_watcher(watch_roots) {
        Ok((w, rx, dropped)) => {
            *watcher = Some(w);
            *receiver = Some((rx, dropped));
            tracing::info!("实时文件监听已更新");
        }
        Err(error) => {
            tracing::warn!(error = %error, "更新监听目录失败");
        }
    }
}

fn spawn_background_scan(
    scanner: Arc<Scanner>,
    roots: Vec<PathBuf>,
    label: &'static str,
    running_flag: Arc<AtomicBool>,
) {
    if running_flag
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        tracing::debug!(label, "已有全量扫描正在后台运行，跳过本次重复触发");
        return;
    }
    struct ResetFlag(Arc<AtomicBool>);
    impl Drop for ResetFlag {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    let flag = Arc::clone(&running_flag);
    let spawn_res = std::thread::Builder::new()
        .name("sentinel-bg-scan".to_string())
        .spawn(move || {
            let _reset = ResetFlag(flag);
            let summary = scanner.scan_roots(&roots, false);
            log_summary(&summary, label);
            scanner.flush_syslog();
        });
    if let Err(error) = spawn_res {
        running_flag.store(false, Ordering::SeqCst);
        tracing::warn!(error = %error, label, "无法启动后台扫描线程");
    }
}

fn log_summary(summary: &crate::model::ScanSummary, label: &str) {
    tracing::info!(
        label,
        files_scanned = summary.files_scanned,
        files_unchanged = summary.files_unchanged,
        findings = summary.findings,
        new_findings = summary.new_findings,
        elapsed = %format_duration(summary.duration),
        "扫描完成"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_sync_interval_backs_off_after_15_seconds() {
        let base = Duration::from_secs(10);
        assert_eq!(startup_sync_interval(Duration::from_secs(0), base), base);
        assert_eq!(startup_sync_interval(Duration::from_secs(14), base), base);
        assert_eq!(
            startup_sync_interval(Duration::from_secs(15), base),
            Duration::from_secs(60)
        );
        assert_eq!(
            startup_sync_interval(Duration::from_secs(120), base),
            Duration::from_secs(60)
        );
        assert_eq!(STARTUP_MAX_WAIT, Duration::from_secs(300));
    }
}
