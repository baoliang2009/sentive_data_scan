use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use globset::{GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use rayon::ThreadPool;
use walkdir::{DirEntry, WalkDir};

use crate::config::{default_exclude_extensions, default_exclude_globs, Config};
use crate::detect::{file_extension, Detector, ExtractOutcome};
use crate::model::{Finding, FindingExample, ScanSummary, Severity};
use crate::rules::RuleSet;
use crate::store::{FileState, Store};
use crate::util::{effective_threads, path_to_key};

/// 校验扫描过滤配置（glob 语法等）是否可用。
pub fn validate_scan_config(config: &Config) -> Result<()> {
    PathFilter::build(config).map(|_| ())
}

/// 规则集与扫描过滤策略的共同指纹。
///
/// 只算规则本身不够：白名单路径（`allow_globs`）、排除目录/扩展名等过滤变化
/// 同样会改变哪些文件应该被扫描；不纳入指纹的话，策略更新不会触发重扫。
fn scanner_fingerprint(config: &Config, rules: &RuleSet) -> String {
    let mut material = String::new();
    material.push_str(&rules.fingerprint());
    material.push_str("|allow_globs:");
    let mut allow_globs = config.scan.allow_globs.clone();
    allow_globs.sort();
    material.push_str(&allow_globs.join(","));
    material.push_str("|exclude_globs:");
    let mut exclude_globs = config.scan.exclude_globs.clone();
    exclude_globs.sort();
    material.push_str(&exclude_globs.join(","));
    material.push_str("|exclude_extensions:");
    let mut exclude_ext = config.scan.exclude_extensions.clone();
    exclude_ext.sort();
    material.push_str(&exclude_ext.join(","));
    material.push_str("|include_extensions:");
    let mut include_ext = config.scan.include_extensions.clone();
    include_ext.sort();
    material.push_str(&include_ext.join(","));
    material.push_str(&format!(
        "|default_excludes:{}|skip_hidden:{}|ignore_temp:{}",
        config.scan.use_default_excludes, config.scan.skip_hidden, config.watch.ignore_temp_files
    ));
    crate::util::sha256_hex_str(&material)
}

/// Shared, lock-free counters used by the local console to render live progress.
#[derive(Debug, Default)]
pub struct ScanProgress {
    files_seen: AtomicU64,
    files_scanned: AtomicU64,
    findings: AtomicU64,
    finished: AtomicBool,
}

impl ScanProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        self.files_seen.store(0, Ordering::Relaxed);
        self.files_scanned.store(0, Ordering::Relaxed);
        self.findings.store(0, Ordering::Relaxed);
        self.finished.store(false, Ordering::Relaxed);
    }

    pub fn files_seen(&self) -> u64 {
        self.files_seen.load(Ordering::Relaxed)
    }

    pub fn files_scanned(&self) -> u64 {
        self.files_scanned.load(Ordering::Relaxed)
    }

    pub fn findings(&self) -> u64 {
        self.findings.load(Ordering::Relaxed)
    }

    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    pub fn mark_finished(&self) {
        self.finished.store(true, Ordering::Relaxed);
    }

    fn bump_seen(&self) {
        self.files_seen.fetch_add(1, Ordering::Relaxed);
    }

    fn bump_scanned(&self, findings: u64) {
        self.files_scanned.fetch_add(1, Ordering::Relaxed);
        if findings > 0 {
            self.findings.fetch_add(findings, Ordering::Relaxed);
        }
    }
}

pub struct Scanner {
    pub config: Arc<Config>,
    pub store: Arc<Store>,
    detector: Detector,
    filter: PathFilter,
    pool: ThreadPool,
    rules_fingerprint: String,
    rules_dirty: AtomicBool,
    large_file_lock: Mutex<()>,
    progress: Option<Arc<ScanProgress>>,
    forwarder: Option<Arc<crate::syslog::Forwarder>>,
    resource_monitor: crate::resource::ResourceMonitor,
}
impl Scanner {
    pub fn new(config: Arc<Config>, store: Arc<Store>, rules: RuleSet) -> Result<Self> {
        let filter = PathFilter::build(&config)?;
        let threads = effective_threads(config.scan.threads);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("sentinel-scan-{index}"))
            .build()
            .context("无法创建扫描线程池")?;
        let rules_fingerprint = scanner_fingerprint(&config, &rules);
        let previous = match store.get_meta("rules_fingerprint") {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(error = %error, "读取规则指纹失败");
                None
            }
        };
        let rules_dirty = previous.as_deref() != Some(rules_fingerprint.as_str());
        if rules_dirty {
            tracing::info!("检测规则已变化，下次扫描将对未变化文件执行全量重扫");
        }
        let detector = Detector::new(rules, &config);
        // 身份需要落库（agent_id 跨重启稳定），失败时退化为临时身份，
        // 不能因为读不到数据库就让外发整体不可用。
        let identity = match crate::identity::Identity::load_or_create(&store, &config) {
            Ok(identity) => identity,
            Err(error) => {
                tracing::warn!(error = %error, "读取终端身份失败，改用临时身份");
                crate::identity::Identity::ephemeral(&config)
            }
        };
        let forwarder = match crate::syslog::Forwarder::spawn_with_config(
            &config,
            identity.clone(),
            Some(Arc::clone(&store)),
        ) {
            Some(forwarder) => {
                tracing::info!(
                    min_severity = config.syslog.min_severity.as_str(),
                    discovery = %config.syslog.discovery,
                    agent_id = %identity.agent_id,
                    username = %identity.username,
                    "syslog 外发已启用"
                );
                Some(forwarder)
            }
            None => None,
        };
        Ok(Self {
            config,
            store,
            detector,
            filter,
            pool,
            rules_fingerprint,
            rules_dirty: AtomicBool::new(rules_dirty),
            large_file_lock: Mutex::new(()),
            progress: None,
            forwarder,
            resource_monitor: crate::resource::ResourceMonitor::new(),
        })
    }

    /// wait until queued syslog messages are flushed (best effort).
    pub fn flush_syslog(&self) {
        if let Some(forwarder) = &self.forwarder {
            forwarder.flush(std::time::Duration::from_secs(3));
            let (sent, failed, dropped) = forwarder.stats();
            if sent > 0 || failed > 0 || dropped > 0 {
                tracing::info!(sent, failed, dropped, "syslog 外发统计");
            }
        }
    }

    /// 上报一次「终端在线」心跳。
    ///
    /// 服务端只在收到含命中的报文时才登记终端，所以「在线」必须由调用方
    /// 主动上报：常驻进程（`sentinel ui` / `daemon`）启动时发一次、之后
    /// 周期性重发，控制台「终端」页才不会把安静但活着的机器当成离线。
    pub fn heartbeat(&self) {
        if let Some(forwarder) = &self.forwarder {
            forwarder.submit_heartbeat();
        }
    }

    /// 补传本地已入库但尚未成功上报给服务端的敏感记录。
    ///
    /// 解决客户端重启自启动、开机网络尚未就绪或服务端短暂离线后，
    /// 因文件未发生修改而被 `unchanged` 跳过扫描、导致历史命中永不上报的问题。
    pub fn replay_unreported(&self) -> usize {
        let Some(forwarder) = &self.forwarder else {
            return 0;
        };
        let min_severity = self.config.syslog.min_severity;
        let Ok(pending) = self.store.unreported_findings_for(500, Some(min_severity)) else {
            return 0;
        };
        if pending.is_empty() {
            return 0;
        }
        let count = pending.len();
        tracing::info!(count, "检测到本地有未上报的敏感文件记录，开始自动补传");
        // 与实时扫描保持一致：同一路径聚合成一个批次，而不是一条命中发一个报文。
        let mut grouped: HashMap<PathBuf, Vec<Finding>> = HashMap::new();
        for finding in pending {
            grouped
                .entry(finding.path.clone())
                .or_default()
                .push(finding);
        }
        for (path, findings) in grouped {
            forwarder.submit(&path, findings);
        }
        count
    }

    /// Attach live progress counters (used by the local web console).
    pub fn set_progress(&mut self, progress: Arc<ScanProgress>) {
        self.progress = Some(progress);
    }

    pub fn rules_changed(&self) -> bool {
        self.rules_dirty.load(Ordering::Relaxed)
    }

    pub fn scan_roots(&self, roots: &[PathBuf], force: bool) -> ScanSummary {
        let started_at = Instant::now();
        let started_ts = chrono::Utc::now().timestamp();
        let stats = ScanStats::default();
        let force = force || self.rules_changed();

        let existing_roots: Vec<PathBuf> = roots
            .iter()
            .filter_map(|root| {
                if !root.exists() {
                    tracing::warn!(path = %root.display(), "扫描目录不存在，已跳过");
                    return None;
                }
                Some(dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()))
            })
            .collect();
        if existing_roots.is_empty() {
            tracing::warn!("没有可扫描的目录，请检查 scan.roots 配置");
            return stats.finish(started_at);
        }

        // 只加载本次扫描范围下的台账：全量台账在百万级文件时会占用上百 MB，
        // 而扫描通常只覆盖配置里的几个根目录。
        let states: Arc<HashMap<String, FileState>> = Arc::new(
            self.store
                .file_states_within(Some(&existing_roots))
                .unwrap_or_else(|error| {
                    tracing::warn!(error = %error, "读取扫描台账失败，将退化为全量扫描");
                    HashMap::new()
                }),
        );

        self.pool.install(|| {
            let iterator = existing_roots.iter().flat_map(|root| self.walk(root));
            iterator.par_bridge().for_each(|entry| {
                self.process_entry(&entry, Some(&states), force, &stats);
                self.resource_monitor.throttle(
                    self.config.scan.max_cpu_percent,
                    self.config.scan.min_free_memory_mb,
                    self.config.scan.throttle_ms,
                );
            });
        });

        let removed = self.prune_missing(&existing_roots, &states);
        if removed > 0 {
            tracing::info!(removed, "清理已删除文件的台账与命中记录");
        }
        // 被白名单/排除规则过滤掉的路径不会再出现在遍历结果里，
        // 也不应继续保留旧命中。只在过滤指纹相对上次扫描发生变化时
        // 做全量清理，避免每次增量扫描都遍历整张台账。
        let fingerprint_changed = self
            .store
            .get_meta("filter_fingerprint")
            .ok()
            .flatten()
            .as_deref()
            != Some(self.rules_fingerprint.as_str());
        if fingerprint_changed && self.covers_configured_roots(roots) {
            let pruned_excluded = self.prune_excluded(&existing_roots, &states);
            if pruned_excluded > 0 {
                tracing::info!(pruned_excluded, "清理已被过滤路径的历史命中记录");
            }
        }

        let summary = stats.finish(started_at);
        if let Err(error) = self.store.record_scan(started_ts, &summary, roots) {
            tracing::warn!(error = %error, "写入扫描记录失败");
        }
        if self.covers_configured_roots(roots) {
            match self
                .store
                .set_meta("rules_fingerprint", &self.rules_fingerprint)
            {
                Ok(()) => {
                    self.rules_dirty.store(false, Ordering::Relaxed);
                    let _ = self
                        .store
                        .set_meta("filter_fingerprint", &self.rules_fingerprint);
                }
                Err(error) => tracing::warn!(error = %error, "写入规则指纹失败"),
            }
        }
        tracing::debug!(
            files_scanned = summary.files_scanned,
            files_unchanged = summary.files_unchanged,
            findings = summary.findings,
            new_findings = summary.new_findings,
            elapsed = ?summary.duration,
            "扫描完成"
        );
        summary
    }

    pub fn scan_paths(&self, paths: &[PathBuf], force: bool) -> ScanSummary {
        let started_at = Instant::now();
        let stats = ScanStats::default();

        self.pool.install(|| {
            paths.par_iter().for_each(|path| {
                if !path.exists() {
                    stats.skipped.fetch_add(1, Ordering::Relaxed);
                    let _ = self.store.remove_file(path);
                    return;
                }
                self.process_path(path, None, force, &stats);
            });
        });

        stats.finish(started_at)
    }

    pub fn is_watched_path(&self, path: &Path) -> bool {
        self.filter.is_watched_path(path)
    }

    pub fn is_internal_path(&self, path: &Path) -> bool {
        self.filter.is_internal(path)
    }

    fn covers_configured_roots(&self, roots: &[PathBuf]) -> bool {
        let configured = self.config.effective_roots();
        if configured.is_empty() {
            return true;
        }
        let scanned: HashSet<PathBuf> = roots
            .iter()
            .map(|path| dunce::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect();
        configured.iter().filter(|path| path.exists()).all(|path| {
            let canonical = dunce::canonicalize(path).unwrap_or_else(|_| path.clone());
            scanned.contains(&canonical)
        })
    }

    fn prune_missing(&self, roots: &[PathBuf], states: &HashMap<String, FileState>) -> usize {
        states
            .keys()
            .filter(|key| {
                !key.contains('\u{FFFD}') && {
                    let path = Path::new(key);
                    roots.iter().any(|root| path.starts_with(root)) && !path.exists()
                }
            })
            .filter_map(|key| self.store.remove_file(Path::new(key)).ok())
            .count()
    }

    /// 清理“文件仍在，但已不再符合当前扫描过滤条件”的台账记录。
    ///
    /// `WalkDir` 用 `filter_entry` 剪枝，被 `allow_globs` / 排除目录排除的路径
    /// 根本不会进入 `process_path`；若不在这里清理，旧命中会永久残留在控制台。
    fn prune_excluded(&self, roots: &[PathBuf], states: &HashMap<String, FileState>) -> usize {
        let mut removed = 0usize;
        for key in states.keys() {
            if key.contains('\u{FFFD}') {
                continue;
            }
            let path = Path::new(key);
            if !roots.iter().any(|root| path.starts_with(root)) {
                continue;
            }
            if !path.exists() {
                continue;
            }
            if self.filter.is_watched_path(path) {
                continue;
            }
            if self.store.remove_file(path).is_ok() {
                removed += 1;
            }
        }
        removed
    }
    fn walk<'a>(&'a self, root: &'a Path) -> impl Iterator<Item = DirEntry> + 'a {
        WalkDir::new(root)
            .follow_links(self.config.scan.follow_symlinks)
            .into_iter()
            .filter_entry(move |entry| self.filter.accept_entry(entry))
            .filter_map(move |entry| match entry {
                Ok(entry) => Some(entry),
                Err(error) => {
                    tracing::debug!(error = %error, "遍历目录时出错，已跳过");
                    None
                }
            })
            .filter(|entry| entry.file_type().is_file())
    }

    fn process_entry(
        &self,
        entry: &DirEntry,
        states: Option<&HashMap<String, FileState>>,
        force: bool,
        stats: &ScanStats,
    ) {
        if !entry.file_type().is_file() {
            return;
        }
        self.process_path(entry.path(), states, force, stats);
    }

    fn process_path(
        &self,
        path: &Path,
        states: Option<&HashMap<String, FileState>>,
        force: bool,
        stats: &ScanStats,
    ) {
        stats.files_seen.fetch_add(1, Ordering::Relaxed);
        if let Some(progress) = &self.progress {
            progress.bump_seen();
        }

        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                tracing::debug!(path = %path.display(), error = %error, "读取文件信息失败");
                stats.failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        if !metadata.is_file() {
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if !self.filter.is_watched_path(path) {
            stats.excluded.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let size = metadata.len();
        if size > self.config.max_file_size_bytes() {
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(path = %path.display(), size, "文件超过大小上限，已跳过");
            return;
        }
        let mtime = mtime_nanos(&metadata);

        if !force {
            let unchanged = if let Some(states) = states {
                states
                    .get(&path_to_key(path))
                    .map(|state| state.size == size && state.mtime == mtime)
                    .unwrap_or(false)
            } else {
                !self.store.needs_scan(path, size, mtime).unwrap_or(true)
            };
            if unchanged {
                stats.unchanged.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }

        // Large files are read and decoded entirely; serialize them so the
        // peak memory stays bounded even with many scan threads.
        // Office 文档也必须串行：解压后体积由文件内容决定，一个小压缩包就能
        // 膨胀到几十 MiB，按“压缩后大小”判断会放过这类内存放大。
        let ext = crate::detect::file_extension(path);
        let heavyweight =
            size > 8 * 1024 * 1024 || ext == "pdf" || crate::detect::is_office_extension(&ext);
        let _large_file_guard = if heavyweight {
            self.large_file_lock.lock().ok()
        } else {
            None
        };
        if heavyweight {
            // 扫描大文件或复杂文档时主动让出一次时间片，降低对低配主机交互卡顿的影响。
            std::thread::yield_now();
        }

        match self.detector.extract_file(path) {
            Ok(ExtractOutcome::Skip(reason)) => {
                stats.skipped.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(path = %path.display(), reason, "跳过文件");
                // 文件内容已变成二进制/无法解析/空文件/超过上限：当前扫描无法
                // 再确认这些命中仍存在，旧记录继续留在台账里只会误导控制台。
                let _ = self.store.remove_file(path);
            }
            Ok(ExtractOutcome::Content(content)) => {
                tracing::debug!(
                    path = %path.display(),
                    kind = content.kind,
                    chars = content.text.chars().count(),
                    "开始检测文件内容"
                );
                let raw_findings = self.detector.detect(&content.text, path);
                // 入库与上报保留全部命中（每条规则、每个值都要能查得到），
                // 只按「每规则/每文件」限流防爆；通知文案另行收敛。
                let findings: Vec<Finding> = crate::model::limit_findings_per_file(raw_findings);
                let db_findings: std::borrow::Cow<'_, [Finding]> =
                    if !self.config.storage.store_raw_match
                        && findings.iter().any(|f| f.raw.is_some())
                    {
                        std::borrow::Cow::Owned(
                            findings
                                .iter()
                                .map(|f| {
                                    let mut cloned = f.clone();
                                    cloned.raw = None;
                                    cloned
                                })
                                .collect(),
                        )
                    } else {
                        std::borrow::Cow::Borrowed(&findings)
                    };
                match self
                    .store
                    .save_file(path, size, mtime, &content.content_hash, &db_findings)
                {
                    Ok(outcome) => {
                        stats.scanned.fetch_add(1, Ordering::Relaxed);
                        stats
                            .findings
                            .fetch_add(outcome.findings, Ordering::Relaxed);
                        if let Some(progress) = &self.progress {
                            progress.bump_scanned(outcome.findings);
                        }
                        stats
                            .new_findings
                            .fetch_add(outcome.new_findings, Ordering::Relaxed);
                        stats
                            .unacknowledged
                            .fetch_add(outcome.unacknowledged, Ordering::Relaxed);
                        for (severity, count) in &outcome.new_by_severity {
                            stats.new_severity[*severity as usize]
                                .fetch_add(*count, Ordering::Relaxed);
                        }
                        for (severity, count) in severity_counts(&findings) {
                            stats.severity[severity as usize].fetch_add(count, Ordering::Relaxed);
                        }
                        stats.add_examples(&findings, &outcome.new_hashes);
                        // 仅外发尚未成功上报过的命中：既避免客户端重启/重扫时重复上报，
                        // 也允许因网络失败未成功送达的记录在下次扫描时自动补报。
                        if let Some(forwarder) = &self.forwarder {
                            if !findings.is_empty() {
                                let reported =
                                    self.store.reported_keys_for_path(path).unwrap_or_default();
                                // 只有达到外发阈值（min_severity）的命中才参与上报；
                                // 否则低级别命中永远留在“未上报”状态，挤占补传窗口。
                                let fresh: Vec<Finding> = findings
                                    .iter()
                                    .filter(|finding| {
                                        finding.severity >= self.config.syslog.min_severity
                                    })
                                    .filter(|finding| {
                                        !reported.contains(&(
                                            finding.rule_id.clone(),
                                            finding.match_hash.clone(),
                                        ))
                                    })
                                    .cloned()
                                    .collect();
                                if !fresh.is_empty() {
                                    forwarder.submit(path, fresh);
                                }
                            }
                        }
                        let done = stats.scanned.load(Ordering::Relaxed);
                        if done % 2000 == 0 {
                            tracing::info!(files_scanned = done, "扫描进行中…");
                        }
                    }
                    Err(error) => {
                        stats.failed.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(path = %path.display(), error = %error, "保存扫描结果失败");
                    }
                }
            }
            Err(error) => {
                stats.failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(path = %path.display(), error = %error, "扫描文件失败");
            }
        }
    }
}

fn mtime_nanos(metadata: &std::fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos() as i64)
                .unwrap_or(0)
        })
}

fn severity_counts(findings: &[Finding]) -> Vec<(Severity, u64)> {
    let mut counts = [0u64; 5];
    for finding in findings {
        counts[finding.severity as usize] += 1;
    }
    [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
    .into_iter()
    .enumerate()
    .filter(|(index, _)| counts[*index] > 0)
    .map(|(index, severity)| (severity, counts[index]))
    .collect()
}

#[derive(Default)]
struct ScanStats {
    files_seen: AtomicU64,
    scanned: AtomicU64,
    unchanged: AtomicU64,
    excluded: AtomicU64,
    skipped: AtomicU64,
    failed: AtomicU64,
    findings: AtomicU64,
    new_findings: AtomicU64,
    unacknowledged: AtomicU64,
    severity: [AtomicU64; 5],
    new_severity: [AtomicU64; 5],
    examples: Mutex<Vec<FindingExample>>,
}

impl ScanStats {
    fn add_examples(&self, findings: &[Finding], new_hashes: &HashSet<String>) {
        if findings.is_empty() {
            return;
        }
        let Ok(mut examples) = self.examples.lock() else {
            return;
        };
        let mut selected: Vec<&Finding> = if new_hashes.is_empty() {
            findings.iter().collect()
        } else {
            findings
                .iter()
                .filter(|finding| new_hashes.contains(&finding.match_hash))
                .collect()
        };
        selected.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        for finding in selected {
            if examples.len() >= 8 {
                break;
            }
            if examples.iter().any(|existing| {
                existing.path == finding.path.to_string_lossy().as_ref()
                    && existing.rule_name == finding.rule_name
            }) {
                continue;
            }
            examples.push(FindingExample {
                path: finding.path.to_string_lossy().into_owned(),
                rule_name: finding.rule_name.clone(),
                severity: finding.severity,
                masked: finding.masked.clone(),
                line: finding.line,
            });
        }
    }

    fn finish(&self, started: Instant) -> ScanSummary {
        let severities = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let mut by_severity = std::collections::BTreeMap::new();
        let mut new_by_severity = std::collections::BTreeMap::new();
        for (index, severity) in severities.iter().enumerate() {
            let count = self.severity[index].load(Ordering::Relaxed);
            if count > 0 {
                by_severity.insert(*severity, count);
            }
            let new_count = self.new_severity[index].load(Ordering::Relaxed);
            if new_count > 0 {
                new_by_severity.insert(*severity, new_count);
            }
        }
        let mut examples = self
            .examples
            .lock()
            .map(|examples| examples.clone())
            .unwrap_or_default();
        examples.sort_by_key(|example| std::cmp::Reverse(example.severity));
        examples.truncate(5);

        ScanSummary {
            files_seen: self.files_seen.load(Ordering::Relaxed),
            files_scanned: self.scanned.load(Ordering::Relaxed),
            files_unchanged: self.unchanged.load(Ordering::Relaxed),
            files_excluded: self.excluded.load(Ordering::Relaxed),
            files_skipped: self.skipped.load(Ordering::Relaxed),
            files_failed: self.failed.load(Ordering::Relaxed),
            findings: self.findings.load(Ordering::Relaxed),
            new_findings: self.new_findings.load(Ordering::Relaxed),
            unacknowledged: self.unacknowledged.load(Ordering::Relaxed),
            by_severity,
            new_by_severity,
            examples,
            duration: started.elapsed(),
        }
    }
}

struct PathFilter {
    allow: GlobSet,
    exclude: GlobSet,
    exclude_names: HashSet<String>,
    include_ext: Option<HashSet<String>>,
    exclude_ext: HashSet<String>,
    internal: Vec<PathBuf>,
    skip_hidden: bool,
    ignore_temp: bool,
}

impl PathFilter {
    fn build(config: &Config) -> Result<Self> {
        let mut patterns = if config.scan.use_default_excludes {
            default_exclude_globs()
        } else {
            Vec::new()
        };
        patterns.extend(config.scan.exclude_globs.iter().cloned());
        let exclude = build_globset(&patterns)?;
        let allow = build_globset(&config.scan.allow_globs)?;

        let exclude_names: HashSet<String> = if config.scan.use_default_excludes {
            [
                "node_modules",
                ".git",
                ".svn",
                "__pycache__",
                "target",
                ".cache",
                ".npm",
                ".gradle",
                ".venv",
                "venv",
                "$RECYCLE.BIN",
                "System Volume Information",
                ".Trash",
                ".Trashes",
                "lost+found",
            ]
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect()
        } else {
            HashSet::new()
        };

        let include_ext = if config.scan.include_extensions.is_empty() {
            None
        } else {
            Some(
                config
                    .scan
                    .include_extensions
                    .iter()
                    .map(|extension| extension.trim_start_matches('.').to_ascii_lowercase())
                    .collect(),
            )
        };

        let mut exclude_ext: HashSet<String> = if config.scan.use_default_excludes {
            default_exclude_extensions().into_iter().collect()
        } else {
            HashSet::new()
        };
        exclude_ext.extend(
            config
                .scan
                .exclude_extensions
                .iter()
                .map(|extension| extension.trim_start_matches('.').to_ascii_lowercase()),
        );

        let mut internal = vec![
            config.data_dir(),
            config.reports_dir(),
            config.logs_dir(),
            crate::config::config_dir(),
        ];
        let db_path = config.database_path();
        for suffix in ["-wal", "-shm"] {
            let mut companion = db_path.as_os_str().to_os_string();
            companion.push(suffix);
            internal.push(PathBuf::from(companion));
        }
        internal.push(db_path);
        let internal: Vec<PathBuf> = internal
            .into_iter()
            .map(|path| dunce::canonicalize(&path).unwrap_or(path))
            .collect();

        Ok(Self {
            allow,
            exclude,
            exclude_names,
            include_ext,
            exclude_ext,
            internal,
            skip_hidden: config.scan.skip_hidden,
            ignore_temp: config.watch.ignore_temp_files,
        })
    }

    fn is_internal(&self, path: &Path) -> bool {
        self.internal.iter().any(|prefix| path.starts_with(prefix))
    }

    fn is_watched_path(&self, path: &Path) -> bool {
        if self.is_internal(path) {
            return false;
        }
        if self.ignore_temp && crate::util::is_temp_file(path) {
            return false;
        }
        if self.skip_hidden {
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                if name.starts_with('.') {
                    return false;
                }
            }
        }
        let match_path = normalized(path);
        if self.allow.is_match(&match_path) {
            return false;
        }
        if self.exclude.is_match(&match_path) {
            return false;
        }
        let extension = file_extension(path);
        if !extension.is_empty() && self.exclude_ext.contains(&extension) {
            return false;
        }
        if let Some(include_ext) = &self.include_ext {
            if !include_ext.contains(&extension) {
                return false;
            }
        }
        true
    }

    fn accept_entry(&self, entry: &DirEntry) -> bool {
        if entry.depth() == 0 {
            return true;
        }
        let path = entry.path();
        if self.is_internal(path) {
            return false;
        }
        if entry.file_type().is_dir() {
            if self.skip_hidden {
                if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                    if name.starts_with('.') {
                        return false;
                    }
                }
            }
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                if self.exclude_names.contains(&name.to_ascii_lowercase()) {
                    return false;
                }
            }
            !self.exclude.is_match(normalized(path))
        } else {
            true
        }
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            continue;
        }
        let glob = globset::GlobBuilder::new(pattern)
            .case_insensitive(cfg!(windows))
            .build()
            .with_context(|| format!("无效的 glob 规则: {pattern}"))?;
        builder.add(glob);
    }
    builder.build().context("编译 glob 规则失败")
}

fn normalized(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;
    use std::io::Write;

    fn base_config(db_path: PathBuf) -> Config {
        let mut cfg = Config::default();
        cfg.scan.threads = 1;
        cfg.scan.full_scan_interval_hours = 0;
        cfg.scan.use_default_excludes = false;
        cfg.scan.exclude_globs.clear();
        cfg.scan.exclude_extensions.clear();
        cfg.storage.database = db_path;
        cfg.notify.enabled = false;
        cfg.syslog.enabled = false;
        cfg
    }

    #[test]
    fn scan_size_and_extension_and_glob_limits_take_effect() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("docs");
        std::fs::create_dir_all(root.join("ignored_dir"))?;

        // 1. 刚好 <= 1 MiB 应扫描；超过 1 MiB (+1B) 应被大小上限跳过
        let secret = "身份证：11010519491231002X\n".as_bytes();
        let exact_1mb = root.join("exact_1mb.txt");
        {
            let mut f = std::fs::File::create(&exact_1mb)?;
            f.write_all(secret)?;
            f.write_all(&vec![b' '; 1024 * 1024 - secret.len()])?;
        }
        let over_1mb = root.join("over_1mb.txt");
        {
            let mut f = std::fs::File::create(&over_1mb)?;
            f.write_all(secret)?;
            f.write_all(&vec![b' '; 1024 * 1024 - secret.len() + 1])?;
        }

        // 2. 扩展名与 glob 与隐藏文件限制
        std::fs::write(root.join("excluded.LOG"), secret)?;
        std::fs::write(root.join("ignored_dir/inside.txt"), secret)?;
        std::fs::write(root.join(".hidden.txt"), secret)?;

        let mut cfg = base_config(dir.path().join("s1.db"));
        cfg.scan.max_file_size_mb = 1;
        cfg.scan.exclude_extensions = vec![".log".to_string()];
        cfg.scan.exclude_globs = vec!["**/ignored_dir/**".to_string()];
        cfg.scan.skip_hidden = true;

        let store = Arc::new(Store::open(&cfg.database_path())?);
        let rules = RuleSet::build(&cfg.rules)?;
        let scanner = Scanner::new(Arc::new(cfg), Arc::clone(&store), rules)?;
        let summary = scanner.scan_roots(std::slice::from_ref(&root), false);

        assert_eq!(summary.files_scanned, 1, "仅 exact_1mb.txt 应进入扫描");
        assert_eq!(summary.findings, 1);
        assert_eq!(summary.files_skipped, 1, "over_1mb.txt 应因大小超限被跳过");
        assert_eq!(
            summary.files_excluded, 3,
            "excluded.LOG、.hidden.txt、ignored_dir/inside.txt 应被排除"
        );

        let findings = store.recent_findings(None, 20, true)?;
        assert_eq!(findings.len(), 1);
        assert!(findings[0].path.ends_with("exact_1mb.txt"));

        // 3. 验证 include_extensions 白名单与 office_documents = false
        let mut cfg2 = base_config(dir.path().join("s2.db"));
        cfg2.scan.include_extensions = vec!["md".to_string(), "docx".to_string()];
        cfg2.scan.office_documents = false;

        std::fs::write(root.join("keep.md"), secret)?;
        std::fs::write(root.join("skip.txt"), secret)?;
        std::fs::write(root.join("skip_no_ext"), secret)?;
        std::fs::write(root.join("skip.docx"), b"PK\x03\x04dummy")?;

        let store2 = Arc::new(Store::open(&cfg2.database_path())?);
        let rules2 = RuleSet::build(&cfg2.rules)?;
        let scanner2 = Scanner::new(Arc::new(cfg2), Arc::clone(&store2), rules2)?;
        let summary2 = scanner2.scan_roots(std::slice::from_ref(&root), false);

        assert_eq!(summary2.findings, 1, "仅 keep.md 应命中");
        let findings2 = store2.recent_findings(None, 20, true)?;
        assert_eq!(findings2.len(), 1);
        assert!(findings2[0].path.ends_with("keep.md"));
        Ok(())
    }
}
