//! 服务端 Syslog 异步转发器：将新入库的敏感告警转发至上游 SIEM / 第三方 Syslog 服务端。
//!
//! 支持 UDP 与 TCP（长连接复用 + 断线重连），并支持通过控制台网页修改配置后立即热更新。

use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};

use anyhow::{bail, Result};
use chrono::Utc;
use serde_json::json;

use crate::config::SyslogConfig;
use crate::identity::Identity;
use crate::model::Severity;
use crate::server::config::SyslogForwardConfig;
use crate::server::store::{IncomingBatch, IncomingFinding};
use crate::syslog::SyslogSender;

const QUEUE_CAPACITY: usize = 4096;

struct RuntimeState {
    config: SyslogForwardConfig,
    sender: Option<Arc<SyslogSender>>,
}

enum Job {
    Forward { batch: Box<IncomingBatch> },
}

pub struct ServerSyslogForwarder {
    tx: SyncSender<Job>,
    state: Arc<RwLock<RuntimeState>>,
}

impl ServerSyslogForwarder {
    /// 始终创建转发器实例（即使初始 `enabled = false`），以便控制台网页修改配置后直接热生效。
    pub fn spawn(config: &SyslogForwardConfig) -> Arc<Self> {
        let initial_sender = build_sender(config);
        let state = Arc::new(RwLock::new(RuntimeState {
            config: config.clone(),
            sender: initial_sender,
        }));
        let (tx, rx) = mpsc::sync_channel::<Job>(QUEUE_CAPACITY);
        let worker_state = Arc::clone(&state);

        let _ = std::thread::Builder::new()
            .name("sentinel-srv-syslog".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    match job {
                        Job::Forward { batch } => forward_batch(&worker_state, &batch),
                    }
                }
            });

        Arc::new(Self { tx, state })
    }

    /// 读取当前生效配置（供 `/api/config` 展示）。
    pub fn current_config(&self) -> SyslogForwardConfig {
        self.state
            .read()
            .map(|g| g.config.clone())
            .unwrap_or_default()
    }

    /// 热更新服务端 Syslog 转发配置（无需重启服务端）。
    pub fn update_config(&self, next: SyslogForwardConfig) -> Result<()> {
        next.validate()?;
        let sender = build_sender(&next);
        let mut guard = self
            .state
            .write()
            .map_err(|_| anyhow::anyhow!("Syslog 转发配置锁已中毒"))?;
        guard.config = next;
        guard.sender = sender;
        Ok(())
    }

    /// 异步投递一批新入库告警到 Syslog 转发队列。
    pub fn notify_batch(&self, batch: &IncomingBatch) {
        let enabled = self
            .state
            .read()
            .map(|g| g.config.enabled && !g.config.server.trim().is_empty())
            .unwrap_or(false);
        if !enabled || batch.findings.is_empty() {
            return;
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(Job::Forward {
            batch: Box::new(batch.clone()),
        }) {
            tracing::debug!("服务端 Syslog 外发队列已满，已丢弃一批告警");
        }
    }

    /// 同步发送一条测试报文，用于控制台「测试 Syslog 转发」按钮。
    pub fn send_test(&self) -> Result<()> {
        let (app_name, sender) = {
            let guard = self
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("Syslog 转发配置锁已中毒"))?;
            if !guard.config.enabled || guard.config.server.trim().is_empty() {
                bail!("Syslog 外发未启用或目标地址为空，请先保存启用配置");
            }
            let Some(sender) = guard.sender.as_ref().map(Arc::clone) else {
                bail!("Syslog 发送器初始化失败，请检查目标地址与协议配置");
            };
            (guard.config.app_name.clone(), sender)
        };
        let payload = json!({
            "event": "test",
            "app": app_name,
            "hostname": crate::mdns::local_hostname(),
            "time": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "message": "DataSentinel 服务端 Syslog 转发连通性测试",
        });
        sender.send_event_json(Severity::Medium, "test", &payload.to_string())
    }
}

fn build_sender(cfg: &SyslogForwardConfig) -> Option<Arc<SyslogSender>> {
    if !cfg.enabled || cfg.server.trim().is_empty() {
        return None;
    }
    let syslog_cfg = SyslogConfig {
        enabled: true,
        protocol: cfg.protocol.trim().to_ascii_lowercase(),
        server: cfg.server.trim().to_string(),
        facility: cfg.facility.clone(),
        min_severity: cfg.min_severity,
        hostname: crate::mdns::local_hostname(),
        app_name: cfg.app_name.clone(),
        include_snippet: cfg.include_snippet,
        send_raw: false,
        timeout_ms: cfg.timeout_ms.max(200),
        discovery: "static".to_string(),
        ..SyslogConfig::default()
    };
    let identity = Identity {
        agent_id: "sentinel-server".to_string(),
        hostname: crate::mdns::local_hostname(),
        username: String::new(),
        platform: crate::identity::platform_name(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        mac_addr: String::new(),
    };
    SyslogSender::from_config_with_identity(&syslog_cfg, identity).map(Arc::new)
}

fn forward_batch(state: &Arc<RwLock<RuntimeState>>, batch: &IncomingBatch) {
    let (sender, min_sev, include_snippet, target, protocol) = {
        let guard = match state.read() {
            Ok(g) => g,
            Err(_) => return,
        };
        if !guard.config.enabled {
            return;
        }
        let Some(sender) = guard.sender.as_ref().map(Arc::clone) else {
            return;
        };
        (
            sender,
            guard.config.min_severity,
            guard.config.include_snippet,
            guard.config.server.clone(),
            guard.config.protocol.clone(),
        )
    };

    for finding in &batch.findings {
        let sev: Severity = finding.severity.trim().parse().unwrap_or(Severity::Medium);
        if sev < min_sev {
            continue;
        }
        let body = format_finding_json(batch, finding, sev, include_snippet);
        if let Err(error) = sender.send_event_json(sev, &finding.rule_id, &body) {
            tracing::warn!(
                target = %target,
                protocol = %protocol,
                error = %error,
                "服务端 Syslog 转发告警失败"
            );
            break;
        }
    }
}

fn format_finding_json(
    batch: &IncomingBatch,
    finding: &IncomingFinding,
    severity: Severity,
    include_snippet: bool,
) -> String {
    let mut payload = json!({
        "event": "finding",
        "agent_id": batch.agent_id,
        "hostname": batch.hostname,
        "username": batch.username,
        "platform": batch.platform,
        "version": batch.version,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "category": finding.category,
        "severity": severity.as_str(),
        "file_name": finding.file_name,
        "path": finding.path,
        "line": finding.line,
        "column": finding.column,
        "masked": finding.masked,
        "value": if finding.matched.is_empty() { &finding.masked } else { &finding.matched },
        "match_hash": finding.match_hash,
        "time": finding.time,
    });
    if include_snippet {
        payload["snippet"] = json!(finding.snippet);
    }
    payload.to_string()
}
