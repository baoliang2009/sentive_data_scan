//! 客户端策略同步：从服务端拉取统一规则、扫描目录、定时策略与白名单，并回传已应用版本。
//!
//! 仅使用标准库 `TcpStream` + `rustls`，保持客户端单文件零重依赖。

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::config::{AgentPolicy, Config, RulesConfig};
use crate::identity::Identity;
use crate::store::Store;

const META_SYNCED_BUNDLE: &str = "synced_bundle";
const META_ENROLLED_TOKEN: &str = "enrolled_agent_token";
const META_AGENT_ID: &str = "agent_id";

/// 服务端下发给客户端的完整策略文档。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncedBundle {
    pub revision: i64,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub policy: AgentPolicy,
}

/// 从本地台账读取上次同步的服务端策略（供离线重启兜底）。
pub fn load_cached(store: &Store) -> Option<SyncedBundle> {
    let raw = store.get_meta(META_SYNCED_BUNDLE).ok()??;
    serde_json::from_str(&raw).ok()
}

/// 将最新同步到的服务端策略缓存到本地台账。
pub fn save_cached(store: &Store, bundle: &SyncedBundle) -> Result<()> {
    let json = serde_json::to_string(bundle).context("序列化服务端策略失败")?;
    store.set_meta(META_SYNCED_BUNDLE, &json)
}

/// 将服务端策略合并到运行时配置副本中（不改写本地配置文件）。
pub fn apply_bundle(base: &Config, bundle: &SyncedBundle) -> Config {
    let mut merged = base.clone();
    // 规则：合并服务端下发的 disabled、min_severity、custom 与 allow_values。
    for id in &bundle.rules.disabled {
        if !merged.rules.disabled.iter().any(|item| item == id) {
            merged.rules.disabled.push(id.clone());
        }
    }
    if bundle.revision > 0 {
        merged.rules.min_severity = bundle.rules.min_severity;
    }
    for rule in &bundle.rules.custom {
        if let Some(pos) = merged.rules.custom.iter().position(|r| r.id == rule.id) {
            merged.rules.custom[pos] = rule.clone();
        } else {
            merged.rules.custom.push(rule.clone());
        }
    }
    for val in &bundle.rules.allow_values {
        let trimmed = val.trim();
        if !trimmed.is_empty() && !merged.rules.allow_values.iter().any(|v| v == trimmed) {
            merged.rules.allow_values.push(trimmed.to_string());
        }
    }
    merged.apply_agent_policy(&bundle.policy)
}

/// 解析服务端控制台基址（优先 `server.url`，为空且启用 mDNS 时尝试自动发现）。
pub fn resolve_server_url(config: &Config) -> Option<String> {
    if !config.server.enabled {
        return None;
    }
    let trimmed = config.server.url.trim().trim_end_matches('/');
    if !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    if config.syslog.uses_mdns() {
        let timeout = Duration::from_millis(config.syslog.mdns_timeout_ms.clamp(500, 30_000));
        if let Some(found) =
            crate::mdns::global_resolver(&config.syslog.mdns_service, timeout).resolve()
        {
            if let Some(console) = found.console {
                return Some(console.trim_end_matches('/').to_string());
            }
        }
    }
    None
}

/// 读取本地台账保存的自动绑定 Agent Token。
pub fn enrolled_token(store: &Store) -> Option<String> {
    store
        .get_meta(META_ENROLLED_TOKEN)
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 清除本地缓存的自动绑定 Agent Token（例如令牌失效时触发重新申请）。
pub fn clear_enrolled_token(store: &Store) {
    let _ = store.set_meta(META_ENROLLED_TOKEN, "");
}

/// 若客户端处于免配自动绑定模式（配置文件未手填 Token）且服务端返回 401，
/// 自动清除本地失效 Token 以便下一轮重新申请上线，返回是否触发了清除。
pub fn handle_auth_error(base_config: &Config, store: &Store, error: &anyhow::Error) -> bool {
    if !base_config.server.agent_token.trim().is_empty() || enrolled_token(store).is_none() {
        return false;
    }
    let msg = format!("{error:#}");
    if msg.contains("（401）") || msg.contains("401") {
        clear_enrolled_token(store);
        tracing::warn!(error = %msg, "已自动清除失效的绑定凭据，将在下个周期重新申请上线");
        return true;
    }
    false
}

/// 返回填充了有效 `agent_token` 的运行时配置副本（优先配置文件，其次本地已绑定凭据）。
pub fn effective_config(config: &Config, store: &Store) -> Config {
    if !config.server.agent_token.trim().is_empty() {
        return config.clone();
    }
    let mut next = config.clone();
    if let Some(token) = enrolled_token(store) {
        next.server.agent_token = token;
    }
    next
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollState {
    /// 已有手动配置或已缓存绑定 Token，无需申请。
    Ready,
    /// 本次申请刚刚获得服务端绑定通过并已落库。
    Approved,
    /// 已在服务端登记为待绑定，等待管理员在控制台点击确认。
    Pending,
    /// 已被服务端拒绝绑定。
    Rejected,
}

/// 当未配置 `agent_token` 时，自动向服务端发起上线绑定申请或轮询绑定结果。
pub fn ensure_enrolled(
    config: &Config,
    store: &Store,
    identity: &mut Identity,
) -> Result<Option<EnrollState>> {
    if !config.server.enabled {
        return Ok(None);
    }
    if !config.server.agent_token.trim().is_empty() || enrolled_token(store).is_some() {
        return Ok(Some(EnrollState::Ready));
    }
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(None);
    };
    let payload = serde_json::json!({
        "agent_id": identity.agent_id,
        "hostname": identity.hostname,
        "username": identity.username,
        "platform": identity.platform,
        "version": identity.version,
        "mac_addr": identity.mac_addr,
    });
    let body = serde_json::to_vec(&payload).context("序列化上线申请失败")?;
    let (status, resp) = http_request(
        "POST",
        &base_url,
        "/api/agent/enroll",
        "",
        Some(&body),
        config.server.insecure_tls,
    )?;
    if !(200..300).contains(&status) {
        let msg = String::from_utf8_lossy(&resp);
        bail!("上线申请失败（HTTP {status}）：{msg}");
    }
    let doc: serde_json::Value = serde_json::from_slice(&resp).context("解析上线申请响应失败")?;
    match doc.get("status").and_then(|v| v.as_str()).unwrap_or("") {
        "approved" => {
            let token = doc
                .get("agent_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("服务端已审批通过但未返回 agent_token")?;
            store.set_meta(META_ENROLLED_TOKEN, token)?;
            if let Some(canonical_id) = doc
                .get("agent_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if canonical_id != identity.agent_id {
                    store.set_meta(META_AGENT_ID, canonical_id)?;
                    identity.agent_id = canonical_id.to_string();
                }
            }
            Ok(Some(EnrollState::Approved))
        }
        "rejected" => Ok(Some(EnrollState::Rejected)),
        _ => Ok(Some(EnrollState::Pending)),
    }
}

/// 若配置了服务端地址则拉取最新策略；未配置地址时返回 `Ok(None)`。
pub fn fetch_policy(config: &Config) -> Result<Option<SyncedBundle>> {
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(None);
    };
    let token = config.server.agent_token.trim();
    let result = http_request(
        "GET",
        &base_url,
        "/api/agent/rules",
        token,
        None,
        config.server.insecure_tls,
    );
    let (status, body) = match result {
        Ok(res) => res,
        Err(error) => {
            if config.server.url.trim().is_empty() && config.syslog.uses_mdns() {
                let timeout =
                    Duration::from_millis(config.syslog.mdns_timeout_ms.clamp(500, 30_000));
                crate::mdns::global_resolver(&config.syslog.mdns_service, timeout).invalidate();
            }
            return Err(error);
        }
    };
    if status == 401 {
        bail!("拉取服务端策略鉴权失败（401），请检查 [server] agent_token");
    }
    if !(200..300).contains(&status) {
        bail!("拉取服务端策略失败：HTTP {status}");
    }
    let bundle: SyncedBundle = serde_json::from_slice(&body).context("解析服务端策略 JSON 失败")?;
    Ok(Some(bundle))
}

/// 服务端下发的远端指令。
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteCommand {
    pub id: i64,
    pub action: String,
    pub target_path: String,
    #[serde(default)]
    pub payload: String,
}

#[derive(Debug, Deserialize)]
struct CommandsResp {
    #[serde(default)]
    items: Vec<RemoteCommand>,
}

/// 从服务端拉取待执行的远程指令。
pub fn fetch_commands(config: &Config, identity: &Identity) -> Result<Vec<RemoteCommand>> {
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(Vec::new());
    };
    let token = config.server.agent_token.trim();
    let path = format!(
        "/api/agent/commands?agent_id={}",
        percent_encode(&identity.agent_id)
    );
    let (status, body) = http_request(
        "GET",
        &base_url,
        &path,
        token,
        None,
        config.server.insecure_tls,
    )?;
    if status == 401 {
        bail!("拉取远程指令鉴权失败（401），请检查 [server] agent_token");
    }
    if !(200..300).contains(&status) {
        bail!("拉取远程指令失败：HTTP {status}");
    }
    let resp: CommandsResp = serde_json::from_slice(&body).context("解析远程指令 JSON 失败")?;
    Ok(resp.items)
}

#[derive(Debug, Deserialize)]
struct AgentStateResp {
    #[serde(default)]
    items: Vec<crate::server::store::AgentReportedItem>,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    next_offset: Option<usize>,
}

/// 从服务端拉取该终端已上报的文件状态并写入本地 `reported_events` 表。
///
/// 用于操作系统自动还原（清空本地数据库）重启后，避免客户端重新上传历史已上报的敏感文件。
/// 未配置服务端地址时返回 `Ok(None)`。
pub fn sync_state_from_server(
    config: &Config,
    store: &Store,
    identity: &Identity,
) -> Result<Option<usize>> {
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(None);
    };
    let token = config.server.agent_token.trim();
    let mut total_inserted = 0usize;
    let mut offset = 0usize;
    // 服务端按分页返回（默认每页 1000 条）；这里循环拉取直到 has_more=false，
    // 避免命中多的历史终端一次响应超过 8 MiB 客户端上限导致同步失败。
    loop {
        let path = format!(
            "/api/agent/state?agent_id={}&limit=1000&offset={offset}",
            percent_encode(&identity.agent_id)
        );
        let (status, body) = http_request(
            "GET",
            &base_url,
            &path,
            token,
            None,
            config.server.insecure_tls,
        )?;
        if status == 401 {
            bail!("同步服务端终端状态鉴权失败（401），请检查 [server] agent_token");
        }
        if !(200..300).contains(&status) {
            bail!("同步服务端终端状态失败：HTTP {status}");
        }
        let resp: AgentStateResp =
            serde_json::from_slice(&body).context("解析终端状态 JSON 失败")?;
        let batch: Vec<(String, String, String)> = resp
            .items
            .into_iter()
            .map(|item| (item.path, item.rule_id, item.match_hash))
            .collect();
        total_inserted += store.mark_reported_batch(&batch, &base_url)?;
        if !resp.has_more {
            break;
        }
        let next = resp.next_offset.unwrap_or(offset + 1000);
        if next <= offset {
            break;
        }
        offset = next;
        // 防御异常服务端无限翻页。
        if offset > 1_000_000 {
            break;
        }
    }
    Ok(Some(total_inserted))
}

/// 回传远程指令执行结果。
pub fn ack_command(
    config: &Config,
    identity: &Identity,
    command_id: i64,
    status_str: &str,
    message: &str,
) -> Result<()> {
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(());
    };
    let token = config.server.agent_token.trim();
    if token.is_empty() {
        return Ok(());
    }
    let payload = serde_json::json!({
        "agent_id": identity.agent_id,
        "command_id": command_id,
        "status": status_str,
        "message": message,
    });
    let body = serde_json::to_vec(&payload)?;
    let (status, _) = http_request(
        "POST",
        &base_url,
        "/api/agent/commands/ack",
        token,
        Some(&body),
        config.server.insecure_tls,
    )?;
    if !(200..300).contains(&status) {
        bail!("回传指令状态失败：HTTP {status}");
    }
    Ok(())
}

/// 通过服务端 HTTPS/HTTP 接口可靠上报敏感事件或心跳。
///
/// 返回 `Ok(Some(url))` 表示服务端已确认持久化；返回 `Ok(None)` 表示当前未配置
/// 服务端 HTTP 同步通道（调用方应走 Syslog UDP/TCP）；返回 `Err` 表示传输失败。
pub fn report_events_http(
    config: &Config,
    batch: &crate::server::store::IncomingBatch,
) -> Result<Option<String>> {
    if !config.server.enabled {
        return Ok(None);
    }
    let token = config.server.agent_token.trim();
    if token.is_empty() {
        return Ok(None);
    }
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(None);
    };
    let body = serde_json::to_vec(batch).context("序列化上报载荷失败")?;
    let (status, _) = http_request(
        "POST",
        &base_url,
        "/api/agent/events",
        token,
        Some(&body),
        config.server.insecure_tls,
    )?;
    if status == 401 {
        bail!("HTTP 上报鉴权失败（401），请检查 [server] agent_token");
    }
    if !(200..300).contains(&status) {
        bail!("HTTP 上报失败：HTTP {status}");
    }
    Ok(Some(base_url))
}

/// 远程控制指令执行后的进程控制信号。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteControlSignal {
    Continue,
    Stop,
    Uninstall,
}

/// 拉取并安全执行服务端下发的远程指令（删除敏感文件 / 停止 / 卸载）。
pub fn process_remote_commands(
    base_config: &Config,
    active_config: &Config,
    store: &Store,
) -> RemoteControlSignal {
    let Ok(identity) = Identity::load_or_create(store, active_config) else {
        return RemoteControlSignal::Continue;
    };
    flush_pending_acks(base_config, store, &identity);
    let commands = match fetch_commands(base_config, &identity) {
        Ok(items) => items,
        Err(error) => {
            tracing::warn!(error = %error, "拉取服务端远程指令失败");
            return RemoteControlSignal::Continue;
        }
    };
    let mut signal = RemoteControlSignal::Continue;
    for cmd in commands {
        match cmd.action.as_str() {
            "delete_file" => match safe_delete_file(active_config, store, &cmd.target_path) {
                Ok(msg) => {
                    tracing::info!(path = %cmd.target_path, "已根据服务端指令删除敏感文件");
                    ack_or_queue(base_config, store, &identity, cmd.id, "done", &msg);
                }
                Err(error) => {
                    tracing::warn!(path = %cmd.target_path, error = %error, "执行服务端删除文件指令失败");
                    ack_or_queue(
                        base_config,
                        store,
                        &identity,
                        cmd.id,
                        "failed",
                        &format!("{error:#}"),
                    );
                }
            },
            "encrypt_file" => {
                match safe_encrypt_file(active_config, store, &cmd.target_path, &cmd.payload) {
                    Ok(msg) => {
                        tracing::info!(path = %cmd.target_path, "已根据服务端指令加密敏感文件");
                        ack_or_queue(base_config, store, &identity, cmd.id, "done", &msg);
                    }
                    Err(error) => {
                        tracing::warn!(path = %cmd.target_path, error = %error, "执行服务端加密文件指令失败");
                        ack_or_queue(
                            base_config,
                            store,
                            &identity,
                            cmd.id,
                            "failed",
                            &format!("{error:#}"),
                        );
                    }
                }
            }
            "decrypt_file" => {
                match safe_decrypt_file(active_config, store, &cmd.target_path, &cmd.payload) {
                    Ok(msg) => {
                        tracing::info!(path = %cmd.target_path, "已根据服务端指令解密还原文件");
                        ack_or_queue(base_config, store, &identity, cmd.id, "done", &msg);
                    }
                    Err(error) => {
                        tracing::warn!(path = %cmd.target_path, error = %error, "执行服务端解密文件指令失败");
                        ack_or_queue(
                            base_config,
                            store,
                            &identity,
                            cmd.id,
                            "failed",
                            &format!("{error:#}"),
                        );
                    }
                }
            }
            "stop" => {
                tracing::info!("收到服务端停止指令，正在回执并优雅退出");
                ack_or_queue(
                    base_config,
                    store,
                    &identity,
                    cmd.id,
                    "done",
                    "客户端已接收停止指令，正在退出",
                );
                signal = RemoteControlSignal::Stop;
            }
            "uninstall" => {
                tracing::warn!("收到服务端卸载指令，正在移除开机自启并清理本地数据");
                let uninstall_msg = match crate::autostart::uninstall() {
                    Ok(()) => "已移除开机自启并清理本地数据，客户端即将退出".to_string(),
                    Err(error) => {
                        tracing::warn!(error = %error, "移除开机自启失败");
                        format!("移除开机自启出现警告（{error:#}），已触发客户端退出")
                    }
                };
                ack_or_queue(
                    base_config,
                    store,
                    &identity,
                    cmd.id,
                    "done",
                    &uninstall_msg,
                );
                cleanup_local_installation(active_config);
                signal = RemoteControlSignal::Uninstall;
            }
            other => {
                ack_or_queue(
                    base_config,
                    store,
                    &identity,
                    cmd.id,
                    "failed",
                    &format!("不支持的指令: {other}"),
                );
            }
        }
        if signal != RemoteControlSignal::Continue {
            break;
        }
    }
    signal
}

/// 回传指令状态；失败时落盘等待下一轮重试，不能静默丢弃。
///
/// 回执丢失会让服务端 120 秒后重发同一指令：加密/解密虽然已做幂等，
/// 但服务端状态会长期停在旧值，所以本地必须补偿回执。
fn ack_or_queue(
    config: &Config,
    store: &Store,
    identity: &Identity,
    command_id: i64,
    status: &str,
    message: &str,
) {
    match ack_command(config, identity, command_id, status, message) {
        Ok(()) => {
            let _ = store.clear_pending_ack(command_id);
        }
        Err(error) => {
            tracing::warn!(
                command_id,
                error = %error,
                "回传指令状态失败，已保存并将在后续轮询重试"
            );
            if let Err(queue_error) = store.queue_pending_ack(command_id, status, message) {
                tracing::warn!(
                    command_id,
                    error = %queue_error,
                    "保存待重试回执失败"
                );
            }
        }
    }
}

fn flush_pending_acks(config: &Config, store: &Store, identity: &Identity) {
    let Ok(pending) = store.pending_acks() else {
        return;
    };
    for (command_id, status, message) in pending {
        match ack_command(config, identity, command_id, &status, &message) {
            Ok(()) => {
                let _ = store.clear_pending_ack(command_id);
            }
            Err(error) => {
                let msg = format!("{error:#}");
                // 400 / 404 等永久性客户端错误不再阻塞后续合法指令的回执。
                if msg.contains("HTTP 400") || msg.contains("HTTP 404") || msg.contains("HTTP 410")
                {
                    tracing::warn!(
                        command_id,
                        error = %msg,
                        "补偿回执被服务端永久拒绝，已丢弃以避免队头阻塞"
                    );
                    let _ = store.clear_pending_ack(command_id);
                    continue;
                }
                tracing::debug!(
                    command_id,
                    error = %msg,
                    "补偿回执仍未送达，稍后重试"
                );
                break;
            }
        }
    }
}

fn cleanup_local_installation(config: &Config) {
    let db = config.database_path();
    for suffix in ["", "-wal", "-shm"] {
        let mut s = db.as_os_str().to_os_string();
        s.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(s));
    }
    let _ = std::fs::remove_dir_all(config.reports_dir());
    let _ = std::fs::remove_dir_all(config.logs_dir());
    let cfg_dir = crate::config::config_dir();
    let _ = std::fs::remove_file(cfg_dir.join("config.toml"));
}

fn validate_managed_path(
    config: &Config,
    store: &Store,
    raw_path: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let target = std::path::PathBuf::from(raw_path);
    if !target.is_absolute() {
        bail!("拒绝非绝对路径");
    }
    let canonical = if target.exists() {
        dunce::canonicalize(&target).unwrap_or_else(|_| target.clone())
    } else if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
        dunce::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| target.clone())
    } else {
        target.clone()
    };
    let in_roots = config.effective_roots().iter().any(|root| {
        let root_canon = dunce::canonicalize(root).unwrap_or_else(|_| root.clone());
        canonical.starts_with(&root_canon)
    });
    let mut candidate_paths = vec![target.clone()];
    if canonical != target {
        candidate_paths.push(canonical.clone());
    }
    let in_store = candidate_paths.iter().any(|path| {
        store.has_file_or_finding(path)
            || store.encrypted_file_record(path).ok().flatten().is_some()
    });
    if !in_roots && !in_store {
        bail!("目标文件不在受管目录或扫描台账中，已拒绝操作");
    }
    Ok((target, canonical))
}

fn ensure_regular_non_symlink(path: &std::path::Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("无法读取文件属性: {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("目标不是普通文件或为符号链接，拒绝操作");
    }
    Ok(())
}

fn safe_delete_file(config: &Config, store: &Store, raw_path: &str) -> Result<String> {
    let (target, canonical) = validate_managed_path(config, store, raw_path)?;
    let enc_path = resolve_encrypted_path(store, &target, raw_path);
    let mut deleted_any = false;
    if target.exists() {
        ensure_regular_non_symlink(&target)?;
        std::fs::remove_file(&target)
            .with_context(|| format!("删除文件失败: {}", target.display()))?;
        deleted_any = true;
    }
    // 若该文件已被加密，证书/密文（.dsenc）同样必须清理，否则“删除”后
    // 磁盘上仍残留可解密的密文文件。
    if enc_path.exists() {
        ensure_regular_non_symlink(&enc_path)?;
        std::fs::remove_file(&enc_path)
            .with_context(|| format!("删除加密文件失败: {}", enc_path.display()))?;
        deleted_any = true;
    }
    remove_store_records(store, &target, &canonical);
    let _ = store.remove_encrypted_file(&target);
    let _ = store.remove_encrypted_file(&canonical);
    if deleted_any {
        Ok("已删除文件".to_string())
    } else {
        Ok("文件已不存在，已清理本地台账".to_string())
    }
}

fn encrypted_file_path(raw_path: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{raw_path}.{}", crate::crypto::ENCRYPTED_EXT))
}

fn resolve_encrypted_path(
    store: &Store,
    target: &std::path::Path,
    raw_path: &str,
) -> std::path::PathBuf {
    store
        .encrypted_file_record(target)
        .ok()
        .flatten()
        .map(|(enc, _)| enc)
        .unwrap_or_else(|| encrypted_file_path(raw_path))
}

/// 原文件权限（Unix 生效，其他平台返回 None）。
fn original_file_mode(path: &std::path::Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn apply_file_mode(path: &std::path::Path, mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = mode.unwrap_or(0o600) & 0o777;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("设置文件权限失败: {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn write_private_temp(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("创建临时文件失败: {}", path.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error).with_context(|| format!("写入临时文件失败: {}", path.display()));
    }
    Ok(())
}

fn replace_file(tmp_path: &std::path::Path, dest: &std::path::Path) -> Result<()> {
    #[cfg(windows)]
    {
        if dest.exists() {
            std::fs::remove_file(dest)
                .with_context(|| format!("移除旧文件失败: {}", dest.display()))?;
        }
    }
    std::fs::rename(tmp_path, dest).with_context(|| {
        format!(
            "重命名临时文件失败: {} -> {}",
            tmp_path.display(),
            dest.display()
        )
    })
}

/// 加密/解密一次读入内存；超过该大小在一次处理中直接拒绝，避免 OOM。
const MAX_CRYPTO_FILE_BYTES: u64 = 256 * 1024 * 1024;

fn safe_encrypt_file(
    config: &Config,
    store: &Store,
    raw_path: &str,
    key_b64: &str,
) -> Result<String> {
    let (target, canonical) = validate_managed_path(config, store, raw_path)?;
    let out_path = encrypted_file_path(raw_path);
    // 幂等：上一次已加密成功但回执丢失导致重试时，原明文已不存在，
    // 只要密文文件存在且格式正确就视为成功，不要再报「文件不存在」。
    if !target.exists() {
        if out_path.exists() {
            ensure_regular_non_symlink(&out_path)?;
            let blob = std::fs::read(&out_path)
                .with_context(|| format!("读取加密文件失败: {}", out_path.display()))?;
            if blob.starts_with(b"DSENC1") {
                let _ = store.record_encrypted_file(&target, &out_path, 0o600);
                return Ok(format!("文件已加密为 {}", out_path.display()));
            }
        }
        bail!("待加密文件不存在: {}", target.display());
    }
    ensure_regular_non_symlink(&target)?;
    let mode = original_file_mode(&target);
    let file_size = std::fs::metadata(&target)
        .map(|meta| meta.len())
        .unwrap_or(0);
    if file_size > MAX_CRYPTO_FILE_BYTES {
        bail!(
            "文件超过加密大小上限（{} MiB）: {}",
            MAX_CRYPTO_FILE_BYTES / 1024 / 1024,
            target.display()
        );
    }
    let plaintext =
        std::fs::read(&target).with_context(|| format!("读取文件失败: {}", target.display()))?;
    if plaintext.len() as u64 > MAX_CRYPTO_FILE_BYTES {
        bail!(
            "文件超过加密大小上限（{} MiB）: {}",
            MAX_CRYPTO_FILE_BYTES / 1024 / 1024,
            target.display()
        );
    }
    let encrypted = crate::crypto::encrypt_bytes(&plaintext, key_b64)?;

    let tmp_path = std::path::PathBuf::from(format!(
        "{}.{}.{}.tmp",
        raw_path,
        crate::crypto::ENCRYPTED_EXT,
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_path);
    write_private_temp(&tmp_path, &encrypted)?;
    if let Err(error) = replace_file(&tmp_path, &out_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    let _ = apply_file_mode(&out_path, mode);
    if let Err(error) = std::fs::remove_file(&target) {
        // 明文删除失败：回滚密文，避免留下两份且服务端误以为已加密。
        let _ = std::fs::remove_file(&out_path);
        return Err(error).with_context(|| format!("删除原明文文件失败: {}", target.display()));
    }
    let _ = store.record_encrypted_file(&target, &out_path, mode.unwrap_or(0o600));
    // 加密不是“删除”：保留 reported_events，解密还原后同一份内容不会被
    // 当成新告警重复上报；只清理本地文件台账与命中。
    let _ = store.remove_local_records(&target);
    if canonical != target {
        let _ = store.remove_local_records(&canonical);
    }
    Ok(format!("已加密为 {}", out_path.display()))
}

fn safe_decrypt_file(
    config: &Config,
    store: &Store,
    raw_path: &str,
    key_b64: &str,
) -> Result<String> {
    let (target, canonical) = validate_managed_path(config, store, raw_path)?;
    let enc_path = resolve_encrypted_path(store, &target, raw_path);
    if enc_path.exists() && target.exists() {
        // 上一次解密已还原明文但清理密文失败（例如重试）时，若明文已存在
        // 就补齐清理并视为成功；否则拒绝覆盖，避免悄悄覆盖用户新编辑的内容。
        let blob = std::fs::read(&enc_path).ok();
        let plaintext_ok = blob
            .as_deref()
            .and_then(|blob| crate::crypto::decrypt_bytes(blob, key_b64).ok());
        let existing = std::fs::read(&target).ok();
        if let (Some(decrypted), Some(existing)) = (plaintext_ok, existing) {
            if decrypted == existing {
                let _ = std::fs::remove_file(&enc_path);
                let _ = store.remove_encrypted_file(&target);
                let _ = store.remove_encrypted_file(&canonical);
                return Ok(format!("文件已解密还原到 {}", target.display()));
            }
        }
        bail!("目标明文文件已存在，拒绝覆盖: {}", target.display());
    }
    let remembered_mode = store
        .encrypted_file_record(&target)
        .ok()
        .flatten()
        .map(|(_, mode)| mode);
    // 幂等：上一次已解密成功但回执丢失导致重试时，密文已被清理、明文已还原，
    // 直接回报成功，而不是报「待解密文件不存在」让服务端长期停在已加密。
    if !enc_path.exists() {
        if target.exists() {
            let _ = store.remove_encrypted_file(&target);
            let _ = store.remove_encrypted_file(&canonical);
            return Ok(format!("文件已解密还原到 {}", target.display()));
        }
        bail!("待解密文件不存在: {}", enc_path.display());
    }
    ensure_regular_non_symlink(&enc_path)?;
    let blob = std::fs::read(&enc_path)
        .with_context(|| format!("读取加密文件失败: {}", enc_path.display()))?;
    if blob.len() as u64 > MAX_CRYPTO_FILE_BYTES + 64 {
        bail!(
            "加密文件超过解密大小上限（{} MiB）: {}",
            MAX_CRYPTO_FILE_BYTES / 1024 / 1024,
            enc_path.display()
        );
    }
    let plaintext = crate::crypto::decrypt_bytes(&blob, key_b64)?;

    let tmp_path = std::path::PathBuf::from(format!("{}.dec.{}.tmp", raw_path, std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    write_private_temp(&tmp_path, &plaintext)?;
    let _ = apply_file_mode(&tmp_path, remembered_mode);
    if let Err(error) = replace_file(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    let _ = std::fs::remove_file(&enc_path);
    let _ = store.remove_encrypted_file(&target);
    let _ = store.remove_encrypted_file(&canonical);
    Ok(format!("已解密还原到 {}", target.display()))
}

fn remove_store_records(store: &Store, target: &std::path::Path, canonical: &std::path::Path) {
    let _ = store.clear_reported(target);
    if canonical != target {
        let _ = store.clear_reported(canonical);
    }
    let _ = store.remove_file(target);
    if canonical != target {
        let _ = store.remove_file(canonical);
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 向服务端上报当前客户端已应用的策略版本。
pub fn report_revision(config: &Config, identity: &Identity, revision: i64) -> Result<()> {
    let Some(base_url) = resolve_server_url(config) else {
        return Ok(());
    };
    let token = config.server.agent_token.trim();
    if token.is_empty() {
        return Ok(());
    }
    let payload = serde_json::json!({
        "agent_id": identity.agent_id,
        "revision": revision,
    });
    let body = serde_json::to_vec(&payload)?;
    let (status, _) = http_request(
        "POST",
        &base_url,
        "/api/agent/revision",
        token,
        Some(&body),
        config.server.insecure_tls,
    )?;
    if !(200..300).contains(&status) {
        bail!("上报策略版本失败：HTTP {status}");
    }
    Ok(())
}

struct ParsedUrl<'a> {
    https: bool,
    host: &'a str,
    port: u16,
    base_path: &'a str,
}

fn parse_url(url: &str) -> Result<ParsedUrl<'_>> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        bail!("服务端地址需以 http:// 或 https:// 开头：{url}");
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        if let Some((h, tail)) = stripped.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(if https { 443 } else { 80 });
            (h, port)
        } else {
            bail!("无效的 IPv6 地址：{authority}");
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .with_context(|| format!("无效端口号：{authority}"))?;
        (h, port)
    } else {
        (authority, if https { 443 } else { 80 })
    };
    if host.is_empty() {
        bail!("服务端主机名为空：{url}");
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        base_path,
    })
}

fn http_request(
    method: &str,
    base_url: &str,
    path: &str,
    bearer: &str,
    body: Option<&[u8]>,
    insecure_tls: bool,
) -> Result<(u16, Vec<u8>)> {
    let parsed = parse_url(base_url)?;
    let full_path = format!("{}{}", parsed.base_path, path);
    http_request_parts(&parsed, method, &full_path, bearer, body, insecure_tls)
}

/// 供服务端 Webhook 等组件使用的轻量 JSON POST。
pub fn post_json(url: &str, body: &[u8], insecure_tls: bool) -> Result<u16> {
    let parsed = parse_url(url)?;
    let path = if parsed.base_path.is_empty() {
        "/"
    } else {
        parsed.base_path
    };
    let (status, _) = http_request_parts(&parsed, "POST", path, "", Some(body), insecure_tls)?;
    Ok(status)
}

fn http_request_parts(
    parsed: &ParsedUrl<'_>,
    method: &str,
    full_path: &str,
    bearer: &str,
    body: Option<&[u8]>,
    insecure_tls: bool,
) -> Result<(u16, Vec<u8>)> {
    let mut addrs: Vec<_> = (parsed.host, parsed.port)
        .to_socket_addrs()
        .with_context(|| format!("解析服务端地址失败：{}:{}", parsed.host, parsed.port))?
        .collect();
    if addrs.is_empty() {
        bail!("未解析到服务端 IP");
    }
    // 优先尝试 IPv4，避免 mDNS 或 DNS 返回的不可达 IPv6 导致连接超时失败
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    let mut stream = None;
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(5)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(err) => last_err = Some((addr, err)),
        }
    }
    let stream = match stream {
        Some(s) => s,
        None => {
            let (addr, err) = last_err.expect("at least one address");
            return Err(err).with_context(|| format!("连接服务端失败：{addr}"));
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let host_header =
        if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
            parsed.host.to_string()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };

    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !bearer.is_empty() {
        req.push_str(&format!("Authorization: Bearer {bearer}\r\n"));
    }
    if let Some(bytes) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    req.push_str("\r\n");

    let raw_response = if parsed.https {
        let tls_config = build_tls_config(insecure_tls)?;
        let server_name = ServerName::try_from(parsed.host.to_string())
            .map_err(|_| anyhow::anyhow!("无效的 TLS 主机名：{}", parsed.host))?;
        let conn = ClientConnection::new(Arc::new(tls_config), server_name)
            .context("初始化 TLS 客户端失败")?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes())?;
        if let Some(bytes) = body {
            tls.write_all(bytes)?;
        }
        tls.flush()?;
        read_http_bytes(&mut tls)?
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes())?;
        if let Some(bytes) = body {
            tcp.write_all(bytes)?;
        }
        tcp.flush()?;
        read_http_bytes(&mut tcp)?
    };

    parse_http_response(&raw_response)
}

fn read_http_bytes<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > 8 * 1024 * 1024 {
                    bail!("服务端响应过大");
                }
                if header_end.is_none() {
                    if let Some(pos) = out.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&out[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse::<usize>().ok();
                                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                    }
                }
                if let Some(pos) = header_end {
                    let body_start = pos + 4;
                    if is_chunked {
                        if decode_chunked(&out[body_start..]).is_ok() {
                            break;
                        }
                    } else if let Some(len) = content_length {
                        if out.len() >= body_start + len {
                            out.truncate(body_start + len);
                            break;
                        }
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("服务端响应缺少 HTTP 头结束标记")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("无法解析 HTTP 状态码")?;
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = input.windows(2).position(|w| w == b"\r\n") else {
            bail!("chunked 响应不完整");
        };
        let size_str = std::str::from_utf8(&input[..line_end])
            .context("chunked 长度非法")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("解析 chunked 长度失败")?;
        input = &input[line_end + 2..];
        if size == 0 {
            if input.starts_with(b"\r\n") || input.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            bail!("chunked 结束标记不完整");
        }
        if input.len() < size + 2 {
            bail!("chunked 数据截断");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

fn build_tls_config(insecure: bool) -> Result<ClientConfig> {
    static INSECURE_CFG: std::sync::OnceLock<ClientConfig> = std::sync::OnceLock::new();
    static SECURE_CFG: std::sync::OnceLock<ClientConfig> = std::sync::OnceLock::new();
    if insecure {
        return Ok(INSECURE_CFG
            .get_or_init(|| {
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerify))
                    .with_no_client_auth()
            })
            .clone());
    }
    Ok(SECURE_CFG
        .get_or_init(|| {
            let roots = cached_root_store();
            ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_no_client_auth()
        })
        .clone())
}

fn cached_root_store() -> &'static rustls::RootCertStore {
    static STORE: std::sync::OnceLock<rustls::RootCertStore> = std::sync::OnceLock::new();
    STORE.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        #[cfg(not(target_os = "windows"))]
        {
            let cert_paths = [
                "/etc/ssl/cert.pem",                  // macOS / FreeBSD
                "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Alpine / Kylin
                "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / CentOS / Fedora / Kylin Server
                "/etc/ssl/ca-bundle.pem",             // openSUSE
            ];
            for path in cert_paths {
                if let Ok(file) = std::fs::File::open(path) {
                    let mut reader = std::io::BufReader::new(file);
                    for cert in rustls_pemfile::certs(&mut reader).flatten() {
                        let _ = roots.add(cert);
                    }
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            load_windows_root_certs(&mut roots);
        }
        roots
    })
}

#[cfg(target_os = "windows")]
fn load_windows_root_certs(roots: &mut rustls::RootCertStore) {
    use std::os::windows::process::CommandExt;
    let ps = std::env::var_os("SystemRoot")
        .map(|root| {
            std::path::PathBuf::from(root).join("System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        })
        .filter(|path| path.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("powershell.exe"));
    let script = "Get-ChildItem -Path Cert:\\LocalMachine\\Root,Cert:\\CurrentUser\\Root | ForEach-Object { \"-----BEGIN CERTIFICATE-----\"; [Convert]::ToBase64String($_.RawData, 'InsertLineBreaks'); \"-----END CERTIFICATE-----\" }";
    let Ok(output) = std::process::Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x0800_0000)
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let mut reader = std::io::Cursor::new(output.stdout);
    for cert in rustls_pemfile::certs(&mut reader).flatten() {
        let _ = roots.add(cert);
    }
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_delete_removes_managed_file_and_blocks_outside_path() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("managed");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&managed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let target = managed.join("leak.txt");
        let untrusted = outside.join("system.txt");
        std::fs::write(&target, "secret").unwrap();
        std::fs::write(&untrusted, "keep").unwrap();

        let store = Store::open(&dir.path().join("sentinel.db")).unwrap();
        let mut cfg = Config::default();
        cfg.scan.roots = vec![managed];

        assert!(safe_delete_file(&cfg, &store, &untrusted.to_string_lossy()).is_err());
        assert!(untrusted.exists());

        safe_delete_file(&cfg, &store, &target.to_string_lossy()).unwrap();
        assert!(!target.exists());
    }
}
