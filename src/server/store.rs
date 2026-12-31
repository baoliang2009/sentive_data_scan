//! 服务端持久化：告警事件、Agent 注册、规则集、审计。
//!
//! 与客户端 `store.rs` 完全独立：服务端保存的是**跨机器汇总**的告警，
//! 客户端保存的是本机台账，两者 schema 不共享，避免升级互相牵连。

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::config::ensure_private_dir;
use crate::model::{category_label, Severity};

/// 下发指令的默认有效期：7 天。
///
/// 离线终端不该在几个月后突然上线执行一条「删除敏感文件」的旧指令；
/// 过期后由保留期清理统一删除。
const COMMAND_TTL_SECS: i64 = 7 * 86_400;

/// 认领后多久允许重新下发（客户端崩溃或回执丢失时的兜底重试）。
const CLAIM_RETRY_SECS: i64 = 600;

/// `events` 表的列定义。
///
/// 抽成常量是因为**建表与迁移重建共用一份**：早先的 `UNIQUE(agent_id,
/// rule_id, match_hash, received_at)` 把「秒级接收时间」当成去重维度，
/// 导致同一处命中换个秒就重复入库、同秒内又互相顶掉。SQLite 无法直接
/// 删除约束，只能重建表，两处定义一旦漂移就会迁移出错。
const EVENTS_COLUMNS: &str = r#"
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id      TEXT NOT NULL,
    hostname      TEXT NOT NULL,
    username      TEXT NOT NULL DEFAULT '',
    rule_id       TEXT NOT NULL,
    rule_name     TEXT NOT NULL,
    category      TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL,
    masked        TEXT NOT NULL DEFAULT '',
    matched       TEXT NOT NULL DEFAULT '',
    file_name     TEXT NOT NULL DEFAULT '',
    path          TEXT NOT NULL DEFAULT '',
    line          INTEGER NOT NULL DEFAULT 0,
    column_no     INTEGER NOT NULL DEFAULT 0,
    snippet       TEXT NOT NULL DEFAULT '',
    match_hash    TEXT NOT NULL DEFAULT '',
    event_time    TEXT NOT NULL DEFAULT '',   -- 客户端本地时间（RFC 3339）
    received_at   INTEGER NOT NULL,           -- 首次接收时间（保留期/筛选基准）
    last_seen_at  INTEGER NOT NULL DEFAULT 0, -- 最近一次收到该命中的时间
    file_deleted  INTEGER NOT NULL DEFAULT 0,
    file_encrypted INTEGER NOT NULL DEFAULT 0,
    -- 同一 (agent, path, rule, match_hash) 重复出现的次数。重复上报只累加，
    -- 不再新增事件行，也不像老逻辑那样把后来的更高危命中丢掉。
    occurrence_count INTEGER NOT NULL DEFAULT 1
"#;

/// 迁移/建表共用的列清单（显式列名：老库补列后物理顺序不可信）。
const EVENTS_COLUMN_LIST: &str = "id, agent_id, hostname, username, rule_id, rule_name, category, \
     severity, masked, matched, file_name, path, line, column_no, snippet, match_hash, \
     event_time, received_at, last_seen_at, file_deleted, file_encrypted, occurrence_count";

fn events_table_sql(name: &str) -> String {
    format!("CREATE TABLE IF NOT EXISTS {name} ({EVENTS_COLUMNS}\n);")
}

/// `events` 上的索引。
///
/// 重建表会连同索引一起 drop，因此迁移后需要重新执行这一段（幂等）。
const EVENTS_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(hostname);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(username);
CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule_id);
CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
-- 上报去重走这条索引：同一终端同一文件的同一处命中只累加次数。
CREATE INDEX IF NOT EXISTS idx_events_dedupe ON events(agent_id, path, rule_id, match_hash);
CREATE INDEX IF NOT EXISTS idx_events_agent_deleted_path ON events(agent_id, file_deleted, path);
-- 数据库层兜底：未删除的同一处命中只能有一行。用部分索引而不是普通唯一索引，
-- 因为文件被标记删除后，同路径重新出现必须能再插入一行。
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_live_unique
    ON events(agent_id, path, rule_id, match_hash) WHERE file_deleted = 0;
"#;

const SCHEMA: &str = r#"
-- 一台被监控终端（客户端）。
CREATE TABLE IF NOT EXISTS agents (
    id            TEXT PRIMARY KEY,          -- 客户端上报的 agent_id（uuid）
    hostname      TEXT NOT NULL,
    username      TEXT NOT NULL DEFAULT '',  -- 终端使用者，可空
    platform      TEXT NOT NULL DEFAULT '',
    version       TEXT NOT NULL DEFAULT '',
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    rule_revision INTEGER NOT NULL DEFAULT 0, -- 客户端当前应用的规则版本
    remote_addr   TEXT NOT NULL DEFAULT '',
    auth_status   TEXT NOT NULL DEFAULT 'approved', -- pending / approved / rejected
    mac_addr      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_agents_host ON agents(hostname);
CREATE INDEX IF NOT EXISTS idx_agents_user ON agents(username);
CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(last_seen DESC);

-- 全局规则集：整份文档按版本保存，便于回滚与审计。
CREATE TABLE IF NOT EXISTS rule_sets (
    revision      INTEGER PRIMARY KEY AUTOINCREMENT,
    payload       TEXT NOT NULL,            -- 完整规则 JSON
    note          TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT ''
);

-- 每个 agent 已经拉取到的规则版本（用于展示「谁还没跟上」）。
CREATE TABLE IF NOT EXISTS agent_rule_state (
    agent_id      TEXT PRIMARY KEY,
    revision      INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

-- 管理操作审计。
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    actor      TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT ''
);

-- 下发给客户端的远端指令队列（如删除/加密/解密敏感文件）。
CREATE TABLE IF NOT EXISTS agent_commands (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id    TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_path TEXT NOT NULL,
    payload     TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending',
    message     TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    -- 认领时间：客户端拉取后置位，避免 10 秒轮询期间重复执行同一条指令。
    claimed_at  INTEGER NOT NULL DEFAULT 0,
    -- 过期时间（0 = 永不过期）。离线终端不该在几个月后突然执行删除指令。
    expires_at  INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_commands_agent_status ON agent_commands(agent_id, status);

-- 服务端托管的敏感文件加密密钥（按终端+文件路径隔离）。
CREATE TABLE IF NOT EXISTS file_keys (
    agent_id    TEXT NOT NULL,
    path        TEXT NOT NULL,
    key_b64     TEXT NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (agent_id, path)
);

-- 服务端管理控制台管理员账号。
CREATE TABLE IF NOT EXISTS admin_users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);
"#;

fn schema_sql() -> String {
    // 注意：`events` 的索引不在这里建。旧库可能还带着重复行，
    // 必须先跑 `migrate_legacy_events` 收敛，再建部分唯一索引。
    format!("{}\n{SCHEMA}", events_table_sql("events"))
}

/// 把带旧唯一约束的 `events` 表重建成现在的结构。
///
/// 旧约束 `UNIQUE(agent_id, rule_id, match_hash, received_at)` 的两个毛病：
/// 同秒内的两处不同命中会互相顶掉；换个秒又变成两行。SQLite 不能
/// `DROP CONSTRAINT`，只能建新表 → 搬数据 → 改名。
///
/// 搬迁时顺带把「同一处命中跨秒产生的重复行」收敛成最新一行，
/// 否则后面建部分唯一索引会失败。
fn migrate_legacy_events(conn: &Connection) -> Result<()> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'events'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sql) = existing else {
        return Ok(());
    };
    // 表定义里的空白不固定，压缩后再比对。
    let normalized: String = sql.chars().filter(|ch| !ch.is_whitespace()).collect();
    if !normalized.contains("UNIQUE(agent_id,rule_id,match_hash,received_at)") {
        return Ok(());
    }

    tracing::info!("迁移 events 表：移除按接收时间去重的旧唯一约束");
    let script = format!(
        "BEGIN IMMEDIATE;
         DROP TABLE IF EXISTS events_migrating;
         {create}
         INSERT OR IGNORE INTO events_migrating({columns}) SELECT {columns} FROM events;
         DELETE FROM events_migrating
          WHERE file_deleted = 0
            AND id NOT IN (
                SELECT MAX(id) FROM events_migrating
                 WHERE file_deleted = 0
                 GROUP BY agent_id, path, rule_id, match_hash
            );
         DROP TABLE events;
         ALTER TABLE events_migrating RENAME TO events;
         COMMIT;",
        create = events_table_sql("events_migrating"),
        columns = EVENTS_COLUMN_LIST,
    );
    if let Err(error) = conn.execute_batch(&script) {
        // 事务中途失败时必须回滚，否则连接会一直停在事务里。
        let _ = conn.execute_batch("ROLLBACK;");
        return Err(error).context("重建 events 表失败");
    }
    Ok(())
}

/// 控制台管理员信息（不含密码哈希）。
#[derive(Debug, Clone, Serialize)]
pub struct AdminUser {
    pub username: String,
    pub created_at: i64,
}

/// 告警列表的一行：**一个终端上的一个文件**。
///
/// 底层仍逐条保存每处命中（`events` 表），这样统计与导出都精确；
/// 但控制台按「终端 + 文件」聚合成一条记录，避免一个含上百个手机号的文件
/// 在列表里刷出上百行。`rule_count` / `hit_count` 说明该文件有多少种规则、
/// 多少处命中，点开明细可看到逐条命中。
/// 告警日志删除目标（按终端与文件路径聚合维度）。
#[derive(Debug, Clone, Deserialize)]
pub struct EventDeleteTarget {
    pub agent_id: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventGroup {
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub path: String,
    pub file_name: String,
    /// 该文件当前最高危的命中（代表行）。
    pub severity: Severity,
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub masked: String,
    pub matched: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    /// 该文件的命中总数与规则种类数。
    pub hit_count: u64,
    pub rule_count: u64,
    /// 首次 / 最近一次命中的时间。
    pub first_seen: i64,
    pub last_seen: i64,
    /// 各命中被重复上报的次数之和。
    pub occurrences: u64,
    /// 代表性命中的事件 id，供「加白名单/删除/加密」等按事件下发的接口使用。
    pub representative_id: i64,
    pub file_deleted: bool,
    pub file_encrypted: bool,
}

/// SQLite 里把严重级别文本映射成可排序的序号。
const SEVERITY_RANK: &str = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 \
     WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

/// 只保留“当前生命周期”的事件：
/// - 同一 (agent, path) 存在活跃（未删除）事件时，历史已软删除的行不参与聚合；
/// - 文件被删除且尚未重新上报时，已删除行仍可见（控制台显示“已删除”）。
const LIFECYCLE_SQL: &str = "(file_deleted = 0 OR NOT EXISTS ( \
     SELECT 1 FROM events AS live \
      WHERE live.agent_id = events.agent_id \
        AND live.path = events.path \
        AND live.file_deleted = 0))";

/// 服务端保存的一条告警。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEvent {
    pub id: i64,
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    pub masked: String,
    pub matched: String,
    pub file_name: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub event_time: String,
    pub received_at: i64,
    pub file_deleted: bool,
    pub file_encrypted: bool,
    /// 同一处命中被重复上报的次数（1 = 首次发现）。
    #[serde(default = "default_occurrence")]
    pub occurrence_count: u64,
    /// 明细条数被截断（仅保留前 N 条，总命中数更多）。
    #[serde(default)]
    pub hits_truncated: bool,
}

fn default_occurrence() -> u64 {
    1
}

/// 服务端下发给客户端的指令。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCommand {
    pub id: i64,
    pub agent_id: String,
    pub action: String,
    pub target_path: String,
    #[serde(default)]
    pub payload: String,
    pub status: String,
    pub message: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 服务端保存的某终端已上报文件状态（供还原型操作系统重启后同步，避免重复上传）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentReportedItem {
    pub path: String,
    pub rule_id: String,
    pub match_hash: String,
}

impl ServerEvent {
    pub fn category_label(&self) -> &'static str {
        category_label(&self.category)
    }

    /// 展示用的「用户」：优先终端用户名，其次主机名。
    pub fn user_label(&self) -> &str {
        if self.username.is_empty() {
            &self.hostname
        } else {
            &self.username
        }
    }
}

/// 一台终端。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub hostname: String,
    pub username: String,
    pub platform: String,
    pub version: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub rule_revision: i64,
    pub remote_addr: String,
    pub auth_status: String,
    pub mac_addr: String,
}

/// 客户端自动申请上线结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollOutcome {
    Pending,
    Approved { agent_id: String },
    Rejected,
}

/// 客户端上报的告警载荷（syslog MSG 的 JSON，或 HTTP 批量上报）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingFinding {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub masked: String,
    #[serde(default, alias = "value")]
    pub matched: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub line: i64,
    #[serde(default)]
    pub column: i64,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub match_hash: String,
    #[serde(default)]
    pub time: String,
}

/// 客户端上报的批次。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingBatch {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub rule_revision: i64,
    #[serde(default)]
    pub findings: Vec<IncomingFinding>,
}

/// 按用户聚合的统计行。
#[derive(Debug, Clone, Serialize)]
pub struct UserSummary {
    pub user: String,
    pub hostname: String,
    pub agents: u64,
    pub events: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub last_seen: i64,
    /// 各敏感数据类型（category）的命中分布。
    pub categories: BTreeMap<String, u64>,
}

/// 查询过滤条件。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventFilter {
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub rule_id: String,
    /// 全文关键词，匹配脱敏值/路径/上下文/规则名。
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub since: Option<i64>,
    #[serde(default)]
    pub until: Option<i64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
}

/// 批量入库队列项：由 `ingest` 模块攒批投递进同一 SQLite 写事务，避免高并发下逐条刷盘阻塞。
pub enum IngestJobItem {
    Batch {
        batch: IncomingBatch,
        remote_addr: String,
    },
    Heartbeat {
        agent_id: String,
        hostname: String,
        username: String,
        platform: String,
        version: String,
        remote_addr: String,
    },
}

enum ReadConnInner<'a> {
    Pooled {
        conn: Option<Connection>,
        pool: &'a Mutex<Vec<Connection>>,
    },
    WriteLock(MutexGuard<'a, Connection>),
}

pub(crate) struct ReadConnGuard<'a>(ReadConnInner<'a>);

impl Deref for ReadConnGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        match &self.0 {
            ReadConnInner::Pooled { conn, .. } => conn.as_ref().expect("只读连接有效"),
            ReadConnInner::WriteLock(guard) => guard,
        }
    }
}

impl Drop for ReadConnGuard<'_> {
    fn drop(&mut self) {
        if let ReadConnInner::Pooled { conn, pool } = &mut self.0 {
            if let Some(c) = conn.take() {
                if let Ok(mut guard) = pool.lock() {
                    if guard.len() < 16 {
                        guard.push(c);
                    }
                }
            }
        }
    }
}

pub struct ServerStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    read_pool: Mutex<Vec<Connection>>,
}

impl ServerStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("无法打开服务端数据库 {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(&schema_sql())
            .with_context(|| format!("初始化服务端数据库失败 {}", path.display()))?;
        for sql in [
            "ALTER TABLE events ADD COLUMN matched TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE events ADD COLUMN file_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE events ADD COLUMN file_deleted INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE events ADD COLUMN file_encrypted INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE events ADD COLUMN occurrence_count INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE events ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE agent_commands ADD COLUMN payload TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE agent_commands ADD COLUMN claimed_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE agent_commands ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE agents ADD COLUMN auth_status TEXT NOT NULL DEFAULT 'approved'",
            "ALTER TABLE agents ADD COLUMN mac_addr TEXT NOT NULL DEFAULT ''",
        ] {
            if let Err(error) = conn.execute(sql, []) {
                let message = error.to_string();
                if !message.contains("duplicate column name") {
                    return Err(error)
                        .with_context(|| format!("迁移服务端数据库失败 {}", path.display()));
                }
            }
        }
        migrate_legacy_events(&conn)
            .with_context(|| format!("迁移服务端 events 表失败 {}", path.display()))?;
        // 老库补列后 last_seen_at 是 0，用 received_at 回填。
        let _ = conn.execute(
            "UPDATE events SET last_seen_at = received_at WHERE last_seen_at = 0",
            [],
        );
        // 重建表会连带 drop 索引，这里幂等重建一次。
        conn.execute_batch(EVENTS_INDEXES)
            .with_context(|| format!("重建服务端索引失败 {}", path.display()))?;
        Ok(Self {
            db_path: path.to_path_buf(),
            conn: Mutex::new(conn),
            read_pool: Mutex::new(Vec::with_capacity(16)),
        })
    }

    pub(crate) fn conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow::anyhow!("服务端数据库连接锁已中毒"))
    }

    /// 获取只读连接（WAL 模式下可与写事务并发执行，不争抢全局写锁）。
    pub(crate) fn read_conn(&self) -> Result<ReadConnGuard<'_>> {
        if let Ok(mut pool) = self.read_pool.lock() {
            if let Some(conn) = pool.pop() {
                return Ok(ReadConnGuard(ReadConnInner::Pooled {
                    conn: Some(conn),
                    pool: &self.read_pool,
                }));
            }
        }
        if let Ok(conn) =
            Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        {
            let _ = conn.busy_timeout(std::time::Duration::from_secs(10));
            let _ = conn.pragma_update(None, "query_only", "ON");
            return Ok(ReadConnGuard(ReadConnInner::Pooled {
                conn: Some(conn),
                pool: &self.read_pool,
            }));
        }
        Ok(ReadConnGuard(ReadConnInner::WriteLock(self.conn()?)))
    }

    /// 记录/更新一台终端，并写入其告警。
    ///
    /// 整体在一个 `IMMEDIATE` 事务里完成：多个客户端并发上报时，
    /// 先拿写锁可以让 busy_timeout 串行化，而不是读到旧快照后升级失败。
    pub fn ingest(&self, batch: &IncomingBatch, remote_addr: &str) -> Result<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = ingest_in_tx(&tx, batch, remote_addr, crate::util::now_ts())?;
        tx.commit()?;
        Ok(inserted)
    }

    /// 批量处理多条来自不同客户端的上报与心跳，在单个 SQLite 事务内提交。
    pub fn ingest_jobs(&self, items: &[IngestJobItem]) -> Vec<Result<usize>> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut conn = match self.conn() {
            Ok(c) => c,
            Err(error) => {
                let msg = format!("{error:#}");
                return (0..items.len())
                    .map(|_| Err(anyhow::anyhow!("{msg}")))
                    .collect();
            }
        };
        let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(error) => {
                let msg = format!("开启批量写入事务失败: {error}");
                return (0..items.len())
                    .map(|_| Err(anyhow::anyhow!("{msg}")))
                    .collect();
            }
        };
        let now = crate::util::now_ts();
        let mut results = Vec::with_capacity(items.len());
        for item in items {
            let res = match item {
                IngestJobItem::Batch { batch, remote_addr } => {
                    ingest_in_tx(&tx, batch, remote_addr, now)
                }
                IngestJobItem::Heartbeat {
                    agent_id,
                    hostname,
                    username,
                    platform,
                    version,
                    remote_addr,
                } => touch_agent_in_tx(
                    &tx,
                    agent_id,
                    hostname,
                    username,
                    platform,
                    version,
                    remote_addr,
                    now,
                )
                .map(|()| 0),
            };
            results.push(res);
        }
        if let Err(error) = tx.commit() {
            let msg = format!("提交批量写入事务失败: {error}");
            return (0..items.len())
                .map(|_| Err(anyhow::anyhow!("{msg}")))
                .collect();
        }
        results
    }

    // ------------------------------------------------------------- agents --

    /// 登记或刷新一台终端（心跳路径）。
    ///
    /// 与 `ingest` 的区别：这里**不写任何告警**，只维护 `agents` 行。
    /// 这样一台没有新命中的机器也能出现在控制台「终端」页；否则服务端
    /// 只能看到「曾经告警过的机器」，运维会误判为离线。
    pub fn touch_agent(
        &self,
        agent_id: &str,
        hostname: &str,
        username: &str,
        platform: &str,
        version: &str,
        remote_addr: &str,
    ) -> Result<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        touch_agent_in_tx(
            &tx,
            agent_id,
            hostname,
            username,
            platform,
            version,
            remote_addr,
            crate::util::now_ts(),
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn agents(&self) -> Result<Vec<Agent>> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, hostname, username, platform, version, first_seen, last_seen, rule_revision, remote_addr, auth_status, mac_addr
             FROM agents ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Agent {
                id: row.get(0)?,
                hostname: row.get(1)?,
                username: row.get(2)?,
                platform: row.get(3)?,
                version: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
                rule_revision: row.get(7)?,
                remote_addr: row.get(8)?,
                auth_status: row.get(9)?,
                mac_addr: row.get(10)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 客户端免配自动上线申请与状态轮询。
    ///
    /// - 新终端首次上线登记为 `pending`，等待控制台管理员点击确认绑定；
    /// - 已绑定设备（`approved`）在自动还原系统重启后若生成新 `agent_id`，
    ///   只有当 `hostname` **与** `mac_addr` 同时匹配已绑定设备时才自动重领原 `agent_id` 与共享 Token，
    ///   避免同名主机串号。
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_agent(
        &self,
        agent_id: &str,
        hostname: &str,
        username: &str,
        platform: &str,
        version: &str,
        mac_addr: &str,
        remote_addr: &str,
    ) -> Result<EnrollOutcome> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            anyhow::bail!("agent_id 不能为空");
        }
        let hostname = if hostname.trim().is_empty() {
            "unknown"
        } else {
            hostname.trim()
        };
        let username = username.trim();
        let platform = platform.trim();
        let version = version.trim();
        let mac_addr = crate::identity::normalize_mac(mac_addr).unwrap_or_default();
        let now = crate::util::now_ts();

        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT auth_status FROM agents WHERE id = ?1",
                params![agent_id],
                |row| row.get(0),
            )
            .optional()?;

        match existing.as_deref() {
            Some("approved") => {
                tx.execute(
                    "UPDATE agents SET hostname = ?2,
                        username = CASE WHEN ?3 = '' THEN username ELSE ?3 END,
                        platform = CASE WHEN ?4 = '' THEN platform ELSE ?4 END,
                        version = CASE WHEN ?5 = '' THEN version ELSE ?5 END,
                        mac_addr = CASE WHEN ?6 = '' THEN mac_addr ELSE ?6 END,
                        last_seen = ?7,
                        remote_addr = ?8
                     WHERE id = ?1",
                    params![
                        agent_id,
                        hostname,
                        username,
                        platform,
                        version,
                        mac_addr,
                        now,
                        remote_addr
                    ],
                )?;
                tx.commit()?;
                return Ok(EnrollOutcome::Approved {
                    agent_id: agent_id.to_string(),
                });
            }
            Some("rejected") => {
                tx.execute(
                    "UPDATE agents SET last_seen = ?2, remote_addr = ?3 WHERE id = ?1",
                    params![agent_id, now, remote_addr],
                )?;
                tx.commit()?;
                return Ok(EnrollOutcome::Rejected);
            }
            Some(_) => {
                tx.execute(
                    "UPDATE agents SET hostname = ?2,
                        username = CASE WHEN ?3 = '' THEN username ELSE ?3 END,
                        platform = CASE WHEN ?4 = '' THEN platform ELSE ?4 END,
                        version = CASE WHEN ?5 = '' THEN version ELSE ?5 END,
                        mac_addr = CASE WHEN ?6 = '' THEN mac_addr ELSE ?6 END,
                        last_seen = ?7,
                        remote_addr = ?8
                     WHERE id = ?1",
                    params![
                        agent_id,
                        hostname,
                        username,
                        platform,
                        version,
                        mac_addr,
                        now,
                        remote_addr
                    ],
                )?;
                tx.commit()?;
                return Ok(EnrollOutcome::Pending);
            }
            None => {}
        }

        // 未找到当前 agent_id：仅当主机名有效且 MAC 地址非空时，按「主机名 + MAC」联合匹配已绑定设备自动重领。
        if !hostname.eq_ignore_ascii_case("unknown") && !mac_addr.is_empty() {
            let approved_id: Option<String> = tx
                .query_row(
                    "SELECT id FROM agents
                     WHERE LOWER(hostname) = LOWER(?1)
                       AND LOWER(mac_addr) = LOWER(?2)
                       AND auth_status = 'approved'
                     ORDER BY last_seen DESC LIMIT 1",
                    params![hostname, mac_addr],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(canonical_id) = approved_id {
                tx.execute(
                    "UPDATE agents SET
                        username = CASE WHEN ?2 = '' THEN username ELSE ?2 END,
                        platform = CASE WHEN ?3 = '' THEN platform ELSE ?3 END,
                        version = CASE WHEN ?4 = '' THEN version ELSE ?4 END,
                        last_seen = ?5,
                        remote_addr = ?6
                     WHERE id = ?1",
                    params![canonical_id, username, platform, version, now, remote_addr],
                )?;
                tx.commit()?;
                return Ok(EnrollOutcome::Approved {
                    agent_id: canonical_id,
                });
            }
        }

        let pending_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM agents WHERE auth_status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        if pending_count >= 5000 {
            anyhow::bail!("待绑定终端队列已满，请先处理控制台待绑定终端");
        }

        tx.execute(
            "INSERT INTO agents(id, hostname, username, platform, version, first_seen, last_seen, rule_revision, remote_addr, auth_status, mac_addr)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?6, 0, ?7, 'pending', ?8)",
            params![
                agent_id,
                hostname,
                username,
                platform,
                version,
                now,
                remote_addr,
                mac_addr
            ],
        )?;
        tx.commit()?;
        Ok(EnrollOutcome::Pending)
    }

    /// 批量或单个更新终端绑定状态（`approved` / `rejected`）。
    pub fn set_agents_auth_status(&self, ids: &[String], status: &str) -> Result<u64> {
        if !matches!(status, "approved" | "rejected") {
            anyhow::bail!("不支持的绑定状态：{status}");
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut updated = 0usize;
        {
            let mut stmt = tx.prepare("UPDATE agents SET auth_status = ?1 WHERE id = ?2")?;
            for id in ids {
                let id = id.trim();
                if id.is_empty() {
                    continue;
                }
                updated += stmt.execute(params![status, id])?;
            }
        }
        tx.commit()?;
        Ok(updated as u64)
    }

    pub fn delete_agent(&self, agent_id: &str) -> Result<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM events WHERE agent_id = ?1", params![agent_id])?;
        tx.execute(
            "DELETE FROM agent_rule_state WHERE agent_id = ?1",
            params![agent_id],
        )?;
        tx.execute(
            "DELETE FROM agent_commands WHERE agent_id = ?1",
            params![agent_id],
        )?;
        tx.execute(
            "DELETE FROM file_keys WHERE agent_id = ?1",
            params![agent_id],
        )?;
        tx.execute("DELETE FROM agents WHERE id = ?1", params![agent_id])?;
        tx.commit()?;
        Ok(())
    }

    /// 批量或单条删除服务端告警日志（仅删除 `events` 表记录，不下发终端文件删除指令）。
    pub fn delete_events(&self, groups: &[EventDeleteTarget], ids: &[i64]) -> Result<u64> {
        if groups.is_empty() && ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut deleted = 0usize;
        if !groups.is_empty() {
            let mut stmt = tx.prepare("DELETE FROM events WHERE agent_id = ?1 AND path = ?2")?;
            for item in groups {
                let agent_id = item.agent_id.trim();
                if agent_id.is_empty() {
                    continue;
                }
                deleted += stmt.execute(params![agent_id, item.path])?;
            }
        }
        if !ids.is_empty() {
            let mut stmt = tx.prepare("DELETE FROM events WHERE id = ?1")?;
            for &id in ids {
                if id > 0 {
                    deleted += stmt.execute(params![id])?;
                }
            }
        }
        tx.commit()?;
        Ok(deleted as u64)
    }

    // ------------------------------------------------------------- events --

    pub fn events(&self, filter: &EventFilter) -> Result<(Vec<ServerEvent>, u64)> {
        let (where_sql, args) = event_where(filter);

        let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
        let offset = filter.offset.unwrap_or(0);

        let conn = self.conn()?;
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM events{where_sql}"),
            rusqlite::params_from_iter(args.iter().map(|value| value.as_ref())),
            |row| row.get(0),
        )?;

        let mut stmt = conn.prepare(&format!(
            "SELECT id, agent_id, hostname, username, rule_id, rule_name, category, severity,
                    masked, matched, file_name, path, line, column_no, snippet, event_time, received_at, file_deleted, file_encrypted,
                    occurrence_count, last_seen_at
             FROM events{where_sql}
             ORDER BY COALESCE(NULLIF(last_seen_at, 0), received_at) DESC, id DESC LIMIT ? OFFSET ?"
        ))?;
        let mut all_args: Vec<Box<dyn rusqlite::ToSql>> = args;
        all_args.push(Box::new(limit as i64));
        all_args.push(Box::new(offset as i64));
        let rows = stmt.query_map(
            rusqlite::params_from_iter(all_args.iter().map(|value| value.as_ref())),
            map_event,
        )?;
        let events = rows.collect::<Result<Vec<_>, _>>()?;
        Ok((events, total.max(0) as u64))
    }

    /// 告警列表（按「终端 + 文件」聚合）。
    ///
    /// 返回的每一行是一个文件：级别取该文件最高危的命中，`rule_count` /
    /// `hit_count` 说明它命中了多少种规则、多少处，明细走 [`Self::event_hits`]。
    /// 这样 100 个手机号也只是 1 行，而不是 100 行。
    ///
    /// 默认只统计“当前仍存在”的事件：文件被软删除（`file_deleted = 1`）后
    /// 同路径重新上报会新增活跃行，旧的历史行不应继续混进计数或当选代表行。
    pub fn event_groups(&self, filter: &EventFilter) -> Result<(Vec<EventGroup>, u64, u64)> {
        let (base_where, args) = event_where(filter);
        let where_sql = if base_where.is_empty() {
            format!(" WHERE {LIFECYCLE_SQL}")
        } else {
            format!("{base_where} AND {LIFECYCLE_SQL}")
        };
        let limit = filter.limit.unwrap_or(100).clamp(1, 1000);
        let offset = filter.offset.unwrap_or(0);
        let conn = self.conn()?;

        // 文件数（列表行数）与命中总数（底层事件数）分别统计：
        // 列表按文件展示，但用户仍需要知道底下有多少处命中。
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM (SELECT 1 FROM events{where_sql} GROUP BY agent_id, path)"
            ),
            rusqlite::params_from_iter(args.iter().map(|value| value.as_ref())),
            |row| row.get(0),
        )?;
        let hit_total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM events{where_sql}"),
            rusqlite::params_from_iter(args.iter().map(|value| value.as_ref())),
            |row| row.get(0),
        )?;

        let sql = format!(
            "WITH filtered AS (SELECT * FROM events{where_sql}),
                  agg AS (
                    SELECT agent_id, path,
                           COUNT(*) AS hit_count,
                           COUNT(DISTINCT rule_id) AS rule_count,
                           MIN(received_at) AS first_seen,
                           MAX(COALESCE(NULLIF(last_seen_at, 0), received_at)) AS last_seen,
                           SUM(occurrence_count) AS occurrences
                      FROM filtered
                     GROUP BY agent_id, path
                  ),
                  rep AS (
                    SELECT * FROM (
                      SELECT f.*, ROW_NUMBER() OVER (
                        PARTITION BY agent_id, path
                        ORDER BY {SEVERITY_RANK} DESC, f.line ASC, f.id ASC
                      ) AS rn
                        FROM filtered f
                    ) WHERE rn = 1
                  )
             SELECT rep.id, rep.agent_id, rep.hostname, rep.username, rep.rule_id, rep.rule_name,
                    rep.category, rep.severity, rep.masked, rep.matched, rep.file_name, rep.path,
                    rep.line, rep.column_no, rep.snippet, rep.received_at,
                    rep.file_deleted, rep.file_encrypted,
                    agg.hit_count, agg.rule_count, agg.first_seen, agg.last_seen, agg.occurrences
               FROM rep JOIN agg ON agg.agent_id = rep.agent_id AND agg.path = rep.path
              ORDER BY agg.last_seen DESC, rep.id DESC
              LIMIT ? OFFSET ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut all_args: Vec<Box<dyn rusqlite::ToSql>> = args;
        all_args.push(Box::new(limit as i64));
        all_args.push(Box::new(offset as i64));
        let rows = stmt.query_map(
            rusqlite::params_from_iter(all_args.iter().map(|value| value.as_ref())),
            |row| {
                let severity: String = row.get(7)?;
                let masked: String = row.get(8)?;
                let matched: String = row.get(9)?;
                let file_name: String = row.get(10)?;
                let path: String = row.get(11)?;
                Ok(EventGroup {
                    representative_id: row.get(0)?,
                    agent_id: row.get(1)?,
                    hostname: row.get(2)?,
                    username: row.get(3)?,
                    rule_id: row.get(4)?,
                    rule_name: row.get(5)?,
                    category: row.get(6)?,
                    severity: severity.parse().unwrap_or(Severity::Medium),
                    matched: if matched.is_empty() {
                        masked.clone()
                    } else {
                        matched
                    },
                    masked,
                    file_name: extract_file_name(&file_name, &path),
                    path,
                    line: row.get::<_, i64>(12)?.max(0) as usize,
                    column: row.get::<_, i64>(13)?.max(0) as usize,
                    snippet: row.get(14)?,
                    last_seen: row.get(21)?,
                    file_deleted: row.get::<_, i64>(16).unwrap_or(0) != 0,
                    file_encrypted: row.get::<_, i64>(17).unwrap_or(0) != 0,
                    hit_count: row.get::<_, i64>(18)?.max(0) as u64,
                    rule_count: row.get::<_, i64>(19)?.max(0) as u64,
                    first_seen: row.get(20)?,
                    occurrences: row.get::<_, i64>(22).unwrap_or(0).max(0) as u64,
                })
            },
        )?;
        let groups = rows.collect::<Result<Vec<_>, _>>()?;
        Ok((groups, total.max(0) as u64, hit_total.max(0) as u64))
    }

    /// 某个终端上某个文件的全部命中明细（用于列表展开）。
    ///
    /// 只返回当前活跃（未删除）的命中；文件被删除后，同路径重新上报产生的
    /// 新事件才是控制台应展示的明细。
    pub fn event_hits(&self, agent_id: &str, path: &str, limit: usize) -> Result<Vec<ServerEvent>> {
        // 列表只显示最多 2000 条明细（SQLite 单条查询上限），实际命中总数单独
        // 返回，前端据此提示“仅展示前 N 条”，避免误以为数据丢失。
        let limit = limit.clamp(1, 2000);
        let conn = self.conn()?;
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM events
                  WHERE agent_id = ?1 AND path = ?2 AND {LIFECYCLE_SQL}"
            ),
            params![agent_id.trim(), path],
            |row| row.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT id, agent_id, hostname, username, rule_id, rule_name, category, severity,
                    masked, matched, file_name, path, line, column_no, snippet, event_time, received_at, file_deleted, file_encrypted,
                    occurrence_count, last_seen_at
               FROM events
              WHERE agent_id = ?1 AND path = ?2 AND {LIFECYCLE_SQL}
              ORDER BY {SEVERITY_RANK} DESC, line ASC, id ASC
              LIMIT ?3"
        ))?;
        let rows = stmt.query_map(params![agent_id.trim(), path, limit as i64], map_event)?;
        let mut items = rows.collect::<Result<Vec<_>, _>>()?;
        if items.len() < total.max(0) as usize {
            if let Some(last) = items.last_mut() {
                last.hits_truncated = true;
            }
        }
        Ok(items)
    }

    /// 某个终端上某个文件的全部命中总数（不受 limit 截断，供前端提示）。
    pub fn event_hits_count(&self, agent_id: &str, path: &str) -> Result<usize> {
        let conn = self.read_conn()?;
        let count: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM events
                  WHERE agent_id = ?1 AND path = ?2 AND {LIFECYCLE_SQL}"
            ),
            params![agent_id.trim(), path],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// 总体概览：事件数、按级别分布、按类型分布、Agent 数。
    pub fn overview(&self) -> Result<serde_json::Value> {
        let conn = self.read_conn()?;
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        // 列表按文件聚合，概览也要给出文件数，否则「N 条告警」与列表行数对不上。
        let files: i64 = conn.query_row(
            "SELECT COUNT(*) FROM (SELECT 1 FROM events GROUP BY agent_id, path)",
            [],
            |row| row.get(0),
        )?;
        let agents: i64 = conn.query_row("SELECT COUNT(*) FROM agents", [], |row| row.get(0))?;
        let today_start = crate::util::now_ts() - 86_400;
        let today: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE received_at >= ?1",
            params![today_start],
            |row| row.get(0),
        )?;

        let mut by_severity = serde_json::Map::new();
        {
            let mut stmt =
                conn.prepare("SELECT severity, COUNT(*) FROM events GROUP BY severity")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (severity, count) = row?;
                by_severity.insert(severity, serde_json::json!(count));
            }
        }

        let mut by_category = serde_json::Map::new();
        {
            let mut stmt = conn.prepare(
                "SELECT category, COUNT(*) FROM events GROUP BY category ORDER BY 2 DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (category, count) = row?;
                by_category.insert(category, serde_json::json!(count));
            }
        }

        let mut top_rules: Vec<serde_json::Value> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT rule_id, rule_name, COUNT(*) AS c FROM events GROUP BY rule_id ORDER BY c DESC LIMIT 10",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (rule_id, rule_name, count) = row?;
                top_rules.push(serde_json::json!({
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "count": count,
                }));
            }
        }

        Ok(serde_json::json!({
            "events": events,
            "files": files,
            "agents": agents,
            "events_24h": today,
            "by_severity": by_severity,
            "by_category": by_category,
            "top_rules": top_rules,
        }))
    }

    /// 按用户聚合：一个用户（终端使用者）一行的总览。
    pub fn user_summaries(&self) -> Result<Vec<UserSummary>> {
        let conn = self.read_conn()?;
        // 用户维度 = username 非空则按 username，否则回落到 hostname。
        let mut stmt = conn.prepare(
            "SELECT
                CASE WHEN username = '' THEN hostname ELSE username END AS user_key,
                hostname,
                COUNT(*) AS events,
                SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END),
                SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END),
                SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END),
                SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END),
                MAX(received_at)
             FROM events
             GROUP BY user_key
             ORDER BY events DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UserSummary {
                user: row.get(0)?,
                hostname: row.get(1)?,
                events: row.get::<_, i64>(2)?.max(0) as u64,
                critical: row.get::<_, i64>(3)?.max(0) as u64,
                high: row.get::<_, i64>(4)?.max(0) as u64,
                medium: row.get::<_, i64>(5)?.max(0) as u64,
                low: row.get::<_, i64>(6)?.max(0) as u64,
                last_seen: row.get(7)?,
                agents: 0,
                categories: BTreeMap::new(),
            })
        })?;
        let mut summaries = rows.collect::<Result<Vec<_>, _>>()?;

        // 补上每个用户的类型分布与 Agent 数。
        let mut by_user_category: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT CASE WHEN username = '' THEN hostname ELSE username END AS user_key,
                        category, COUNT(*)
                 FROM events GROUP BY user_key, category",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (user, category, count) = row?;
                by_user_category
                    .entry(user)
                    .or_default()
                    .insert(category, count.max(0) as u64);
            }
        }
        let mut agents_by_user: BTreeMap<String, u64> = BTreeMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT CASE WHEN username = '' THEN hostname ELSE username END AS user_key, COUNT(*)
                 FROM agents GROUP BY user_key",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (user, count) = row?;
                agents_by_user.insert(user, count.max(0) as u64);
            }
        }
        for summary in &mut summaries {
            summary.categories = by_user_category.remove(&summary.user).unwrap_or_default();
            summary.agents = agents_by_user.get(&summary.user).copied().unwrap_or(0);
        }
        Ok(summaries)
    }

    /// 供筛选下拉框使用：出现过的类型、级别、主机、用户。
    pub fn facets(&self) -> Result<serde_json::Value> {
        let conn = self.read_conn()?;
        let collect = |sql: &str| -> Result<Vec<String>> {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            Ok(rows.filter_map(Result::ok).collect())
        };
        let users = collect(
            "SELECT DISTINCT CASE WHEN username = '' THEN hostname ELSE username END FROM events ORDER BY 1",
        )?;
        let hosts = collect("SELECT DISTINCT hostname FROM events ORDER BY 1")?;
        let categories =
            collect("SELECT DISTINCT category FROM events WHERE category <> '' ORDER BY 1")?;
        let severities = collect("SELECT DISTINCT severity FROM events ORDER BY 1")?;
        Ok(serde_json::json!({
            "users": users,
            "hostnames": hosts,
            "categories": categories,
            "severities": severities,
        }))
    }

    pub fn purge_events_before(&self, ts: i64) -> Result<usize> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM events WHERE received_at < ?1", params![ts])?)
    }

    /// 超过保留天数后，仅自动删除最早一天（24 小时窗口，且不越过保留截止线）的告警日志。
    pub fn purge_oldest_expired_event_day(&self, retention_days: u64) -> Result<usize> {
        self.purge_oldest_expired_event_day_at(retention_days, crate::util::now_ts())
    }

    pub fn purge_oldest_expired_event_day_at(
        &self,
        retention_days: u64,
        now_ts: i64,
    ) -> Result<usize> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = now_ts - (retention_days as i64).saturating_mul(86_400);
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let min_ts: Option<i64> = tx
            .query_row(
                "SELECT MIN(received_at) FROM events WHERE received_at < ?1",
                params![cutoff],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(min_ts) = min_ts else {
            return Ok(0);
        };
        let day_end = min_ts.saturating_add(86_400).min(cutoff);
        let removed = tx.execute(
            "DELETE FROM events WHERE received_at >= ?1 AND received_at < ?2",
            params![min_ts, day_end],
        )?;
        tx.commit()?;
        Ok(removed)
    }

    /// 清理超过保留期的辅助表（审计、规则历史、长期离线终端、过期指令、孤立密钥），
    /// 并尝试执行一次非阻塞 WAL checkpoint 回收日志空间。
    pub fn purge_expired_auxiliary_data(
        &self,
        cutoff_ts: i64,
        keep_rule_revisions: usize,
    ) -> Result<PurgeReport> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let report = purge_auxiliary_in_tx(&tx, cutoff_ts, keep_rule_revisions)?;
        tx.commit()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(report)
    }

    pub fn purge_old_data(
        &self,
        cutoff_ts: i64,
        keep_rule_revisions: usize,
    ) -> Result<PurgeReport> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let events = tx.execute(
            "DELETE FROM events WHERE received_at < ?1",
            params![cutoff_ts],
        )?;
        let mut report = purge_auxiliary_in_tx(&tx, cutoff_ts, keep_rule_revisions)?;
        report.events = events;
        tx.commit()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(report)
    }

    /// 管理员发起「删除/加密/解密敏感文件」指令：根据告警记录下发到对应客户端。
    pub fn enqueue_file_action(
        &self,
        event_id: i64,
        action: &str,
        actor: &str,
    ) -> Result<AgentCommand> {
        if !matches!(action, "delete_file" | "encrypt_file" | "decrypt_file") {
            anyhow::bail!("不支持的文件操作指令：{action}");
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT agent_id, path, file_deleted, file_encrypted FROM events WHERE id = ?1",
                params![event_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((agent_id, target_path, file_deleted, file_encrypted)) = row else {
            anyhow::bail!("告警记录 {event_id} 不存在");
        };
        if target_path.trim().is_empty() {
            anyhow::bail!("该告警缺少文件路径，无法下发指令");
        }
        if file_deleted != 0 {
            anyhow::bail!("该文件已标记为删除");
        }
        if action == "encrypt_file" && file_encrypted != 0 {
            anyhow::bail!("该文件已加密");
        }
        if action == "decrypt_file" && file_encrypted == 0 {
            anyhow::bail!("该文件尚未加密，无需解密");
        }

        // 同一终端的同一个目标文件只允许存在一个未完成的文件操作指令。
        // 否则加密与删除可能同时挂起：删除先执行会报成功（文件已不在），
        // 但加密出来的 .dsenc 密文仍会留在磁盘上；加密先执行再删除时
        // 删除指令会因原明文不存在而“成功”但密文未清理。
        let conflicting: Option<(i64, String, String, i64, i64)> = tx
            .query_row(
                "SELECT id, action, payload, created_at, updated_at FROM agent_commands
                 WHERE agent_id = ?1 AND target_path = ?2 AND status = 'pending'
                   AND action IN ('delete_file', 'encrypt_file', 'decrypt_file')
                 LIMIT 1",
                params![agent_id, target_path],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        if let Some((id, existing_action, payload, created_at, updated_at)) = conflicting {
            if existing_action == action {
                tx.commit()?;
                return Ok(AgentCommand {
                    id,
                    agent_id,
                    action: action.to_string(),
                    target_path,
                    payload,
                    status: "pending".to_string(),
                    message: String::new(),
                    created_at,
                    updated_at,
                });
            }
            anyhow::bail!(
                "该文件已有待执行的 {} 指令，请等待其完成后再操作",
                existing_action
            );
        }

        let now = crate::util::now_ts();
        let payload = match action {
            "encrypt_file" => {
                // 同一终端+路径若已有托管密钥则复用：重复下发加密指令（或回执
                // 丢失后的重试）不能生成新密钥覆盖旧值，否则旧的 .dsenc 永远解不开。
                let existing_key: Option<String> = tx
                    .query_row(
                        "SELECT key_b64 FROM file_keys WHERE agent_id = ?1 AND path = ?2",
                        params![agent_id, target_path],
                        |row| row.get(0),
                    )
                    .optional()?;
                match existing_key {
                    Some(key) => key,
                    None => {
                        let key_b64 = crate::crypto::generate_key_b64();
                        tx.execute(
                            "INSERT INTO file_keys(agent_id, path, key_b64, updated_at)
                             VALUES(?1, ?2, ?3, ?4)
                             ON CONFLICT(agent_id, path) DO UPDATE SET
                                key_b64 = excluded.key_b64,
                                updated_at = excluded.updated_at",
                            params![agent_id, target_path, key_b64, now],
                        )?;
                        key_b64
                    }
                }
            }
            "decrypt_file" => tx
                .query_row(
                    "SELECT key_b64 FROM file_keys WHERE agent_id = ?1 AND path = ?2",
                    params![agent_id, target_path],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(|| anyhow::anyhow!("未找到该文件在服务端托管的解密密钥"))?,
            _ => String::new(),
        };

        let cmd = insert_command_tx(&tx, &agent_id, action, &target_path, &payload, actor)?;
        tx.commit()?;
        Ok(cmd)
    }

    /// 管理员发起「删除敏感文件」指令：根据告警记录下发到对应客户端。
    pub fn enqueue_delete_file(&self, event_id: i64, actor: &str) -> Result<AgentCommand> {
        self.enqueue_file_action(event_id, "delete_file", actor)
    }

    /// 管理员发起「停止」或「卸载」终端指令。
    pub fn enqueue_agent_command(
        &self,
        agent_id: &str,
        action: &str,
        actor: &str,
    ) -> Result<AgentCommand> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            anyhow::bail!("agent_id 不能为空");
        }
        if !matches!(action, "stop" | "uninstall") {
            anyhow::bail!("不支持的终端控制指令：{action}");
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM agents WHERE id = ?1",
                params![agent_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            anyhow::bail!("终端 {agent_id} 不存在");
        }
        // 同类 pending 指令去重：按 (id DESC) 取最近一条，避免历史多条
        // pending 同时存在时反复返回最旧那条。
        let existing: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT id, created_at, updated_at FROM agent_commands
                 WHERE agent_id = ?1 AND action = ?2 AND status = 'pending'
                 ORDER BY id DESC
                 LIMIT 1",
                params![agent_id, action],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((id, created_at, updated_at)) = existing {
            tx.commit()?;
            return Ok(AgentCommand {
                id,
                agent_id: agent_id.to_string(),
                action: action.to_string(),
                target_path: String::new(),
                payload: String::new(),
                status: "pending".to_string(),
                message: String::new(),
                created_at,
                updated_at,
            });
        }
        let cmd = insert_command_tx(&tx, agent_id, action, "", "", actor)?;
        tx.commit()?;
        Ok(cmd)
    }

    /// 客户端拉取属于本机的待执行指令。
    pub fn pending_commands_for_agent(&self, agent_id: &str) -> Result<Vec<AgentCommand>> {
        let now = crate::util::now_ts();
        // 认领后超过 CLAIM_RETRY_SECS 仍未回执，才允许重新下发：
        // 客户端每 10 秒轮询一次，没有认领标记时一条大文件加密指令会被
        // 重复拉取、重复执行。
        let retry_before = now - CLAIM_RETRY_SECS;
        let commands = {
            let conn = self.read_conn()?;
            let mut stmt = conn.prepare(
                "SELECT id, agent_id, action, target_path, payload, status, message, created_at, updated_at
                 FROM agent_commands
                 WHERE agent_id = ?1 AND status = 'pending'
                   AND (claimed_at = 0 OR claimed_at < ?2)
                   AND (expires_at = 0 OR expires_at > ?3)
                 ORDER BY id ASC LIMIT 50",
            )?;
            let rows = stmt.query_map(params![agent_id.trim(), retry_before, now], |row| {
                Ok(AgentCommand {
                    id: row.get(0)?,
                    agent_id: row.get(1)?,
                    action: row.get(2)?,
                    target_path: row.get(3)?,
                    payload: row.get(4)?,
                    status: row.get(5)?,
                    message: row.get(6)?,
                    created_at: row.get(7)?,
                    updated_at: row.get(8)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if commands.is_empty() {
            return Ok(commands);
        }
        let conn = self.conn()?;
        for command in &commands {
            conn.execute(
                "UPDATE agent_commands SET claimed_at = ?1 WHERE id = ?2",
                params![now, command.id],
            )?;
        }
        Ok(commands)
    }

    /// 查询某终端在服务端已上报且未标记删除的文件状态，供客户端启动时同步防重传。
    ///
    /// 支持分页：`limit` 为单页条数（含 0 表示不限制），`offset` 为偏移。
    /// 命中数量大的终端一次全量返回会超过客户端 8 MiB 响应上限，导致还原
    /// 防重传彻底失效，因此提供游标分页。
    pub fn agent_reported_state_page(
        &self,
        agent_id: &str,
        limit: Option<usize>,
        offset: usize,
    ) -> Result<Vec<AgentReportedItem>> {
        let conn = self.conn()?;
        let limit = limit.map(|value| value.clamp(1, 5000) as i64).unwrap_or(-1);
        let offset = offset.min(i64::MAX as usize) as i64;
        let mut stmt = conn.prepare(
            "SELECT path, rule_id, match_hash
             FROM events
             WHERE agent_id = ?1 AND file_deleted = 0 AND path != ''
             ORDER BY id ASC
             LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![agent_id.trim(), limit, offset], |row| {
            Ok(AgentReportedItem {
                path: row.get(0)?,
                rule_id: row.get(1)?,
                match_hash: row.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// 兼容旧调用：返回该终端全部已上报状态（无分页）。
    pub fn agent_reported_state(&self, agent_id: &str) -> Result<Vec<AgentReportedItem>> {
        self.agent_reported_state_page(agent_id, None, 0)
    }

    /// 客户端回传指令执行结果；若删除成功则将该终端对应路径的告警标记为已删除。
    ///
    /// 终态（`done`/`failed`）不可被后到的回执覆盖；但 `done` 的指令若因
    /// 客户端回执丢失被重新下发，兼容处理见 [`Self::pending_commands_for_agent`]。
    pub fn ack_command(
        &self,
        agent_id: &str,
        command_id: i64,
        status: &str,
        message: &str,
    ) -> Result<()> {
        let status = match status {
            "done" => "done",
            _ => "failed",
        };
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target: Option<(String, String, String, i64)> = tx
            .query_row(
                "SELECT action, target_path, status, created_at FROM agent_commands WHERE id = ?1 AND agent_id = ?2",
                params![command_id, agent_id.trim()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((action, target_path, current_status, created_at)) = target else {
            tx.commit()?;
            return Ok(());
        };
        // 终态不可覆盖：重复执行（或回执重发）时，后到的 failed 不能把
        // 已经成功的 done 改成失败，否则审计记录会自相矛盾。
        if current_status != "pending" {
            tracing::debug!(
                command_id,
                status = %current_status,
                "指令已是终态，忽略重复回执"
            );
            tx.commit()?;
            return Ok(());
        }
        let now = crate::util::now_ts();
        let updated = tx.execute(
            "UPDATE agent_commands SET status = ?1, message = ?2, updated_at = ?3
              WHERE id = ?4 AND status = 'pending'",
            params![status, message.trim(), now, command_id],
        )?;
        if updated == 0 {
            tx.commit()?;
            return Ok(());
        }
        if status == "done" {
            // 文件状态按路径匹配；只更新当前未删除的活跃行，避免误伤历史
            // 已删除记录（同路径后来重新上报产生的新行）。
            let _ = created_at;
            match action.as_str() {
                "delete_file" => {
                    tx.execute(
                        "UPDATE events SET file_deleted = 1 WHERE agent_id = ?1 AND path = ?2 AND file_deleted = 0",
                        params![agent_id.trim(), target_path],
                    )?;
                }
                "encrypt_file" => {
                    tx.execute(
                        "UPDATE events SET file_encrypted = 1 WHERE agent_id = ?1 AND path = ?2 AND file_deleted = 0",
                        params![agent_id.trim(), target_path],
                    )?;
                }
                "decrypt_file" => {
                    tx.execute(
                        "UPDATE events SET file_encrypted = 0 WHERE agent_id = ?1 AND path = ?2 AND file_deleted = 0",
                        params![agent_id.trim(), target_path],
                    )?;
                }
                _ => {}
            }
        }
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------- admin_users --

    /// 初始化默认管理员（admin / admin123）并同步配置文件中的多管理员账号。
    pub fn ensure_default_admin(
        &self,
        configured: &[crate::server::config::AdminAccountConfig],
        legacy_hash: &str,
    ) -> Result<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = crate::util::now_ts();

        for account in configured {
            let username = account.username.trim();
            if username.is_empty() {
                continue;
            }
            let hash = if !account.password_hash.trim().is_empty() {
                account.password_hash.trim().to_string()
            } else if !account.password.is_empty() {
                crate::server::auth::hash_password(&account.password)
            } else {
                continue;
            };
            tx.execute(
                "INSERT INTO admin_users(username, password_hash, created_at) VALUES(?1, ?2, ?3)
                 ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
                params![username, hash, now],
            )?;
        }

        let count: i64 = tx.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
        if count == 0 {
            let hash = if !legacy_hash.trim().is_empty() {
                legacy_hash.trim().to_string()
            } else {
                crate::server::auth::hash_password("admin123")
            };
            tx.execute(
                "INSERT INTO admin_users(username, password_hash, created_at) VALUES('admin', ?1, ?2)",
                params![hash, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn verify_admin(&self, username: &str, password: &str) -> bool {
        let hash: Option<String> = {
            let Ok(conn) = self.read_conn() else {
                return false;
            };
            conn.query_row(
                "SELECT password_hash FROM admin_users WHERE username = ?1",
                params![username.trim()],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
        };
        hash.is_some_and(|h| crate::server::auth::verify_password(password, &h))
    }

    pub fn list_admins(&self) -> Result<Vec<AdminUser>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT username, created_at FROM admin_users ORDER BY created_at ASC, username ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AdminUser {
                username: row.get(0)?,
                created_at: row.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn upsert_admin(&self, username: &str, password: &str) -> Result<()> {
        let username = username.trim();
        if username.is_empty() || username.len() > 64 {
            anyhow::bail!("用户名长度需在 1~64 个字符之间");
        }
        if password.len() < 4 {
            anyhow::bail!("密码长度至少为 4 位");
        }
        let hash = crate::server::auth::hash_password(password);
        let conn = self.conn()?;
        let now = crate::util::now_ts();
        conn.execute(
            "INSERT INTO admin_users(username, password_hash, created_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
            params![username, hash, now],
        )?;
        Ok(())
    }

    pub fn delete_admin(&self, username: &str) -> Result<()> {
        let username = username.trim();
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM admin_users", [], |r| r.get(0))?;
        if count <= 1 {
            anyhow::bail!("至少保留一个管理员账号，无法删除最后一个管理员");
        }
        let affected = tx.execute(
            "DELETE FROM admin_users WHERE username = ?1",
            params![username],
        )?;
        if affected == 0 {
            anyhow::bail!("管理员账号 {username} 不存在");
        }
        tx.commit()?;
        Ok(())
    }
}

/// 一次保留期清理的结果。
#[derive(Debug, Clone, Copy, Default)]
pub struct PurgeReport {
    pub events: usize,
    pub audit: usize,
    pub rule_sets: usize,
    pub agents: usize,
}

impl PurgeReport {
    pub fn total(&self) -> usize {
        self.events + self.audit + self.rule_sets + self.agents
    }
}

/// 由过滤条件生成 `WHERE` 子句与绑定参数。
///
/// 逐条查询（`events`）与按文件聚合（`event_groups`）共用同一套过滤语义，
/// 避免两处条件漂移导致「列表里筛出来的条数和明细对不上」。
fn event_where(filter: &EventFilter) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    if !filter.user.trim().is_empty() {
        clauses.push("(username = ? OR hostname = ?)".to_string());
        args.push(Box::new(filter.user.trim().to_string()));
        args.push(Box::new(filter.user.trim().to_string()));
    }
    if !filter.hostname.trim().is_empty() {
        clauses.push("hostname = ?".to_string());
        args.push(Box::new(filter.hostname.trim().to_string()));
    }
    if !filter.category.trim().is_empty() {
        clauses.push("category = ?".to_string());
        args.push(Box::new(filter.category.trim().to_string()));
    }
    if !filter.severity.trim().is_empty() {
        // 支持 "high" 单值，也支持 "high,critical" 多选。
        let values: Vec<String> = filter
            .severity
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect();
        if !values.is_empty() {
            let placeholders = values.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            clauses.push(format!("severity IN ({placeholders})"));
            for value in values {
                args.push(Box::new(value));
            }
        }
    }
    if !filter.rule_id.trim().is_empty() {
        clauses.push("rule_id = ?".to_string());
        args.push(Box::new(filter.rule_id.trim().to_string()));
    }
    if !filter.q.trim().is_empty() {
        clauses.push(
            "(masked LIKE ? ESCAPE '\\' OR matched LIKE ? ESCAPE '\\' OR file_name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR snippet LIKE ? ESCAPE '\\' OR rule_name LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\')"
                .to_string(),
        );
        let mut escaped = String::with_capacity(filter.q.trim().len());
        for ch in filter.q.trim().chars() {
            if matches!(ch, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        let pattern = format!("%{escaped}%");
        for _ in 0..8 {
            args.push(Box::new(pattern.clone()));
        }
    }
    if let Some(since) = filter.since {
        clauses.push("received_at >= ?".to_string());
        args.push(Box::new(since));
    }
    if let Some(until) = filter.until {
        clauses.push("received_at <= ?".to_string());
        args.push(Box::new(until));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    (where_sql, args)
}

fn extract_file_name(file_name: &str, path: &str) -> String {
    let trimmed = file_name.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    path.trim()
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
        .to_string()
}

fn map_event(row: &Row<'_>) -> rusqlite::Result<ServerEvent> {
    let severity: String = row.get(7)?;
    let masked: String = row.get(8)?;
    let matched: String = row.get(9)?;
    let file_name: String = row.get(10)?;
    let path: String = row.get(11)?;
    Ok(ServerEvent {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        hostname: row.get(2)?,
        username: row.get(3)?,
        rule_id: row.get(4)?,
        rule_name: row.get(5)?,
        category: row.get(6)?,
        severity: severity.parse().unwrap_or(Severity::Medium),
        matched: if matched.is_empty() {
            masked.clone()
        } else {
            matched
        },
        masked,
        file_name: extract_file_name(&file_name, &path),
        path,
        line: row.get::<_, i64>(12)?.max(0) as usize,
        column: row.get::<_, i64>(13)?.max(0) as usize,
        snippet: row.get(14)?,
        event_time: row.get(15)?,
        received_at: row.get(16)?,
        file_deleted: row.get::<_, i64>(17).unwrap_or(0) != 0,
        file_encrypted: row.get::<_, i64>(18).unwrap_or(0) != 0,
        occurrence_count: row.get::<_, i64>(19).unwrap_or(1).max(1) as u64,
        hits_truncated: false,
    })
}

fn purge_auxiliary_in_tx(
    tx: &rusqlite::Transaction<'_>,
    cutoff_ts: i64,
    keep_rule_revisions: usize,
) -> Result<PurgeReport> {
    let audit = tx.execute("DELETE FROM audit_log WHERE at < ?1", params![cutoff_ts])?;

    let keep = keep_rule_revisions.max(1) as i64;
    let boundary: Option<i64> = tx
        .query_row(
            "SELECT revision FROM rule_sets ORDER BY revision DESC LIMIT 1 OFFSET ?1",
            params![keep - 1],
            |row| row.get(0),
        )
        .optional()?;
    let rule_sets = match boundary {
        Some(boundary) => tx.execute(
            "DELETE FROM rule_sets WHERE revision < ?1",
            params![boundary],
        )?,
        None => 0,
    };

    let agents = tx.execute(
        "DELETE FROM agents WHERE last_seen < ?1",
        params![cutoff_ts],
    )?;
    if agents > 0 {
        tx.execute(
            "DELETE FROM agent_rule_state WHERE agent_id NOT IN (SELECT id FROM agents)",
            [],
        )?;
    }
    if let Err(error) = tx.execute(
        "DELETE FROM agent_commands
          WHERE (status != 'pending' AND updated_at < ?1)
             OR (status = 'pending' AND expires_at > 0 AND expires_at < ?2)",
        params![cutoff_ts, crate::util::now_ts()],
    ) {
        tracing::warn!(error = %error, "清理历史远程指令失败");
    }
    if let Err(error) = tx.execute(
        "DELETE FROM file_keys
          WHERE agent_id NOT IN (SELECT id FROM agents)",
        [],
    ) {
        tracing::warn!(error = %error, "清理历史文件密钥失败");
    }
    Ok(PurgeReport {
        events: 0,
        audit,
        rule_sets,
        agents,
    })
}

#[allow(clippy::too_many_arguments)]
fn touch_agent_in_tx(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
    hostname: &str,
    username: &str,
    platform: &str,
    version: &str,
    remote_addr: &str,
    now: i64,
) -> Result<()> {
    let agent_id = if agent_id.trim().is_empty() {
        format!("legacy-{}", crate::util::sha256_hex_str(hostname.trim()))
    } else {
        agent_id.trim().to_string()
    };
    let hostname = if hostname.trim().is_empty() {
        "unknown".to_string()
    } else {
        hostname.trim().to_string()
    };
    tx.execute(
        "INSERT INTO agents(id, hostname, username, platform, version, first_seen, last_seen, rule_revision, remote_addr)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?6, 0, ?7)
         ON CONFLICT(id) DO UPDATE SET
            hostname = excluded.hostname,
            username = CASE WHEN excluded.username = '' THEN agents.username ELSE excluded.username END,
            platform = CASE WHEN excluded.platform = '' THEN agents.platform ELSE excluded.platform END,
            version = CASE WHEN excluded.version = '' THEN agents.version ELSE excluded.version END,
            last_seen = excluded.last_seen,
            remote_addr = excluded.remote_addr",
        params![
            agent_id,
            hostname,
            username.trim(),
            platform.trim(),
            version.trim(),
            now,
            remote_addr,
        ],
    )?;
    Ok(())
}

fn ingest_in_tx(
    tx: &rusqlite::Transaction<'_>,
    batch: &IncomingBatch,
    remote_addr: &str,
    now: i64,
) -> Result<usize> {
    let agent_id = if batch.agent_id.trim().is_empty() {
        format!(
            "legacy-{}",
            crate::util::sha256_hex_str(batch.hostname.trim())
        )
    } else {
        batch.agent_id.trim().to_string()
    };
    let hostname = if batch.hostname.trim().is_empty() {
        "unknown".to_string()
    } else {
        batch.hostname.trim().to_string()
    };
    let username = batch.username.trim().to_string();

    tx.execute(
        "INSERT INTO agents(id, hostname, username, platform, version, first_seen, last_seen, rule_revision, remote_addr)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
            hostname = excluded.hostname,
            username = CASE WHEN excluded.username = '' THEN agents.username ELSE excluded.username END,
            platform = CASE WHEN excluded.platform = '' THEN agents.platform ELSE excluded.platform END,
            version = CASE WHEN excluded.version = '' THEN agents.version ELSE excluded.version END,
            last_seen = excluded.last_seen,
            rule_revision = MAX(agents.rule_revision, excluded.rule_revision),
            remote_addr = excluded.remote_addr",
        params![
            agent_id,
            hostname,
            username,
            batch.platform.trim(),
            batch.version.trim(),
            now,
            batch.rule_revision.max(0),
            remote_addr,
        ],
    )?;

    let mut inserted = 0usize;
    let mut update_stmt = tx.prepare_cached(
        "UPDATE events
            SET last_seen_at = ?1,
                occurrence_count = occurrence_count + 1,
                rule_name = ?2,
                category = ?3,
                severity = ?4,
                masked = ?5,
                matched = ?6,
                snippet = ?7,
                line = ?8,
                column_no = ?9,
                event_time = ?10,
                hostname = ?11,
                username = ?12,
                file_name = ?13,
                file_encrypted = 0
          WHERE id = (
                SELECT id FROM events
                 WHERE agent_id = ?14 AND path = ?15 AND rule_id = ?16
                   AND match_hash = ?17 AND file_deleted = 0
                 ORDER BY id DESC LIMIT 1
          )",
    )?;
    let mut insert_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO events(
            agent_id, hostname, username, rule_id, rule_name, category, severity,
            masked, matched, file_name, path, line, column_no, snippet, match_hash,
            event_time, received_at, last_seen_at, occurrence_count
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17, 1)",
    )?;
    for finding in &batch.findings {
        let severity = finding
            .severity
            .trim()
            .parse::<Severity>()
            .unwrap_or(Severity::Medium);
        let masked = finding.masked.trim();
        let matched = if finding.matched.trim().is_empty() {
            masked
        } else {
            finding.matched.trim()
        };
        let path = finding.path.trim();
        let file_name = extract_file_name(&finding.file_name, path);
        let match_hash = if finding.match_hash.trim().is_empty() {
            crate::util::sha256_hex_str(&format!("{}|{}|{}", finding.rule_id, masked, path))
        } else {
            finding.match_hash.trim().to_string()
        };
        let line = finding.line.max(0);
        let column = finding.column.max(0);
        let event_time = finding.time.trim();

        let updated = if path.is_empty() {
            0
        } else {
            update_stmt.execute(params![
                now,
                finding.rule_name.trim(),
                finding.category.trim(),
                severity.as_str(),
                masked,
                matched,
                finding.snippet.trim(),
                line,
                column,
                event_time,
                hostname,
                username,
                file_name,
                agent_id,
                path,
                finding.rule_id.trim(),
                match_hash,
            ])?
        };
        if updated > 0 {
            continue;
        }
        let changed = insert_stmt.execute(params![
            agent_id,
            hostname,
            username,
            finding.rule_id.trim(),
            finding.rule_name.trim(),
            finding.category.trim(),
            severity.as_str(),
            masked,
            matched,
            file_name,
            path,
            line,
            column,
            finding.snippet.trim(),
            match_hash,
            event_time,
            now,
        ])?;
        inserted += changed;
    }
    Ok(inserted)
}

fn insert_command_tx(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
    action: &str,
    target_path: &str,
    payload: &str,
    actor: &str,
) -> Result<AgentCommand> {
    let now = crate::util::now_ts();
    let expires_at = now + COMMAND_TTL_SECS;
    tx.execute(
        "INSERT INTO agent_commands(agent_id, action, target_path, payload, status, message,
                                     created_by, created_at, updated_at, claimed_at, expires_at)
         VALUES(?1, ?2, ?3, ?4, 'pending', '', ?5, ?6, ?6, 0, ?7)",
        params![
            agent_id,
            action,
            target_path,
            payload,
            actor,
            now,
            expires_at
        ],
    )?;
    let id = tx.last_insert_rowid();
    let detail = if target_path.is_empty() {
        format!("agent={agent_id}")
    } else {
        format!("agent={agent_id} path={target_path}")
    };
    tx.execute(
        "INSERT INTO audit_log(at, actor, action, detail) VALUES(?1, ?2, ?3, ?4)",
        params![now, actor, action, detail],
    )?;
    Ok(AgentCommand {
        id,
        agent_id: agent_id.to_string(),
        action: action.to_string(),
        target_path: target_path.to_string(),
        payload: payload.to_string(),
        status: "pending".to_string(),
        message: String::new(),
        created_at: now,
        updated_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_finding(rule_id: &str, severity: &str, path: &str, hash: &str) -> IncomingFinding {
        IncomingFinding {
            rule_id: rule_id.to_string(),
            rule_name: rule_id.to_string(),
            category: "identity".to_string(),
            severity: severity.to_string(),
            masked: "***".to_string(),
            matched: "***".to_string(),
            file_name: String::new(),
            path: path.to_string(),
            line: 1,
            column: 1,
            snippet: "snip".to_string(),
            match_hash: hash.to_string(),
            time: "2026-12-03T00:00:00Z".to_string(),
        }
    }

    /// 列表按「终端 + 文件」聚合：一个文件命中 4 种规则只占 1 行，
    /// 但明细仍能取到 4 条（100 个手机号不会刷出 100 行）。
    #[test]
    fn event_groups_collapse_hits_per_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ServerStore::open(&dir.path().join("srv.db"))?;
        let batch = IncomingBatch {
            agent_id: "agent-1".to_string(),
            hostname: "host-1".to_string(),
            username: "user-1".to_string(),
            platform: "linux".to_string(),
            version: "0.3.2".to_string(),
            rule_revision: 0,
            findings: vec![
                mk_finding("cn_id_card", "high", "/tmp/leak.txt", "h1"),
                mk_finding("cn_mobile", "medium", "/tmp/leak.txt", "h2"),
                mk_finding("email", "medium", "/tmp/leak.txt", "h3"),
                mk_finding("private_key", "critical", "/tmp/leak.txt", "h4"),
                mk_finding("cn_id_card", "high", "/tmp/other.txt", "h5"),
            ],
        };
        assert_eq!(store.ingest(&batch, "127.0.0.1")?, 5);

        let (groups, total, hits_total) = store.event_groups(&EventFilter::default())?;
        assert_eq!(total, 2, "两个文件应聚合成两行，而不是五行");
        assert_eq!(hits_total, 5, "底层仍是 5 条命中");

        let leak = groups
            .iter()
            .find(|group| group.path == "/tmp/leak.txt")
            .unwrap();
        assert_eq!(leak.hit_count, 4, "该文件命中 4 处");
        assert_eq!(leak.rule_count, 4, "覆盖 4 种规则");
        assert_eq!(leak.severity, Severity::Critical, "列表级别取最高危");
        assert_eq!(leak.rule_id, "private_key", "代表行应为最高危那条");
        assert!(leak.file_name.ends_with("leak.txt"), "{}", leak.file_name);

        let other = groups
            .iter()
            .find(|group| group.path == "/tmp/other.txt")
            .unwrap();
        assert_eq!(other.rule_count, 1);
        assert_eq!(other.hit_count, 1);

        let hits = store.event_hits("agent-1", "/tmp/leak.txt", 100)?;
        assert_eq!(hits.len(), 4, "明细应取到全部 4 条命中");
        assert_eq!(hits[0].severity, Severity::Critical, "明细按级别降序");
        Ok(())
    }

    /// 指令队列：拉取即认领（不重复下发）、过期不下发、终态不可被覆盖。
    #[test]
    fn pending_commands_are_claimed_once_and_respect_ttl() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ServerStore::open(&dir.path().join("srv.db"))?;
        store.touch_agent("agent-1", "host-1", "u1", "linux", "0.3.2", "127.0.0.1")?;
        let cmd = store.enqueue_agent_command("agent-1", "stop", "admin")?;

        let first = store.pending_commands_for_agent("agent-1")?;
        assert_eq!(first.len(), 1, "首次拉取应下发指令");
        assert_eq!(first[0].id, cmd.id);
        assert!(
            store.pending_commands_for_agent("agent-1")?.is_empty(),
            "已认领的指令不应在 10 秒轮询里重复下发"
        );

        store.ack_command("agent-1", cmd.id, "done", "ok")?;
        assert!(store.pending_commands_for_agent("agent-1")?.is_empty());

        // 重复/迟到的失败回执不能把 done 改回 failed。
        store.ack_command("agent-1", cmd.id, "failed", "late")?;
        let status: String = store.conn()?.query_row(
            "SELECT status FROM agent_commands WHERE id = ?1",
            params![cmd.id],
            |row| row.get(0),
        )?;
        assert_eq!(status, "done", "终态不应被后到的回执覆盖");

        // 过期指令不再下发（离线终端不该执行很久以前的删除动作）。
        let expired = store.enqueue_agent_command("agent-1", "uninstall", "admin")?;
        store.conn()?.execute(
            "UPDATE agent_commands SET expires_at = ?1 WHERE id = ?2",
            params![crate::util::now_ts() - 10, expired.id],
        )?;
        assert!(
            store.pending_commands_for_agent("agent-1")?.is_empty(),
            "过期指令不应下发"
        );
        Ok(())
    }

    /// 回归：旧库的 `UNIQUE(..., received_at)` 必须被迁移掉，
    /// 且历史上跨秒产生的重复行要收敛成一条，否则部分唯一索引建不起来。
    #[test]
    fn migrates_legacy_events_unique_constraint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path)?;
            conn.execute_batch(
                r#"
                CREATE TABLE events (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id      TEXT NOT NULL,
                    hostname      TEXT NOT NULL,
                    username      TEXT NOT NULL DEFAULT '',
                    rule_id       TEXT NOT NULL,
                    rule_name     TEXT NOT NULL,
                    category      TEXT NOT NULL DEFAULT '',
                    severity      TEXT NOT NULL,
                    masked        TEXT NOT NULL DEFAULT '',
                    matched       TEXT NOT NULL DEFAULT '',
                    file_name     TEXT NOT NULL DEFAULT '',
                    path          TEXT NOT NULL DEFAULT '',
                    line          INTEGER NOT NULL DEFAULT 0,
                    column_no     INTEGER NOT NULL DEFAULT 0,
                    snippet       TEXT NOT NULL DEFAULT '',
                    match_hash    TEXT NOT NULL DEFAULT '',
                    event_time    TEXT NOT NULL DEFAULT '',
                    received_at   INTEGER NOT NULL,
                    file_deleted  INTEGER NOT NULL DEFAULT 0,
                    file_encrypted INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(agent_id, rule_id, match_hash, received_at)
                );
                INSERT INTO events(agent_id, hostname, rule_id, rule_name, severity, masked, path, match_hash, received_at)
                VALUES ('a1','h1','r1','R1','high','m','/tmp/a.txt','h1',100),
                       ('a1','h1','r1','R1','high','m','/tmp/a.txt','h1',200);
                "#,
            )?;
        }

        let store = ServerStore::open(&path)?;
        let (events, total) = store.events(&EventFilter::default())?;
        assert_eq!(total, 1, "跨秒重复的历史行应收敛成一条");
        assert_eq!(events[0].occurrence_count, 1);

        // 迁移后仍能正常累加，说明新表结构与去重逻辑都生效。
        let batch = IncomingBatch {
            agent_id: "a1".to_string(),
            hostname: "h1".to_string(),
            username: String::new(),
            platform: String::new(),
            version: String::new(),
            rule_revision: 0,
            findings: vec![mk_finding("r1", "high", "/tmp/a.txt", "h1")],
        };
        assert_eq!(store.ingest(&batch, "127.0.0.1")?, 0);
        let (events, total) = store.events(&EventFilter::default())?;
        assert_eq!(total, 1);
        assert_eq!(events[0].occurrence_count, 2);
        Ok(())
    }

    /// 回归：同一文件的多条规则曾因「按路径收敛」只留最高危一条，
    /// 后来的更高危命中（私钥）也会被丢弃。现在必须逐条保留。
    #[test]
    fn ingest_keeps_every_rule_per_file_and_accumulates_repeats() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ServerStore::open(&dir.path().join("srv.db"))?;
        let batch = IncomingBatch {
            agent_id: "agent-1".to_string(),
            hostname: "host-1".to_string(),
            username: "user-1".to_string(),
            platform: "linux".to_string(),
            version: "0.3.2".to_string(),
            rule_revision: 1,
            findings: vec![
                mk_finding("cn_id_card", "high", "/tmp/a.txt", "h-id"),
                mk_finding("cn_mobile", "medium", "/tmp/a.txt", "h-mobile"),
                mk_finding("private_key", "critical", "/tmp/a.txt", "h-key"),
            ],
        };
        assert_eq!(
            store.ingest(&batch, "127.0.0.1")?,
            3,
            "三条不同规则都应入库"
        );

        let (events, total) = store.events(&EventFilter::default())?;
        assert_eq!(total, 3, "同一文件不应被收敛成一条");
        assert!(
            events
                .iter()
                .any(|event| event.rule_id == "private_key" && event.severity == Severity::Critical),
            "critical 命中不能被丢弃"
        );

        // 重复上报同一批：不新增事件行，只累加出现次数。
        assert_eq!(
            store.ingest(&batch, "127.0.0.1")?,
            0,
            "重复上报不应新增事件"
        );
        let (events, total) = store.events(&EventFilter::default())?;
        assert_eq!(total, 3);
        assert!(
            events.iter().all(|event| event.occurrence_count == 2),
            "重复上报应累加 occurrence_count：{:?}",
            events
                .iter()
                .map(|event| (event.rule_id.clone(), event.occurrence_count))
                .collect::<Vec<_>>()
        );

        // 文件标记删除后，同路径再次出现应能产生新事件。
        let cmd = store.enqueue_delete_file(events[0].id, "admin")?;
        store.ack_command("agent-1", cmd.id, "done", "deleted")?;
        assert_eq!(
            store.ingest(&batch, "127.0.0.1")?,
            3,
            "删除后重新出现应重新入库"
        );
        assert_eq!(store.events(&EventFilter::default())?.1, 6);
        Ok(())
    }
}
