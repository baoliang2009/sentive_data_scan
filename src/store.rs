use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

use crate::config::{ensure_private_dir, secure_file};
use crate::model::{Finding, ScanSummary, Severity, StoredFinding};
use crate::util::{now_ts, path_to_key};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS files (
    path          TEXT PRIMARY KEY,
    size          INTEGER NOT NULL,
    mtime         INTEGER NOT NULL,
    content_hash  TEXT,
    last_scanned  INTEGER NOT NULL,
    status        TEXT NOT NULL DEFAULT 'scanned'
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    path          TEXT NOT NULL,
    rule_id       TEXT NOT NULL,
    rule_name     TEXT NOT NULL,
    category      TEXT NOT NULL,
    severity      TEXT NOT NULL,
    masked        TEXT NOT NULL,
    match_hash    TEXT NOT NULL,
    line          INTEGER NOT NULL,
    column_no     INTEGER NOT NULL DEFAULT 1,
    snippet       TEXT NOT NULL,
    raw_match     TEXT,
    detected_at   INTEGER NOT NULL,
    acknowledged  INTEGER NOT NULL DEFAULT 0,
    UNIQUE(path, rule_id, match_hash)
);

CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_path ON findings(path);
CREATE INDEX IF NOT EXISTS idx_findings_ack ON findings(acknowledged);

CREATE TABLE IF NOT EXISTS scan_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER NOT NULL,
    roots         TEXT NOT NULL,
    files_scanned INTEGER NOT NULL,
    files_skipped INTEGER NOT NULL,
    findings      INTEGER NOT NULL,
    new_findings  INTEGER NOT NULL,
    status        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reported_events (
    dedupe_key  TEXT PRIMARY KEY,
    path        TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    match_hash  TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'sent',
    reported_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reported_path ON reported_events(path);

-- 服务端下发的远程加密记录：文件被加密后原明文删除，仍需记住这个路径
-- 以便后续按原路径解密/删除（即使扫描目录策略已变化）。
CREATE TABLE IF NOT EXISTS encrypted_files (
    path         TEXT PRIMARY KEY,
    enc_path     TEXT NOT NULL,
    mode         INTEGER NOT NULL DEFAULT 0,
    encrypted_at INTEGER NOT NULL
);

-- 待回传的远程指令执行结果：ACK 网络失败时持久化，下一轮轮询重试，
-- 避免服务端 120 秒后重发指令、客户端重复执行导致状态错乱。
CREATE TABLE IF NOT EXISTS pending_acks (
    command_id  INTEGER PRIMARY KEY,
    status      TEXT NOT NULL,
    message     TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, Copy)]
pub struct FileState {
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Default, Clone)]
pub struct SaveOutcome {
    pub findings: u64,
    pub new_findings: u64,
    /// Findings that are still visible in the console (not acknowledged).
    pub unacknowledged: u64,
    pub new_by_severity: BTreeMap<Severity, u64>,
    pub new_hashes: HashSet<String>,
}

#[derive(Debug, Default, Clone)]
pub struct StoreStats {
    pub files: u64,
    pub findings: u64,
    pub unacknowledged: u64,
    pub by_severity: BTreeMap<Severity, u64>,
    pub last_scan: Option<i64>,
}

/// One row of `scan_runs`, used by the local console history list.
#[derive(Debug, Clone, Copy)]
pub struct ScanRun {
    pub id: i64,
    pub started_at: i64,
    pub finished_at: i64,
    pub files_scanned: u64,
    pub findings: u64,
    pub new_findings: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let conn = open_connection(path)?;
        Self::initialize(conn, path)
    }

    fn initialize(conn: Connection, path: &Path) -> Result<Self> {
        conn.execute_batch(SCHEMA)
            .with_context(|| format!("初始化数据库失败 {}", path.display()))?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('schema_version', '1')
             ON CONFLICT(key) DO NOTHING",
            [],
        )?;
        // 旧库补列：保留命中列号，补传时位置信息不再丢失。
        if let Err(error) = conn.execute(
            "ALTER TABLE findings ADD COLUMN column_no INTEGER NOT NULL DEFAULT 1",
            [],
        ) {
            if !error.to_string().contains("duplicate column name") {
                return Err(error)
                    .with_context(|| format!("迁移客户端数据库失败 {}", path.display()));
            }
        }
        let _ = secure_file(path);
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库连接锁已中毒"))
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn()?;
        Ok(conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn file_states(&self) -> Result<HashMap<String, FileState>> {
        self.file_states_within(None)
    }

    /// 读取扫描台账，`within` 为 `Some` 时只保留这些目录下的记录。
    ///
    /// 全量 `SELECT ... FROM files` 在几十万～上百万文件时会一次性占用
    /// 上百 MB；扫描通常只覆盖配置中的几个根目录，按根前缀过滤可以让
    /// 常驻内存只与本次扫描范围相关。
    pub fn file_states_within(
        &self,
        within: Option<&[PathBuf]>,
    ) -> Result<HashMap<String, FileState>> {
        let prefixes: Option<Vec<String>> = within.map(|roots| {
            roots
                .iter()
                .map(|root| {
                    let mut prefix = path_to_key(root);
                    if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
                        prefix.push(std::path::MAIN_SEPARATOR);
                    }
                    prefix
                })
                .collect()
        });
        if prefixes.as_ref().is_some_and(|p| p.is_empty()) {
            return Ok(HashMap::new());
        }

        let conn = self.conn()?;
        let mut states = HashMap::new();
        if let Some(prefixes) = &prefixes {
            let mut clauses = Vec::with_capacity(prefixes.len());
            let mut params_vec: Vec<String> = Vec::with_capacity(prefixes.len());
            for (idx, prefix) in prefixes.iter().enumerate() {
                clauses.push(format!("path LIKE ?{} ESCAPE '\\'", idx + 1));
                params_vec.push(format!("{}%", escape_like(prefix)));
            }
            let sql = format!(
                "SELECT path, size, mtime FROM files WHERE {}",
                clauses.join(" OR ")
            );
            let mut stmt = conn.prepare(&sql)?;
            let params_refs: Vec<&dyn rusqlite::ToSql> = params_vec
                .iter()
                .map(|s| s as &dyn rusqlite::ToSql)
                .collect();
            let rows = stmt.query_map(params_refs.as_slice(), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    FileState {
                        size: row.get::<_, i64>(1)?.max(0) as u64,
                        mtime: row.get::<_, i64>(2)?,
                    },
                ))
            })?;
            for row in rows {
                let (path, state) = row?;
                states.insert(path, state);
            }
        } else {
            let mut stmt = conn.prepare("SELECT path, size, mtime FROM files")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    FileState {
                        size: row.get::<_, i64>(1)?.max(0) as u64,
                        mtime: row.get::<_, i64>(2)?,
                    },
                ))
            })?;
            for row in rows {
                let (path, state) = row?;
                states.insert(path, state);
            }
        }
        Ok(states)
    }

    pub fn needs_scan(&self, path: &Path, size: u64, mtime: i64) -> Result<bool> {
        let key = path_to_key(path);
        let conn = self.conn()?;
        let existing = conn
            .query_row(
                "SELECT size, mtime FROM files WHERE path = ?1",
                params![key],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(match existing {
            Some((stored_size, stored_mtime)) => {
                stored_size.max(0) as u64 != size || stored_mtime != mtime
            }
            None => true,
        })
    }

    pub fn save_file(
        &self,
        path: &Path,
        size: u64,
        mtime: i64,
        content_hash: &str,
        findings: &[Finding],
    ) -> Result<SaveOutcome> {
        let key = path_to_key(path);
        let now = now_ts();
        let mut conn = self.conn()?;
        // BEGIN IMMEDIATE: the console (`sentinel ui`) and a standalone daemon
        // may scan the same file at the same time. A deferred transaction would
        // take a read snapshot first and then fail to upgrade when the other
        // process commits ("database is locked"), silently losing the scan
        // result. Taking the write lock up front lets busy_timeout serialize us.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let mut existing: HashMap<(String, String), bool> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT rule_id, match_hash, acknowledged FROM findings WHERE path = ?1",
            )?;
            let rows = stmt.query_map(params![key], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)? != 0,
                ))
            })?;
            for row in rows {
                let (rule_id, hash, acknowledged) = row?;
                existing.insert((rule_id, hash), acknowledged);
            }
        }

        tx.execute("DELETE FROM findings WHERE path = ?1", params![key])?;
        tx.execute("DELETE FROM files WHERE path = ?1", params![key])?;
        tx.execute(
            "INSERT INTO files(path, size, mtime, content_hash, last_scanned, status)
             VALUES(?1, ?2, ?3, ?4, ?5, 'scanned')",
            params![key, size as i64, mtime, content_hash, now],
        )?;

        let mut outcome = SaveOutcome {
            findings: findings.len() as u64,
            ..SaveOutcome::default()
        };
        let mut insert = tx.prepare(
            "INSERT OR IGNORE INTO findings(
                path, rule_id, rule_name, category, severity, masked, match_hash,
                line, column_no, snippet, raw_match, detected_at, acknowledged
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        for finding in findings {
            let finding_key = (finding.rule_id.clone(), finding.match_hash.clone());
            let is_new = !existing.contains_key(&finding_key);
            let acknowledged = existing.get(&finding_key).copied().unwrap_or(false);
            insert.execute(params![
                key,
                finding.rule_id,
                finding.rule_name,
                finding.category,
                finding.severity.as_str(),
                finding.masked,
                finding.match_hash,
                finding.line as i64,
                finding.column as i64,
                finding.snippet,
                finding.raw,
                now,
                if acknowledged { 1 } else { 0 },
            ])?;
            if is_new {
                outcome.new_findings += 1;
                outcome.new_hashes.insert(finding.match_hash.clone());
                *outcome.new_by_severity.entry(finding.severity).or_insert(0) += 1;
            }
            if !acknowledged {
                outcome.unacknowledged += 1;
            }
        }
        drop(insert);
        tx.commit()?;
        Ok(outcome)
    }

    pub fn remove_file(&self, path: &Path) -> Result<()> {
        let key = path_to_key(path);
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM files WHERE path = ?1", params![key])?;
        tx.execute("DELETE FROM findings WHERE path = ?1", params![key])?;
        // 文件已删除/被清理：同步清掉“已上报”记录，否则同一路径以后重新
        // 出现相同的敏感值会被误判为已上报而永远不再推送。
        tx.execute("DELETE FROM reported_events WHERE path = ?1", params![key])?;
        tx.commit()?;
        Ok(())
    }

    /// 只移除本地文件台账与命中记录，**保留** `reported_events`。
    ///
    /// 用于远程加密：文件并未消失（变为 .dsenc），解密还原后不应把同一份
    /// 内容当成新告警重新上报；真正的删除才清空上报记录。
    pub fn remove_local_records(&self, path: &Path) -> Result<()> {
        let key = path_to_key(path);
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM files WHERE path = ?1", params![key])?;
        tx.execute("DELETE FROM findings WHERE path = ?1", params![key])?;
        tx.commit()?;
        Ok(())
    }

    /// 清空某路径的已上报记录（文件被删除前调用；路径重新出现时应重新上报）。
    pub fn clear_reported(&self, path: &Path) -> Result<()> {
        let key = path_to_key(path);
        let conn = self.conn()?;
        conn.execute("DELETE FROM reported_events WHERE path = ?1", params![key])?;
        if let Ok(canonical) = dunce::canonicalize(path) {
            let canonical_key = path_to_key(&canonical);
            if canonical_key != key {
                conn.execute(
                    "DELETE FROM reported_events WHERE path = ?1",
                    params![canonical_key],
                )?;
            }
        }
        Ok(())
    }

    /// 记录一个已被加密的文件（原明文路径 -> 密文路径与权限位），供后续解密/删除。
    pub fn record_encrypted_file(&self, path: &Path, enc_path: &Path, mode: u32) -> Result<()> {
        let key = path_to_key(path);
        let enc_key = path_to_key(enc_path);
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO encrypted_files(path, enc_path, mode, encrypted_at)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(path) DO UPDATE SET
                enc_path = excluded.enc_path,
                mode = excluded.mode,
                encrypted_at = excluded.encrypted_at",
            params![key, enc_key, mode as i64, now_ts()],
        )?;
        Ok(())
    }

    /// 查询加密记录的密文路径与原始权限位。
    pub fn encrypted_file_record(&self, path: &Path) -> Result<Option<(PathBuf, u32)>> {
        let key = path_to_key(path);
        let conn = self.conn()?;
        let row = conn
            .query_row(
                "SELECT enc_path, mode FROM encrypted_files WHERE path = ?1",
                params![key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.max(0) as u32,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(|(enc, mode)| (PathBuf::from(enc), mode)))
    }

    /// 移除加密记录（解密还原或删除密文后调用）。
    pub fn remove_encrypted_file(&self, path: &Path) -> Result<()> {
        let key = path_to_key(path);
        let conn = self.conn()?;
        conn.execute("DELETE FROM encrypted_files WHERE path = ?1", params![key])?;
        Ok(())
    }

    /// 持久化一条待重试的指令回执（ACK 网络失败时调用）。
    pub fn queue_pending_ack(&self, command_id: i64, status: &str, message: &str) -> Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO pending_acks(command_id, status, message, created_at)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(command_id) DO UPDATE SET
                status = excluded.status,
                message = excluded.message,
                created_at = excluded.created_at",
            params![command_id, status, message, now_ts()],
        )?;
        Ok(())
    }

    /// 取出所有待重试的指令回执，按创建时间升序。
    pub fn pending_acks(&self) -> Result<Vec<(i64, String, String)>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT command_id, status, message FROM pending_acks ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 某条指令回执已成功送达，移除本地待重试记录。
    pub fn clear_pending_ack(&self, command_id: i64) -> Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM pending_acks WHERE command_id = ?1",
            params![command_id],
        )?;
        Ok(())
    }

    pub fn has_file_or_finding(&self, path: &Path) -> bool {
        let key = path_to_key(path);
        let Ok(conn) = self.conn() else {
            return false;
        };
        let in_files: bool = conn
            .query_row(
                "SELECT 1 FROM files WHERE path = ?1 LIMIT 1",
                params![key],
                |_| Ok(true),
            )
            .optional()
            .unwrap_or(None)
            .unwrap_or(false);
        if in_files {
            return true;
        }
        conn.query_row(
            "SELECT 1 FROM findings WHERE path = ?1 LIMIT 1",
            params![key],
            |_| Ok(true),
        )
        .optional()
        .unwrap_or(None)
        .unwrap_or(false)
    }

    pub fn query_findings_page(
        &self,
        ack: &str,
        category: &str,
        severity: &str,
        query: &str,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<StoredFinding>, usize, HashMap<String, usize>)> {
        let conn = self.conn()?;
        let mut base_clauses: Vec<String> = Vec::new();
        let mut base_params: Vec<rusqlite::types::Value> = Vec::new();

        match ack {
            "acked" => base_clauses.push("acknowledged = 1".to_string()),
            "open" => base_clauses.push("acknowledged = 0".to_string()),
            _ => {}
        }
        if category != "all" && !category.is_empty() {
            base_params.push(category.to_string().into());
            base_clauses.push(format!("category = ?{}", base_params.len()));
        }
        let q = query.trim();
        if !q.is_empty() {
            let pat = format!("%{}%", escape_like(q));
            base_params.push(pat.into());
            let idx = base_params.len();
            base_clauses.push(format!(
                "(path LIKE ?{idx} ESCAPE '\\' OR rule_name LIKE ?{idx} ESCAPE '\\' OR masked LIKE ?{idx} ESCAPE '\\' OR category LIKE ?{idx} ESCAPE '\\')"
            ));
        }

        let base_where = if base_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", base_clauses.join(" AND "))
        };

        // 先按筛选条件统计各严重级别数量
        let count_sql =
            format!("SELECT severity, COUNT(*) FROM findings {base_where} GROUP BY severity");
        let mut count_stmt = conn.prepare(&count_sql)?;
        let base_refs: Vec<&dyn rusqlite::ToSql> = base_params
            .iter()
            .map(|v| v as &dyn rusqlite::ToSql)
            .collect();
        let mut counts = HashMap::new();
        let count_rows = count_stmt.query_map(base_refs.as_slice(), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?.max(0) as usize,
            ))
        })?;
        for row in count_rows {
            let (sev, cnt) = row?;
            counts.insert(sev, cnt);
        }

        let mut page_clauses = base_clauses;
        let mut page_params = base_params;
        if severity != "all" && !severity.is_empty() {
            if let Ok(level) = severity.parse::<Severity>() {
                page_params.push(level.as_str().to_string().into());
                page_clauses.push(format!("severity = ?{}", page_params.len()));
            }
        }
        let page_where = if page_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", page_clauses.join(" AND "))
        };

        let total_sql = format!("SELECT COUNT(*) FROM findings {page_where}");
        let page_refs: Vec<&dyn rusqlite::ToSql> = page_params
            .iter()
            .map(|v| v as &dyn rusqlite::ToSql)
            .collect();
        let total: usize = conn.query_row(&total_sql, page_refs.as_slice(), |row| {
            Ok(row.get::<_, i64>(0)?.max(0) as usize)
        })?;

        page_params.push((limit as i64).into());
        let lim_idx = page_params.len();
        page_params.push((offset as i64).into());
        let off_idx = page_params.len();
        let page_sql = format!(
            "SELECT id, path, rule_id, rule_name, category, severity, masked, line, snippet, detected_at, acknowledged
             FROM findings {page_where}
             ORDER BY detected_at DESC, id DESC
             LIMIT ?{lim_idx} OFFSET ?{off_idx}"
        );
        let mut page_stmt = conn.prepare(&page_sql)?;
        let full_refs: Vec<&dyn rusqlite::ToSql> = page_params
            .iter()
            .map(|v| v as &dyn rusqlite::ToSql)
            .collect();
        let rows = page_stmt.query_map(full_refs.as_slice(), map_finding)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok((items, total, counts))
    }

    pub fn recent_findings(
        &self,
        min_severity: Option<Severity>,
        limit: usize,
        include_acknowledged: bool,
    ) -> Result<Vec<StoredFinding>> {
        let conn = self.conn()?;
        let sql = if include_acknowledged {
            "SELECT id, path, rule_id, rule_name, category, severity, masked, line, snippet, detected_at, acknowledged
             FROM findings ORDER BY detected_at DESC, id DESC LIMIT 5000"
        } else {
            "SELECT id, path, rule_id, rule_name, category, severity, masked, line, snippet, detected_at, acknowledged
             FROM findings WHERE acknowledged = 0 ORDER BY detected_at DESC, id DESC LIMIT 5000"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], map_finding)?;
        let mut findings = Vec::new();
        for row in rows {
            let finding = row?;
            if let Some(minimum) = min_severity {
                if finding.severity < minimum {
                    continue;
                }
            }
            findings.push(finding);
            if findings.len() >= limit {
                break;
            }
        }
        Ok(findings)
    }

    pub fn findings_since(&self, since_ts: i64) -> Result<Vec<StoredFinding>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, path, rule_id, rule_name, category, severity, masked, line, snippet, detected_at, acknowledged
             FROM findings WHERE detected_at >= ?1 ORDER BY detected_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![since_ts], map_finding)?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row?);
        }
        Ok(findings)
    }

    pub fn clear_raw_matches(&self) -> Result<usize> {
        let conn = self.conn()?;
        let updated = conn.execute(
            "UPDATE findings SET raw_match = NULL WHERE raw_match IS NOT NULL",
            [],
        )?;
        Ok(updated)
    }

    pub fn ack_all(&self) -> Result<usize> {
        let conn = self.conn()?;
        let updated = conn.execute(
            "UPDATE findings SET acknowledged = 1 WHERE acknowledged = 0",
            [],
        )?;
        Ok(updated)
    }

    pub fn ack_ids(&self, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut updated = 0usize;
        {
            let mut stmt = tx.prepare("UPDATE findings SET acknowledged = 1 WHERE id = ?1")?;
            for id in ids {
                updated += stmt.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let conn = self.conn()?;
        let files = conn.query_row("SELECT COUNT(*) FROM files", [], |row| row.get::<_, i64>(0))?;
        let findings = conn.query_row("SELECT COUNT(*) FROM findings", [], |row| {
            row.get::<_, i64>(0)
        })?;
        let unacknowledged = conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE acknowledged = 0",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        let last_scan = conn.query_row("SELECT MAX(last_scanned) FROM files", [], |row| {
            row.get::<_, Option<i64>>(0)
        })?;

        let mut by_severity = BTreeMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT severity, COUNT(*) FROM findings GROUP BY severity")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (severity, count) = row?;
                if let Ok(severity) = severity.parse::<Severity>() {
                    by_severity.insert(severity, count.max(0) as u64);
                }
            }
        }

        Ok(StoreStats {
            files: files.max(0) as u64,
            findings: findings.max(0) as u64,
            unacknowledged: unacknowledged.max(0) as u64,
            by_severity,
            last_scan,
        })
    }

    pub fn record_scan(
        &self,
        started_at: i64,
        summary: &ScanSummary,
        roots: &[std::path::PathBuf],
    ) -> Result<()> {
        let conn = self.conn()?;
        let roots = serde_json::to_string(roots).unwrap_or_else(|_| "[]".to_string());
        conn.execute(
            "INSERT INTO scan_runs(
                started_at, finished_at, roots, files_scanned, files_skipped,
                findings, new_findings, status
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 'ok')",
            params![
                started_at,
                now_ts(),
                roots,
                summary.files_scanned as i64,
                (summary.files_unchanged + summary.files_excluded + summary.files_skipped) as i64,
                summary.findings as i64,
                summary.new_findings as i64,
            ],
        )?;
        Ok(())
    }

    /// Most recent scan batches, newest first.
    pub fn recent_runs(&self, limit: usize) -> Result<Vec<ScanRun>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, started_at, finished_at, files_scanned, findings, new_findings
             FROM scan_runs ORDER BY finished_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.max(1) as i64], |row| {
            Ok(ScanRun {
                id: row.get(0)?,
                started_at: row.get(1)?,
                finished_at: row.get(2)?,
                files_scanned: row.get::<_, i64>(3)?.max(0) as u64,
                findings: row.get::<_, i64>(4)?.max(0) as u64,
                new_findings: row.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row?);
        }
        Ok(runs)
    }

    /// Finding counts grouped by rule category.
    pub fn category_counts(&self) -> Result<BTreeMap<String, u64>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT category, COUNT(*) FROM findings GROUP BY category")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let (category, count) = row?;
            counts.insert(category, count.max(0) as u64);
        }
        Ok(counts)
    }

    pub fn prune(&self, retention_days: u64) -> Result<usize> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = now_ts() - (retention_days as i64) * 86_400;
        let conn = self.conn()?;
        let removed = conn.execute(
            "DELETE FROM findings WHERE detected_at < ?1",
            params![cutoff],
        )?;
        let _ = conn.execute(
            "DELETE FROM scan_runs WHERE finished_at < ?1",
            params![cutoff],
        )?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(removed)
    }

    /// 按精确路径或目录前缀清理 `files` / `findings` / `reported_events` 记录，
    /// 避免在 `EventKind::Remove` 热路径全表加载 `files`。
    pub fn remove_path_or_prefix(&self, path: &Path, prefix: &str) -> Result<usize> {
        let exact = path_to_key(path);
        let conn = self.conn()?;
        let mut removed = 0usize;
        if prefix.is_empty() {
            for sql in [
                "DELETE FROM files WHERE path = ?1",
                "DELETE FROM findings WHERE path = ?1",
                "DELETE FROM reported_events WHERE path = ?1",
            ] {
                removed += conn.execute(sql, params![exact])?;
            }
        } else {
            let pattern = format!("{}%", escape_like(prefix));
            for sql in [
                "DELETE FROM files WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'",
                "DELETE FROM findings WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'",
                "DELETE FROM reported_events WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'",
            ] {
                removed += conn.execute(sql, params![exact, pattern])?;
            }
        }
        Ok(removed)
    }

    /// 查询指定文件下已成功上报给服务端的 `(rule_id, match_hash)` 集合。
    pub fn reported_keys_for_path(&self, path: &Path) -> Result<HashSet<(String, String)>> {
        let key = path_to_key(path);
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT rule_id, match_hash FROM reported_events WHERE path = ?1 AND status = 'sent'",
        )?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = HashSet::new();
        for row in rows {
            out.insert(row?);
        }
        Ok(out)
    }

    /// 持久化记录一条已成功上报给服务端的命中，防止客户端重启或重扫时重复上报。
    pub fn mark_reported(
        &self,
        path: &Path,
        rule_id: &str,
        match_hash: &str,
        target: &str,
    ) -> Result<()> {
        let key = path_to_key(path);
        let dedupe_key = crate::util::sha256_hex_str(&format!("{key}|{rule_id}|{match_hash}"));
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO reported_events(dedupe_key, path, rule_id, match_hash, target, status, reported_at)
             VALUES(?1, ?2, ?3, ?4, ?5, 'sent', ?6)
             ON CONFLICT(dedupe_key) DO UPDATE SET
                target = excluded.target,
                status = 'sent',
                reported_at = excluded.reported_at",
            params![dedupe_key, key, rule_id, match_hash, target, now_ts()],
        )?;
        // 兼容旧路径键：扫描/校验可能使用规范化路径或原始路径，两种键都记上，
        // 避免下次扫描因路径形式不同而重复上报。
        if let Ok(canonical) = dunce::canonicalize(Path::new(&key)) {
            let canonical_key = path_to_key(&canonical);
            if canonical_key != key {
                let canonical_dedupe =
                    crate::util::sha256_hex_str(&format!("{canonical_key}|{rule_id}|{match_hash}"));
                let _ = conn.execute(
                    "INSERT INTO reported_events(dedupe_key, path, rule_id, match_hash, target, status, reported_at)
                     VALUES(?1, ?2, ?3, ?4, ?5, 'sent', ?6)
                     ON CONFLICT(dedupe_key) DO UPDATE SET
                        target = excluded.target,
                        status = 'sent',
                        reported_at = excluded.reported_at",
                    params![
                        canonical_dedupe,
                        canonical_key,
                        rule_id,
                        match_hash,
                        target,
                        now_ts()
                    ],
                );
            }
        }
        Ok(())
    }

    /// 批量写入从服务端同步回来的已上报状态（用于还原型操作系统重启后防重传）。
    pub fn mark_reported_batch(
        &self,
        items: &[(String, String, String)],
        target: &str,
    ) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_ts();
        let mut inserted = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO reported_events(
                    dedupe_key, path, rule_id, match_hash, target, status, reported_at
                 ) VALUES(?1, ?2, ?3, ?4, ?5, 'sent', ?6)",
            )?;
            for (raw_path, rule_id, match_hash) in items {
                let key = path_to_key(Path::new(raw_path));
                let dedupe_key =
                    crate::util::sha256_hex_str(&format!("{key}|{rule_id}|{match_hash}"));
                inserted +=
                    stmt.execute(params![dedupe_key, key, rule_id, match_hash, target, now])?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// 查询本地已发现但尚未成功上报给服务端的命中记录（用于启动/重连后自动补传）。
    pub fn unreported_findings(&self, limit: usize) -> Result<Vec<Finding>> {
        self.unreported_findings_for(limit, None)
    }

    /// 同 [`Self::unreported_findings`]，但只返回级别不低于 `min_severity` 的命中。
    ///
    /// 低于外发阈值的命中永远不会被发送，若参与补传查询会一直占用窗口，
    /// 把真正需要上报的高危记录挤出 `LIMIT`。
    pub fn unreported_findings_for(
        &self,
        limit: usize,
        min_severity: Option<Severity>,
    ) -> Result<Vec<Finding>> {
        let conn = self.conn()?;
        let severity_filter = min_severity.map(|minimum| {
            let levels = [
                Severity::Info,
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical,
            ]
            .into_iter()
            .filter(|severity| *severity >= minimum)
            .map(|severity| format!("'{}'", severity.as_str()))
            .collect::<Vec<_>>()
            .join(",");
            levels
        });
        let where_severity = severity_filter
            .as_ref()
            .map(|levels| format!(" AND f.severity IN ({levels})"))
            .unwrap_or_default();
        let sql = format!(
            "SELECT f.path, f.rule_id, f.rule_name, f.category, f.severity,
                    f.masked, f.match_hash, f.line, f.column_no, f.snippet, f.raw_match
             FROM findings f
             WHERE NOT EXISTS (
                 SELECT 1 FROM reported_events r
                 WHERE r.path = f.path
                   AND r.rule_id = f.rule_id
                   AND r.match_hash = f.match_hash
                   AND r.status = 'sent'
             ){where_severity}
             ORDER BY f.detected_at ASC, f.id ASC
             LIMIT ?1"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit.max(1) as i64], |row| {
            let path: String = row.get(0)?;
            let severity_str: String = row.get(4)?;
            let line = row.get::<_, i64>(7)?.max(0) as usize;
            let column = row.get::<_, i64>(8)?.max(1) as usize;
            Ok(Finding {
                rule_id: row.get(1)?,
                rule_name: row.get(2)?,
                category: row.get(3)?,
                severity: severity_str.parse().unwrap_or(Severity::Medium),
                path: PathBuf::from(path),
                line,
                column,
                masked: row.get(5)?,
                snippet: row.get(9)?,
                match_hash: row.get(6)?,
                raw: row.get(10)?,
                start: 0,
                end: 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let finding = row?;
            if let Some(minimum) = min_severity {
                if finding.severity < minimum {
                    continue;
                }
            }
            out.push(finding);
        }
        Ok(out)
    }
}

/// Open a connection and apply pragmas.
///
/// Several processes (the CLI, the daemon and the local console) may hold the
/// same database open. Switching `journal_mode` needs a brief exclusive lock,
/// so a concurrent writer makes it fail with `SQLITE_BUSY` even though the file
/// is already in WAL mode. We therefore only touch the mode when it differs and
/// retry a few times before giving up.
fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn open_connection(path: &Path) -> Result<Connection> {
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let result = Connection::open(path)
            .with_context(|| format!("无法打开数据库 {}", path.display()))
            .and_then(|conn| {
                conn.busy_timeout(Duration::from_secs(10))?;
                configure(&conn).map(|()| conn)
            });
        match result {
            Ok(conn) => return Ok(conn),
            Err(error) if attempt < 4 => {
                tracing::debug!(attempt, error = %error, "数据库暂时被占用，稍后重试");
                std::thread::sleep(Duration::from_millis(120 * u64::from(attempt)));
            }
            Err(error) => return Err(error),
        }
    }
}

fn configure(conn: &Connection) -> Result<()> {
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap_or_default();
    if !mode.eq_ignore_ascii_case("wal") {
        conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))?;
    }
    conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;")?;
    Ok(())
}

fn map_finding(row: &Row<'_>) -> rusqlite::Result<StoredFinding> {
    let severity_text: String = row.get(5)?;
    Ok(StoredFinding {
        id: row.get(0)?,
        path: row.get(1)?,
        rule_id: row.get(2)?,
        rule_name: row.get(3)?,
        category: row.get(4)?,
        severity: severity_text.parse().unwrap_or(Severity::Low),
        masked: row.get(6)?,
        line: row.get::<_, i64>(7)?.max(0) as usize,
        snippet: row.get(8)?,
        detected_at: row.get(9)?,
        acknowledged: row.get::<_, i64>(10)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    fn memory_store() -> Store {
        let conn = Connection::open_in_memory().unwrap();
        Store::initialize(conn, Path::new(":memory:")).unwrap()
    }

    fn finding(rule: &str, hash: &str) -> Finding {
        Finding {
            rule_id: rule.to_string(),
            rule_name: rule.to_string(),
            category: "credential".to_string(),
            severity: Severity::High,
            path: "a.txt".into(),
            line: 1,
            column: 1,
            masked: "****".to_string(),
            snippet: "****".to_string(),
            match_hash: hash.to_string(),
            raw: None,
            start: 0,
            end: 4,
        }
    }

    #[test]
    fn save_preserves_ack_and_counts_new() {
        let store = memory_store();
        let path = Path::new("a.txt");
        let first = store
            .save_file(path, 10, 100, "hash", &[finding("password", "h1")])
            .unwrap();
        assert_eq!(first.new_findings, 1);
        store.ack_all().unwrap();

        let second = store
            .save_file(
                path,
                10,
                101,
                "hash",
                &[finding("password", "h1"), finding("token", "h2")],
            )
            .unwrap();
        // 已确认过的 h1 不算新增；同一文件的另一条规则 h2 是首次出现，算 1 条新增。
        assert_eq!(second.new_findings, 1, "同文件的新规则应计入新增");
        let third = store
            .save_file(
                Path::new("b.txt"),
                10,
                102,
                "hash2",
                &[finding("token", "h3")],
            )
            .unwrap();
        assert_eq!(third.new_findings, 1);

        let stored = store.recent_findings(None, 10, true).unwrap();
        // a.txt 现在保留两条不同规则的命中（password + token），b.txt 一条。
        // 旧实现会把同文件收敛成 1 条，因而这里是 2。
        assert_eq!(stored.len(), 3, "同一文件的多条规则都应入库");
        assert_eq!(
            stored
                .iter()
                .filter(|item| item.path.ends_with("a.txt"))
                .count(),
            2
        );
        let a_txt: Vec<_> = stored
            .iter()
            .filter(|item| item.path.ends_with("a.txt"))
            .collect();
        assert!(
            a_txt.iter().any(|item| item.acknowledged),
            "已确认的 h1 在重扫后应保留确认状态"
        );
        assert!(
            a_txt.iter().any(|item| !item.acknowledged),
            "同文件新出现的 h2 应为未确认"
        );
        let fresh = stored
            .iter()
            .find(|item| item.path.ends_with("b.txt"))
            .unwrap();
        assert!(!fresh.acknowledged);
    }

    #[test]
    fn needs_scan_compares_size_and_mtime() {
        let store = memory_store();
        let path = Path::new("a.txt");
        assert!(store.needs_scan(path, 10, 100).unwrap());
        store.save_file(path, 10, 100, "hash", &[]).unwrap();
        assert!(!store.needs_scan(path, 10, 100).unwrap());
        assert!(store.needs_scan(path, 11, 100).unwrap());
    }

    /// `sentinel ui` now embeds the watcher, so two processes can scan the same
    /// file at the same time. Deferred transactions used to fail with
    /// "database is locked" when the second writer upgraded its snapshot,
    /// dropping the result (and the notification) silently.
    #[test]
    fn concurrent_writers_on_separate_connections_do_not_lose_data() {
        use std::sync::{Arc, Barrier};

        let dir = std::env::temp_dir().join(format!(
            "datasentinel-store-concurrency-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("sentinel.db");

        let workers = 6usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::new();
        for _ in 0..workers {
            let db = db.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let store = Store::open(&db).unwrap();
                barrier.wait();
                store
                    .save_file(
                        Path::new("a.txt"),
                        10,
                        100,
                        "hash",
                        &[finding("password", "h1")],
                    )
                    .map(|outcome| outcome.new_findings)
            }));
        }

        let mut new_total = 0;
        for handle in handles {
            new_total += handle.join().unwrap().expect("并发写入不应失败");
        }
        assert_eq!(new_total, 1, "同一个命中只应计一次新增");

        let store = Store::open(&db).unwrap();
        assert_eq!(store.stats().unwrap().findings, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reported_events_persist_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("reported.db");
        let path = Path::new("/tmp/secret.txt");
        {
            let store = Store::open(&db).unwrap();
            store
                .mark_reported(path, "cn_mobile", "h1", "127.0.0.1:5514")
                .unwrap();
        }
        let reopened = Store::open(&db).unwrap();
        let reported = reopened.reported_keys_for_path(path).unwrap();
        assert!(reported.contains(&("cn_mobile".to_string(), "h1".to_string())));
        assert!(!reported.contains(&("cn_mobile".to_string(), "h2".to_string())));
    }
}
