use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Severity of a finding. Declaration order matters: `Critical` is the greatest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Severity::Info => "提示",
            Severity::Low => "低",
            Severity::Medium => "中",
            Severity::High => "高",
            Severity::Critical => "严重",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" | "提示" | "信息" => Ok(Severity::Info),
            "low" | "低" | "低危" => Ok(Severity::Low),
            "medium" | "mid" | "中" | "中危" => Ok(Severity::Medium),
            "high" | "高" | "高危" => Ok(Severity::High),
            "critical" | "严重" | "紧急" => Ok(Severity::Critical),
            other => Err(format!("未知的严重级别: {other}")),
        }
    }
}

impl Serialize for Severity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// A single sensitive-data hit inside a file.
///
/// `raw` is only populated when `storage.store_raw_match = true`; it is skipped
/// in every serialized report by default. The persisted model is [`StoredFinding`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    pub path: PathBuf,
    pub line: usize,
    pub column: usize,
    /// Masked value, safe to display and persist.
    pub masked: String,
    /// A short piece of the surrounding line, with the match replaced by `masked`.
    pub snippet: String,
    /// SHA-256 of the raw match, used for de-duplication.
    pub match_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(skip)]
    pub start: usize,
    #[serde(skip)]
    pub end: usize,
}

/// A finding as stored in SQLite and rendered in reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFinding {
    pub id: i64,
    pub path: String,
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    pub masked: String,
    pub line: usize,
    pub snippet: String,
    pub detected_at: i64,
    pub acknowledged: bool,
}

/// Aggregated result of one scan batch.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanSummary {
    pub files_seen: u64,
    pub files_scanned: u64,
    pub files_unchanged: u64,
    pub files_excluded: u64,
    pub files_skipped: u64,
    pub files_failed: u64,
    pub findings: u64,
    pub new_findings: u64,
    /// Findings still shown as unacknowledged; acknowledged ones are ignored by
    /// the "file modified again" reminder.
    pub unacknowledged: u64,
    pub by_severity: BTreeMap<Severity, u64>,
    pub new_by_severity: BTreeMap<Severity, u64>,
    pub examples: Vec<FindingExample>,
    #[serde(skip)]
    pub duration: Duration,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingExample {
    pub path: String,
    pub rule_name: String,
    pub severity: Severity,
    pub masked: String,
    pub line: usize,
}

impl ScanSummary {
    pub fn highest_new_severity(&self) -> Option<Severity> {
        self.new_by_severity
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(severity, _)| *severity)
            .max()
    }
}

/// Category display labels used by reports and notifications.
pub fn category_label(category: &str) -> &'static str {
    match category {
        "identity" => "身份信息",
        "contact" => "联系方式",
        "financial" => "金融账户",
        "credential" => "账号凭据",
        "crypto" => "密钥材料",
        "internal" => "内部数据",
        _ => "其他",
    }
}

/// 单个文件内**每条规则**保留的命中数上限。
///
/// 早先的做法是「整个文件只留 1 条最高危命中」，代价是台账与报表永远
/// 看不到该文件的其他敏感类型。改成按规则分别保留后，需要防止一个
/// SQL dump 里几千个手机号把台账撑爆，因此每规则设一个上限。
pub const MAX_FINDINGS_PER_RULE: usize = 20;

/// 单个文件保留的命中总数上限；超出时优先保留更严重的。
pub const MAX_FINDINGS_PER_FILE: usize = 200;

/// 对单个文件的命中做「按规则限流」，保留多规则、多值的完整信息。
///
/// 与 [`collapse_file_findings`] 的区别：后者只留 1 条，仅适合做通知文案；
/// 入库与上报必须走这里，否则同一文件的多种敏感数据会被永久丢弃。
pub fn limit_findings_per_file(findings: Vec<Finding>) -> Vec<Finding> {
    let mut per_rule: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len().min(MAX_FINDINGS_PER_FILE));
    for finding in findings {
        let count = per_rule.entry(finding.rule_id.clone()).or_insert(0);
        if *count >= MAX_FINDINGS_PER_RULE {
            continue;
        }
        *count += 1;
        kept.push(finding);
    }
    if kept.len() > MAX_FINDINGS_PER_FILE {
        // 超量时优先保住高危项，再按位置恢复行序，便于人工核对。
        kept.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.start.cmp(&b.start)));
        kept.truncate(MAX_FINDINGS_PER_FILE);
        kept.sort_by_key(|finding| (finding.line, finding.column));
    }
    kept
}

/// 将单个文件的多条敏感数据命中收敛为 1 条代表性记录。
///
/// 仅用于**通知文案**（桌面弹窗说清"哪个文件最严重"），不要用于入库或上报，
/// 否则同一文件的其他敏感类型会被永久丢弃。
pub fn collapse_file_findings(findings: &[Finding]) -> Option<Finding> {
    let mut best = findings.first()?;
    for item in &findings[1..] {
        if item.severity > best.severity
            || (item.severity == best.severity
                && (item.line, item.column) < (best.line, best.column))
        {
            best = item;
        }
    }
    let mut collapsed = best.clone();
    if findings.len() > 1 && !collapsed.snippet.contains("（该文件共 ") {
        if !collapsed.snippet.is_empty() {
            collapsed.snippet.push(' ');
        }
        collapsed
            .snippet
            .push_str(&format!("（该文件共 {} 处命中）", findings.len()));
    }
    Some(collapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(rule_id: &str, severity: Severity, line: usize, column: usize) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            rule_name: rule_id.to_string(),
            category: "identity".to_string(),
            severity,
            path: PathBuf::from("demo.txt"),
            line,
            column,
            masked: "m".to_string(),
            snippet: "snip".to_string(),
            match_hash: format!("h-{rule_id}-{line}"),
            raw: None,
            start: 0,
            end: 1,
        }
    }

    /// 回归：入库/上报必须保留同一文件的多条规则命中，
    /// 只在「每规则」维度做限流。
    #[test]
    fn limit_keeps_multiple_rules_and_caps_per_rule() {
        let hits = vec![
            sample("cn_id_card", Severity::High, 1, 1),
            sample("cn_mobile", Severity::Medium, 2, 1),
            sample("private_key", Severity::Critical, 3, 1),
        ];
        let kept = limit_findings_per_file(hits);
        assert_eq!(kept.len(), 3, "不同规则都应保留");
        assert!(kept.iter().any(|f| f.rule_id == "private_key"));

        let many: Vec<Finding> = (0..30)
            .map(|line| sample("cn_mobile", Severity::Medium, line + 1, 1))
            .collect();
        assert_eq!(
            limit_findings_per_file(many).len(),
            MAX_FINDINGS_PER_RULE,
            "同一规则超出上限时应截断，避免一个文件刷出上万条"
        );
    }

    #[test]
    fn collapse_file_findings_picks_highest_severity_and_summarizes() {
        assert!(collapse_file_findings(&[]).is_none());

        let single = collapse_file_findings(&[sample("r1", Severity::Low, 5, 1)]).unwrap();
        assert_eq!(single.rule_id, "r1");
        assert_eq!(single.snippet, "snip");

        let hits = vec![
            sample("low_rule", Severity::Low, 1, 1),
            sample("high_later", Severity::High, 10, 5),
            sample("high_earlier", Severity::High, 3, 2),
        ];
        let collapsed = collapse_file_findings(&hits).unwrap();
        assert_eq!(collapsed.rule_id, "high_earlier");
        assert!(collapsed.snippet.contains("（该文件共 3 处命中）"));

        // 二次收敛不会重复拼接计数后缀。
        let twice = collapse_file_findings(&[collapsed]).unwrap();
        assert_eq!(twice.snippet.matches("（该文件共 ").count(), 1);
    }
}
