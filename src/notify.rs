#[allow(unused_imports)]
use anyhow::{bail, Context, Result};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::NotifyConfig;
use crate::model::{ScanSummary, Severity};
use crate::util::{format_duration, truncate_chars};

pub struct Notifier {
    enabled: bool,
    min_severity: Severity,
    mode: String,
    sound: bool,
    max_per_batch: usize,
    macos_mode: String,
    renotify_modified: bool,
    renotify_cooldown: Duration,
    /// Last time a given file triggered a "modified but still sensitive"
    /// alert, so saving the same document repeatedly does not spam the user.
    recent_alerts: Mutex<HashMap<PathBuf, Instant>>,
}

impl Notifier {
    pub fn new(config: &NotifyConfig) -> Self {
        Self {
            enabled: config.enabled && config.mode != "off",
            min_severity: config.min_severity,
            mode: config.mode.clone(),
            sound: config.sound,
            max_per_batch: config.max_per_batch.max(1),
            macos_mode: config.macos_mode.clone(),
            renotify_modified: config.renotify_modified,
            renotify_cooldown: Duration::from_secs(config.renotify_cooldown_secs),
            recent_alerts: Mutex::new(HashMap::new()),
        }
    }

    pub fn notify_scan(&self, summary: &ScanSummary) {
        if !self.enabled {
            return;
        }
        let qualifying: u64 = summary
            .new_by_severity
            .iter()
            .filter(|(severity, _)| **severity >= self.min_severity)
            .map(|(_, count)| *count)
            .sum();
        if qualifying == 0 {
            return;
        }
        let highest = summary.highest_new_severity().unwrap_or(self.min_severity);

        if self.mode == "per_file" && !summary.examples.is_empty() {
            let mut sent = 0usize;
            for example in summary.examples.iter() {
                if sent >= self.max_per_batch {
                    break;
                }
                if example.severity < self.min_severity {
                    continue;
                }
                let file_name = std::path::Path::new(&example.path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| example.path.clone());
                let body = format!(
                    "{} · 第 {} 行 · {}\n严重级别：{}",
                    file_name,
                    example.line,
                    example.rule_name,
                    highest.label_zh()
                );
                let title = format!("数据哨兵：发现{}风险", highest.label_zh());
                if let Err(error) =
                    send_desktop(&title, &body, highest, self.sound, &self.macos_mode)
                {
                    tracing::warn!(error = %error, "桌面通知发送失败");
                }
                sent += 1;
            }
            if qualifying > sent as u64 {
                notify_summary(self, summary, qualifying, highest);
            }
            return;
        }

        notify_summary(self, summary, qualifying, highest);
    }

    /// Alert when a file is saved again and still contains qualifying sensitive
    /// data even though no new value appeared (the common "edit and save"
    /// case). New findings are already covered by [`Notifier::notify_scan`].
    ///
    /// `paths` are the files that triggered this scan. Alerts for the same file
    /// are throttled by `notify.renotify_cooldown_secs`.
    pub fn notify_rescan(&self, paths: &[PathBuf], summary: &ScanSummary) {
        if !self.enabled || !self.renotify_modified {
            return;
        }
        // New values are always announced by notify_scan; avoid a second popup.
        if summary.new_findings > 0 || summary.findings == 0 {
            return;
        }
        // The user already acknowledged every hit in this file: stay quiet.
        if summary.unacknowledged == 0 {
            return;
        }
        let highest = summary
            .by_severity
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(severity, _)| *severity)
            .max();
        let Some(highest) = highest else {
            return;
        };
        if highest < self.min_severity {
            return;
        }

        let now = Instant::now();
        let mut recent = match self.recent_alerts.lock() {
            Ok(recent) => recent,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut due: Vec<&PathBuf> = paths
            .iter()
            .filter(|path| {
                recent
                    .get(*path)
                    .map(|last| now.duration_since(*last) >= self.renotify_cooldown)
                    .unwrap_or(true)
            })
            .collect();
        if due.is_empty() {
            return;
        }
        // Keep the map from growing forever in long-running daemons.
        if recent.len() > 512 {
            let keep = self.renotify_cooldown.max(Duration::from_secs(3600));
            recent.retain(|_, last| now.duration_since(*last) < keep);
        }

        due.truncate(3);
        for path in &due {
            recent.insert((*path).clone(), now);
        }
        drop(recent);

        let names: Vec<String> = due
            .iter()
            .map(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string_lossy().into_owned())
            })
            .collect();
        let title = "数据哨兵：文件已修改，仍含敏感数据";
        let body = format!(
            "{} · 最高级别：{}\n本次共 {} 处命中，请确认是否需要清理。",
            names.join("、"),
            highest.label_zh(),
            summary.findings
        );
        if let Err(error) = send_desktop(title, &body, highest, self.sound, &self.macos_mode) {
            tracing::warn!(error = %error, "桌面通知发送失败");
        } else {
            tracing::info!(count = due.len(), "已发送文件修改提醒");
        }
    }

    pub fn test(&self) -> Result<()> {
        send_desktop(
            "数据哨兵 · 通知测试",
            "桌面通知链路正常。发现敏感数据时将在此提醒。",
            Severity::Medium,
            self.sound,
            &self.macos_mode,
        )
    }
}

fn notify_summary(notifier: &Notifier, summary: &ScanSummary, qualifying: u64, highest: Severity) {
    let title = format!("数据哨兵：发现 {} 处敏感数据", qualifying);
    let mut body = format!("新增 {} 处，最高级别：{}。", qualifying, highest.label_zh());
    for example in summary.examples.iter().take(3) {
        let file_name = std::path::Path::new(&example.path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| example.path.clone());
        body.push_str(&format!(
            "\n{file_name} · {}（{}）",
            example.rule_name,
            example.severity.label_zh()
        ));
    }
    if notifier.mode == "summary" {
        tracing::info!(
            count = qualifying,
            elapsed = %format_duration(summary.duration),
            "已发送桌面通知"
        );
    }
    if let Err(error) = send_desktop(&title, &body, highest, notifier.sound, &notifier.macos_mode) {
        tracing::warn!(error = %error, "桌面通知发送失败");
    }
}

fn send_desktop(
    title: &str,
    body: &str,
    severity: Severity,
    sound: bool,
    macos_mode: &str,
) -> Result<()> {
    let title = truncate_chars(title, 80);
    let body = truncate_chars(body, 400);
    #[cfg(target_os = "macos")]
    {
        send_macos(&title, &body, severity, sound, macos_mode)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = macos_mode;
        send_windows(&title, &body, severity, sound)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = sound;
        let _ = macos_mode;
        send_linux(&title, &body, severity)
    }
}

#[cfg(target_os = "macos")]
fn send_macos(title: &str, body: &str, severity: Severity, sound: bool, mode: &str) -> Result<()> {
    let use_alert = match mode {
        "alert" => true,
        "notification" => false,
        // macOS Focus/Do Not Disturb can silently suppress Notification Center
        // banners; a real dialog is the only reliable popup. Use it for
        // medium/high/critical by default, and reserve notifications for low.
        _ => severity >= Severity::Medium,
    };

    if use_alert {
        return send_macos_alert(title, body, severity, sound);
    }
    send_macos_notification(title, body, sound)
}

#[cfg(target_os = "macos")]
fn send_macos_alert(title: &str, body: &str, severity: Severity, sound: bool) -> Result<()> {
    let icon = if severity >= Severity::Critical {
        "critical"
    } else {
        "warning"
    };
    let mut script = String::new();
    if sound {
        script.push_str("beep\n");
    }
    script.push_str(&format!(
        "display alert \"{}\" message \"{}\" as {} giving up after 20",
        escape_applescript(title),
        escape_applescript(body),
        icon
    ));
    let mut child = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .spawn()
        .context("无法调用 osascript 弹出对话框")?;
    let pid = child.id();
    // Reap the child in the background so the daemon is not blocked by a modal
    // dialog and no zombies accumulate.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    tracing::info!(pid, "已弹出 macOS 系统对话框");
    Ok(())
}

#[cfg(target_os = "macos")]
fn send_macos_notification(title: &str, body: &str, sound: bool) -> Result<()> {
    let sound_clause = if sound { " sound name \"Basso\"" } else { "" };
    let script = format!(
        "display notification \"{}\" with title \"{}\"{}",
        escape_applescript(body),
        escape_applescript(title),
        sound_clause
    );
    let status = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .status()
        .context("无法调用 osascript")?;
    if !status.success() {
        bail!("osascript 返回失败状态");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn escape_applescript(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn send_linux(title: &str, body: &str, severity: Severity) -> Result<()> {
    let has_gui = ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|val| !val.is_empty()));
    if !has_gui {
        tracing::debug!("当前无图形或桌面会话环境变量，已跳过桌面通知");
        return Ok(());
    }
    let urgency = match severity {
        Severity::Critical | Severity::High => "critical",
        Severity::Medium => "normal",
        _ => "low",
    };
    let urgency_arg = format!("--urgency={urgency}");

    let attempts: Vec<(&str, Vec<&str>)> = vec![
        (
            "notify-send",
            vec![
                "--app-name=DataSentinel",
                "--icon=dialog-warning",
                urgency_arg.as_str(),
                "--expire-time=10000",
                title,
                body,
            ],
        ),
        (
            "kdialog",
            vec!["--title", title, "--passivepopup", body, "10"],
        ),
        (
            "zenity",
            vec![
                "--warning",
                "--no-wrap",
                "--timeout=10",
                "--title",
                title,
                "--text",
                body,
            ],
        ),
        ("xmessage", vec!["-timeout", "10", "-center", body]),
    ];

    let mut last_error = None;
    for (program, args) in attempts {
        match std::process::Command::new(program).args(args).status() {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => {
                last_error = Some(format!("{program} 退出状态 {status}"));
            }
            Err(error) => {
                last_error = Some(format!("{program}: {error}"));
            }
        }
    }
    Err(anyhow::anyhow!(
        "所有 Linux 通知通道均失败: {}",
        last_error.unwrap_or_else(|| "未知错误".to_string())
    ))
}

#[cfg(target_os = "windows")]
fn send_windows(title: &str, body: &str, severity: Severity, sound: bool) -> Result<()> {
    let xml_title = xml_escape(title);
    let xml_body = xml_escape(body);
    let audio_xml = if sound {
        ""
    } else {
        "<audio silent=\"true\"/>"
    };
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$ok = $false
try {{
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $AppId = '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\WindowsPowerShell\v1.0\powershell.exe'
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual>{}</toast>')
    $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId).Show($toast)
    $ok = $true
}} catch {{
    $ok = $false
}}
if (-not $ok) {{
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    $icon.Icon = [System.Drawing.SystemIcons]::Warning
    $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
    $icon.BalloonTipTitle = '{}'
    $icon.BalloonTipText = '{}'
    $icon.Visible = $true
    $icon.ShowBalloonTip(8000)
    Start-Sleep -Milliseconds 1200
    $icon.Dispose()
}}
"#,
        xml_title.replace('\'', "''"),
        xml_body.replace('\'', "''"),
        audio_xml,
        title.replace('\'', "''").replace('\n', " "),
        body.replace('\'', "''").replace('\r', "")
    );

    let encoded = encode_powershell_command(&script);
    let title_owned = title.to_string();
    let body_owned = body.to_string();
    let _ = severity;
    // 在独立线程异步拉起 PowerShell Toast，避免阻塞扫描与文件监控热路径。
    let _ = std::thread::Builder::new()
        .name("sentinel-win-toast".to_string())
        .spawn(move || {
            use std::os::windows::process::CommandExt;
            let output = std::process::Command::new(powershell_path())
                .args(["-NoProfile", "-NonInteractive", "-EncodedCommand"])
                .arg(&encoded)
                .creation_flags(0x0800_0000)
                .output();
            match output {
                Ok(output) if output.status.success() => {}
                other => {
                    tracing::debug!(?other, "Windows PowerShell Toast 发送失败，尝试 msg 降级");
                    let _ = std::process::Command::new("msg")
                        .arg("*")
                        .arg(format!("{title_owned}\n{body_owned}"))
                        .creation_flags(0x0800_0000)
                        .status();
                }
            }
        });
    Ok(())
}

/// Prefer the absolute path of Windows PowerShell: a trimmed `PATH` (for
/// example when launched from a service or a restricted shell) would otherwise
/// make `Command::new("powershell.exe")` fail with "program not found".
#[cfg(target_os = "windows")]
fn powershell_path() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let candidate = std::path::PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    std::path::PathBuf::from("powershell.exe")
}

/// Encode a PowerShell script the way `powershell.exe -EncodedCommand` expects:
/// UTF-16LE bytes, base64 encoded without line breaks.
///
/// Kept platform-independent so the encoder itself can be unit tested.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn encode_powershell_command(script: &str) -> String {
    let mut utf16 = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&utf16)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(value & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::{base64_encode, encode_powershell_command};

    #[test]
    fn base64_matches_reference_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn powershell_command_is_utf16le_then_base64() {
        // "A" is 0x41 0x00 in UTF-16LE, which is "QQA=" in base64
        // ("QQ==" would be the UTF-8 byte 0x41).
        assert_eq!(encode_powershell_command("A"), "QQA=");
        // "AB" is 0x41 0x00 0x42 0x00 => "QQBCAA==".
        assert_eq!(encode_powershell_command("AB"), "QQBCAA==");
        // Non-ASCII must be encoded as UTF-16 code units, not UTF-8 bytes.
        // "数" is U+6570 => 0x70 0x65 little endian => "cGU=".
        assert_eq!(encode_powershell_command("数"), "cGU=");
        assert!(encode_powershell_command("Write-Host '数据'").is_ascii());
    }
}
