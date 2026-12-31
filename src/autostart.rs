use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

#[derive(Clone, Copy)]
#[allow(dead_code)]
struct AutostartSpec {
    service_name: &'static str,
    desktop_name: &'static str,
    desktop_title: &'static str,
    desktop_comment: &'static str,
    systemd_desc: &'static str,
    launch_label: &'static str,
    windows_task: &'static str,
    vbs_name: &'static str,
    log_subdir: &'static str,
    is_server: bool,
}

const CLIENT_SPEC: AutostartSpec = AutostartSpec {
    service_name: "data-sentinel.service",
    desktop_name: "data-sentinel.desktop",
    desktop_title: "DataSentinel",
    desktop_comment: "本地敏感数据扫描与落盘监控",
    systemd_desc: "DataSentinel sensitive data scanner",
    launch_label: "com.datasentinel.scanner",
    windows_task: "DataSentinel",
    vbs_name: "launch-daemon.vbs",
    log_subdir: "DataSentinel",
    is_server: false,
};

const SERVER_SPEC: AutostartSpec = AutostartSpec {
    service_name: "data-sentinel-server.service",
    desktop_name: "data-sentinel-server.desktop",
    desktop_title: "DataSentinel Server",
    desktop_comment: "数据哨兵集中管理服务端",
    systemd_desc: "DataSentinel central server",
    launch_label: "com.datasentinel.server",
    windows_task: "DataSentinelServer",
    vbs_name: "launch-server.vbs",
    log_subdir: "DataSentinelServer",
    is_server: true,
};

pub fn install(config_path: &Path) -> Result<()> {
    imp::install(config_path, &CLIENT_SPEC, true)
}

pub fn uninstall() -> Result<()> {
    imp::uninstall(&CLIENT_SPEC)
}

pub fn status() -> Result<String> {
    imp::status(&CLIENT_SPEC)
}

/// 检查客户端当前是否已安装开机自启项。
pub fn is_installed() -> bool {
    status()
        .map(|text| text.contains("已安装"))
        .unwrap_or(false)
}

/// 安装服务端开机自启任务；`activate_now` 为 `false` 时仅写入并启用自启配置，不立即拉起后台进程。
pub fn install_server(config_path: &Path, activate_now: bool) -> Result<()> {
    imp::install(config_path, &SERVER_SPEC, activate_now)
}

pub fn uninstall_server() -> Result<()> {
    imp::uninstall(&SERVER_SPEC)
}

pub fn status_server() -> Result<String> {
    imp::status(&SERVER_SPEC)
}

/// 检查服务端当前是否已安装开机自启项。
pub fn is_server_installed() -> bool {
    status_server()
        .map(|text| text.contains("已安装"))
        .unwrap_or(false)
}

fn exe_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("无法获取当前可执行文件路径")?;
    #[cfg(target_os = "windows")]
    {
        // Avoid `\\?\` extended-length paths in Task Scheduler / registry values.
        Ok(exe)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(exe.canonicalize().unwrap_or(exe))
    }
}

fn config_absolute(config_path: &Path) -> Result<PathBuf> {
    let absolute = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(config_path)
    };
    #[cfg(target_os = "windows")]
    {
        Ok(absolute)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(absolute.canonicalize().unwrap_or(absolute))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use anyhow::{Context, Result};

    use super::{config_absolute, exe_path, AutostartSpec};
    use crate::config::ensure_private_dir;

    fn exec_line(exe: &str, config: &str, spec: &AutostartSpec, desktop: bool) -> String {
        let q = if desktop {
            quote_desktop
        } else {
            quote_systemd
        };
        if spec.is_server {
            format!("{} --config {} run", q(exe), q(config))
        } else {
            format!("{} daemon --config {}", q(exe), q(config))
        }
    }

    pub fn install(config_path: &Path, spec: &AutostartSpec, activate_now: bool) -> Result<()> {
        let exe = exe_path()?;
        let config = config_absolute(config_path)?;
        let unit_dir = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("systemd/user");
        ensure_private_dir(&unit_dir)?;
        let unit_path = unit_dir.join(spec.service_name);
        let exec = exec_line(
            &exe.to_string_lossy(),
            &config.to_string_lossy(),
            spec,
            false,
        );
        let unit = format!(
            "[Unit]\n\
             Description={desc}\n\
             After=graphical-session.target\n\
             StartLimitIntervalSec=300\n\
             StartLimitBurst=5\n\
             \n\
             [Service]\n\
             Type=simple\n\
             ExecStart={exec}\n\
             Restart=on-failure\n\
             RestartSec=10\n\
             StandardOutput=journal\n\
             StandardError=journal\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            desc = spec.systemd_desc,
        );
        fs::write(&unit_path, &unit)
            .with_context(|| format!("无法写入 systemd 服务 {}", unit_path.display()))?;

        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let enable_args: &[&str] = if activate_now {
            &["--user", "enable", "--now", spec.service_name]
        } else {
            &["--user", "enable", spec.service_name]
        };
        let enable = Command::new("systemctl").args(enable_args).status();
        if matches!(reload, Ok(status) if status.success())
            && matches!(enable, Ok(status) if status.success())
        {
            println!("已安装 systemd 用户服务: {}", unit_path.display());
            println!("开机登录后将自动启动 {}。", spec.desktop_title);
            return Ok(());
        }

        // Fallback for minimal Kylin/Linux images without a usable systemd user manager.
        let autostart_dir = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("autostart");
        ensure_private_dir(&autostart_dir)?;
        let desktop_path = autostart_dir.join(spec.desktop_name);
        let desktop_exec = exec_line(
            &exe.to_string_lossy(),
            &config.to_string_lossy(),
            spec,
            true,
        );
        let desktop = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name={title}\n\
             Comment={comment}\n\
             Exec={desktop_exec}\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n\
             NoDisplay=false\n",
            title = spec.desktop_title,
            comment = spec.desktop_comment,
        );
        fs::write(&desktop_path, desktop)
            .with_context(|| format!("无法写入 XDG 自启文件 {}", desktop_path.display()))?;
        println!(
            "systemd 不可用，已写入 XDG 自启文件: {}",
            desktop_path.display()
        );
        Ok(())
    }

    pub fn uninstall(spec: &AutostartSpec) -> Result<()> {
        let unit_path = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("systemd/user")
            .join(spec.service_name);
        if unit_path.exists() {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", spec.service_name])
                .status();
            let _ = fs::remove_file(&unit_path);
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
            println!("已移除 systemd 用户服务。");
        }
        let desktop_path = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("autostart")
            .join(spec.desktop_name);
        if desktop_path.exists() {
            let _ = fs::remove_file(&desktop_path);
            println!("已移除 XDG 自启文件。");
        }
        Ok(())
    }

    pub fn status(spec: &AutostartSpec) -> Result<String> {
        let unit_path = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("systemd/user")
            .join(spec.service_name);
        let desktop_path = dirs::config_dir()
            .context("无法定位用户配置目录")?
            .join("autostart")
            .join(spec.desktop_name);
        let mut lines = Vec::new();
        lines.push(format!(
            "systemd 用户服务: {} ({})",
            if unit_path.exists() {
                "已安装"
            } else {
                "未安装"
            },
            unit_path.display()
        ));
        let enabled = Command::new("systemctl")
            .args(["--user", "is-enabled", spec.service_name])
            .output();
        if let Ok(output) = enabled {
            lines.push(format!(
                "systemctl is-enabled: {}",
                String::from_utf8_lossy(&output.stdout).trim()
            ));
        }
        lines.push(format!(
            "XDG 自启文件: {} ({})",
            if desktop_path.exists() {
                "已安装"
            } else {
                "未安装"
            },
            desktop_path.display()
        ));
        Ok(lines.join("\n"))
    }

    fn quote_systemd(value: &str) -> String {
        if value
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\\' | '$' | '`'))
        {
            format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            value.to_string()
        }
    }

    fn quote_desktop(value: &str) -> String {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('`', "\\`")
            .replace('$', "\\$")
            .replace('%', "%%");
        format!("\"{escaped}\"")
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use anyhow::{bail, Context, Result};

    use super::{config_absolute, exe_path, AutostartSpec};
    use crate::config::ensure_private_dir;

    pub fn install(config_path: &Path, spec: &AutostartSpec, activate_now: bool) -> Result<()> {
        let exe = exe_path()?;
        let config = config_absolute(config_path)?;
        let home = dirs::home_dir().context("无法定位用户主目录")?;
        let launch_dir = home.join("Library/LaunchAgents");
        let log_dir = home.join("Library/Logs").join(spec.log_subdir);
        ensure_private_dir(&launch_dir)?;
        ensure_private_dir(&log_dir)?;
        let plist_path = launch_dir.join(format!("{}.plist", spec.launch_label));

        let args_xml = if spec.is_server {
            format!(
                "    <string>{}</string>\n    <string>--config</string>\n    <string>{}</string>\n    <string>run</string>",
                xml_escape(&exe.to_string_lossy()),
                xml_escape(&config.to_string_lossy())
            )
        } else {
            format!(
                "    <string>{}</string>\n    <string>daemon</string>\n    <string>--config</string>\n    <string>{}</string>",
                xml_escape(&exe.to_string_lossy()),
                xml_escape(&config.to_string_lossy())
            )
        };

        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{stdout}</string>
  <key>StandardErrorPath</key>
  <string>{stderr}</string>
</dict>
</plist>
"#,
            label = spec.launch_label,
            stdout = xml_escape(&log_dir.join("stdout.log").to_string_lossy()),
            stderr = xml_escape(&log_dir.join("stderr.log").to_string_lossy()),
        );
        fs::write(&plist_path, plist)
            .with_context(|| format!("无法写入 LaunchAgent {}", plist_path.display()))?;

        if !activate_now {
            println!("已安装 LaunchAgent: {}", plist_path.display());
            return Ok(());
        }

        let uid = current_uid()?;
        // Idempotent reinstall: unload an old instance first if present.
        let _ = Command::new("launchctl")
            .arg("bootout")
            .arg(format!("gui/{uid}/{}", spec.launch_label))
            .status();
        let bootstrap = Command::new("launchctl")
            .arg("bootstrap")
            .arg(format!("gui/{uid}"))
            .arg(&plist_path)
            .status();
        if matches!(bootstrap, Ok(status) if status.success()) {
            println!("已安装 LaunchAgent: {}", plist_path.display());
            return Ok(());
        }

        let load = Command::new("launchctl")
            .arg("load")
            .arg("-w")
            .arg(&plist_path)
            .status();
        match load {
            Ok(status) if status.success() => {
                println!("已安装 LaunchAgent: {}", plist_path.display());
                Ok(())
            }
            _ => bail!("launchctl 加载失败，请检查 {}", plist_path.display()),
        }
    }

    pub fn uninstall(spec: &AutostartSpec) -> Result<()> {
        let home = dirs::home_dir().context("无法定位用户主目录")?;
        let plist_path = home
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", spec.launch_label));
        if !plist_path.exists() {
            println!("未找到 LaunchAgent，无需卸载。");
            return Ok(());
        }
        let uid = current_uid()?;
        let _ = Command::new("launchctl")
            .arg("bootout")
            .arg(format!("gui/{uid}/{}", spec.launch_label))
            .status();
        let _ = Command::new("launchctl")
            .arg("unload")
            .arg(&plist_path)
            .status();
        fs::remove_file(&plist_path)
            .with_context(|| format!("无法删除 {}", plist_path.display()))?;
        println!("已移除 LaunchAgent。");
        Ok(())
    }

    pub fn status(spec: &AutostartSpec) -> Result<String> {
        let home = dirs::home_dir().context("无法定位用户主目录")?;
        let plist_path = home
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", spec.launch_label));
        let uid = current_uid()?;
        let output = Command::new("launchctl")
            .arg("print")
            .arg(format!("gui/{uid}/{}", spec.launch_label))
            .output();
        let state = match output {
            Ok(output) if output.status.success() => "已加载",
            _ => "未加载",
        };
        Ok(format!(
            "LaunchAgent: {} ({})\n运行状态: {}",
            if plist_path.exists() {
                "已安装"
            } else {
                "未安装"
            },
            plist_path.display(),
            state
        ))
    }

    fn current_uid() -> Result<String> {
        let output = Command::new("id")
            .arg("-u")
            .output()
            .context("无法执行 id -u")?;
        if !output.status.success() {
            bail!("id -u 返回失败");
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn xml_escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use anyhow::{bail, Context, Result};

    use super::{config_absolute, exe_path, AutostartSpec};

    fn vbs_launcher_path(spec: &AutostartSpec) -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("DataSentinel")
            .join(spec.vbs_name)
    }

    fn write_vbs_launcher(exe: &Path, config: &Path, spec: &AutostartSpec) -> Result<PathBuf> {
        let vbs_path = vbs_launcher_path(spec);
        if let Some(parent) = vbs_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("无法创建自启脚本目录 {}", parent.display()))?;
        }
        let exe_str = exe.display().to_string().replace('"', "\"\"");
        let cfg_str = config.display().to_string().replace('"', "\"\"");
        let cmd = if spec.is_server {
            format!("\"\"\"{exe_str}\"\" --config \"\"{cfg_str}\"\" run\"")
        } else {
            format!("\"\"\"{exe_str}\"\" daemon --config \"\"{cfg_str}\"\"\"")
        };
        let script = format!("CreateObject(\"WScript.Shell\").Run {cmd}, 0, False\r\n");
        std::fs::write(&vbs_path, script)
            .with_context(|| format!("无法写入静默自启脚本 {}", vbs_path.display()))?;
        Ok(vbs_path)
    }

    pub fn install(config_path: &Path, spec: &AutostartSpec, _activate_now: bool) -> Result<()> {
        let exe = exe_path()?;
        let config = config_absolute(config_path)?;
        // 通过 wscript.exe 拉起 VBS 静默启动守护进程，避免弹出黑色控制台窗口并规避 /TR 261 字符限制。
        let vbs_path = write_vbs_launcher(&exe, &config, spec)?;
        let command = format!("wscript.exe \"{}\"", vbs_path.display());

        let status = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                spec.windows_task,
                "/SC",
                "ONLOGON",
                "/DELAY",
                "0000:30",
                "/RL",
                "LIMITED",
                "/TR",
            ])
            .arg(command.as_str())
            .arg("/F")
            .status();
        if matches!(status, Ok(status) if status.success()) {
            println!("已创建登录静默启动任务计划: {}", spec.windows_task);
            return Ok(());
        }

        let run_key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let status = Command::new("reg")
            .args([
                "add",
                run_key,
                "/v",
                spec.windows_task,
                "/t",
                "REG_SZ",
                "/d",
            ])
            .arg(command.as_str())
            .arg("/f")
            .status();
        if matches!(status, Ok(status) if status.success()) {
            println!("任务计划创建失败，已写入注册表静默自启项: {run_key}");
            return Ok(());
        }
        bail!("无法安装 Windows 自启项（任务计划与注册表均失败）");
    }

    pub fn uninstall(spec: &AutostartSpec) -> Result<()> {
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", spec.windows_task, "/F"])
            .status();
        let run_key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let _ = Command::new("reg")
            .args(["delete", run_key, "/v", spec.windows_task, "/f"])
            .status();
        let _ = std::fs::remove_file(vbs_launcher_path(spec));
        println!("已移除 Windows 自启项。");
        Ok(())
    }

    pub fn status(spec: &AutostartSpec) -> Result<String> {
        let task = Command::new("schtasks")
            .args(["/Query", "/TN", spec.windows_task])
            .output();
        let task_state = match task {
            Ok(output) if output.status.success() => "已安装",
            _ => "未安装",
        };
        let run_key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let registry = Command::new("reg")
            .args(["query", run_key, "/v", spec.windows_task])
            .output();
        let registry_state = match registry {
            Ok(output) if output.status.success() => "已安装",
            _ => "未安装",
        };
        Ok(format!(
            "任务计划: {task_state}\n注册表 Run 项: {registry_state}"
        ))
    }
}
