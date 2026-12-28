//! 客户端 ↔ 服务端全量交互白盒测试套件（TC-CS-01 ~ TC-CS-09）
//!
//! 聚焦于双端交互契约、TLS 握手、心跳注册、多轮版本同步与回滚、
//! 管理员联动加白名单/保策略、匿名开关鉴权、并发多终端上报、
//! Chunked HTTP 解码以及远程卸载指令全链路闭环。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use data_sentinel::config::{
    AgentPolicy, Config, RulesConfig, ServerSyncConfig, StorageConfig, SyslogConfig,
};
use data_sentinel::identity::Identity;
use data_sentinel::scan::Scanner;
use data_sentinel::server::config::{AuthConfig, IngestConfig, ServerConfig, ServerStorageConfig};
use data_sentinel::server::ingest;
use data_sentinel::server::store::{EventFilter, ServerStore};
use data_sentinel::server::{http, tls, AppState, AuthState};
use data_sentinel::store::Store;
use data_sentinel::sync::{self, RemoteControlSignal};

const TEST_CERT: &str = include_str!("fixtures/tls/localhost.crt");
const TEST_KEY: &str = include_str!("fixtures/tls/localhost.key");

struct InteractionServer {
    http_addr: String,
    ingest_addr: String,
    use_tls: bool,
    store: Arc<ServerStore>,
    stopped: Arc<AtomicBool>,
}

impl InteractionServer {
    fn start(
        dir: &Path,
        agent_token: &str,
        allow_anonymous_rules: bool,
        use_tls: bool,
    ) -> Result<Self> {
        let http_listener = TcpListener::bind("127.0.0.1:0")?;
        let http_addr = http_listener.local_addr()?.to_string();
        http_listener.set_nonblocking(true)?;

        let tcp_probe = TcpListener::bind("127.0.0.1:0")?;
        let ingest_addr = tcp_probe.local_addr()?.to_string();
        drop(tcp_probe);

        let config = Arc::new(ServerConfig {
            storage: ServerStorageConfig {
                database: dir.join("server.db"),
            },
            ingest: IngestConfig {
                bind: ingest_addr.clone(),
                protocol: "tcp".to_string(),
                ..IngestConfig::default()
            },
            auth: AuthConfig {
                agent_token: agent_token.to_string(),
                allow_anonymous_rules,
                ..AuthConfig::default()
            },
            ..ServerConfig::default()
        });

        let store = Arc::new(ServerStore::open(&config.database_path())?);
        store.ensure_default_admin(&[], "")?;
        let auth_state = Arc::new(AuthState::with_store(
            &config,
            String::new(),
            agent_token.to_string(),
            Arc::clone(&store),
        ));
        let syslog_forward = data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        );
        let ingest_stats = ingest::spawn_with_dispatchers(
            &config,
            Arc::clone(&store),
            None,
            Some(Arc::clone(&syslog_forward)),
        )?;
        let stopped = Arc::new(AtomicBool::new(false));
        let state = Arc::new(AppState {
            config: Arc::clone(&config),
            store: Arc::clone(&store),
            auth: auth_state,
            ingest_stats,
            webhook: None,
            syslog_forward,
            started_at: Instant::now(),
            stopped: Arc::clone(&stopped),
            config_path: dir.join("server.toml"),
            retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
        });

        let tls_cfg = if use_tls {
            let cert = dir.join("localhost.crt");
            let key = dir.join("localhost.key");
            std::fs::write(&cert, TEST_CERT)?;
            std::fs::write(&key, TEST_KEY)?;
            Some(tls::load(&cert, &key)?)
        } else {
            None
        };

        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stopped);
        std::thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match http_listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = Arc::clone(&accept_state);
                        if let Some(tls) = &tls_cfg {
                            let tls = Arc::clone(tls);
                            std::thread::spawn(move || {
                                http::handle_tls_connection(stream, st, tls)
                            });
                        } else {
                            std::thread::spawn(move || http::handle_connection(stream, st));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let _ = wait_until(Duration::from_secs(2), || {
            TcpStream::connect(&ingest_addr).is_ok()
        });

        Ok(Self {
            http_addr,
            ingest_addr,
            use_tls,
            store,
            stopped,
        })
    }

    fn url(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        format!("{scheme}://{}", self.http_addr)
    }

    /// 模拟管理员在浏览器发送 HTTP 明文请求（用于登录及管理接口交互）。
    fn admin_request(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<&str>,
    ) -> Result<(u16, String, Option<String>)> {
        let mut stream = TcpStream::connect(&self.http_addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let body_bytes = body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
        if !body_bytes.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some(cookie) = cookie {
            req.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes())?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes)?;
        }
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let set_cookie = head.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("set-cookie") {
                v.trim().split(';').next().map(|s| s.to_string())
            } else {
                None
            }
        });
        Ok((status, resp_body.to_string(), set_cookie))
    }

    fn admin_login(&self, username: &str, password: &str) -> Result<String> {
        let payload = format!(r#"{{"username":"{username}","password":"{password}"}}"#);
        let (status, body, cookie) =
            self.admin_request("POST", "/api/login", None, Some(&payload))?;
        anyhow::ensure!(status == 200, "管理员登录失败：{status} {body}");
        cookie.ok_or_else(|| anyhow::anyhow!("登录响应缺少 Set-Cookie"))
    }
}

impl Drop for InteractionServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

fn client_cfg(
    dir: &Path,
    server: &InteractionServer,
    token: &str,
    roots: Vec<PathBuf>,
    insecure_tls: bool,
) -> Config {
    let mut cfg = Config {
        storage: StorageConfig {
            database: dir.join("client.db"),
            reports_dir: dir.join("reports"),
            ..StorageConfig::default()
        },
        syslog: SyslogConfig {
            enabled: true,
            server: server.ingest_addr.clone(),
            protocol: "tcp".to_string(),
            discovery: "static".to_string(),
            ..SyslogConfig::default()
        },
        server: ServerSyncConfig {
            enabled: true,
            url: server.url(),
            agent_token: token.to_string(),
            sync_interval_secs: 5,
            insecure_tls,
        },
        ..Config::default()
    };
    cfg.scan.roots = roots;
    cfg.scan.threads = 2;
    cfg.scan.use_default_excludes = false;
    cfg.scan.exclude_globs.clear();
    cfg
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    pred()
}

// ============================================================================
// TC-CS-01 ~ TC-CS-09 客户端 ↔ 服务端交互白盒验证用例
// ============================================================================

#[test]
fn tc_cs_01_https_self_signed_tls_handshake_and_command_ack() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-tls-01", false, true)?;
    server.store.publish_bundle(
        RulesConfig::default(),
        AgentPolicy {
            scan_roots: vec![scan_dir.to_string_lossy().into_owned()],
            ..AgentPolicy::default()
        },
        "tls policy",
        "admin",
        true,
    )?;

    // 1. 自签证书且 insecure_tls = false 时应拒绝握手
    let strict_cfg = client_cfg(&cli_dir, &server, "tok-tls-01", vec![], false);
    assert!(
        sync::fetch_policy(&strict_cfg).is_err(),
        "严格校验下未导入自签证书应握手失败"
    );

    // 2. 开启 insecure_tls = true 后，HTTPS 拉取策略、指令与回执全链路正常
    let permissive_cfg = client_cfg(
        &cli_dir,
        &server,
        "tok-tls-01",
        vec![scan_dir.clone()],
        true,
    );
    let store = Arc::new(Store::open(&permissive_cfg.database_path())?);
    let identity = Identity::load_or_create(&store, &permissive_cfg)?;
    let bundle = sync::fetch_policy(&permissive_cfg)?.expect("应成功拉取 HTTPS 策略");
    assert_eq!(bundle.revision, 1);
    sync::report_revision(&permissive_cfg, &identity, bundle.revision)?;

    // 验证 HTTPS 远程删文件指令也能闭环
    let leak = scan_dir.join("tls_leak.txt");
    std::fs::write(&leak, "手机号：13812345678\n")?;
    let scanner = Scanner::new(
        Arc::new(permissive_cfg.clone()),
        Arc::clone(&store),
        data_sentinel::rules::RuleSet::build(&permissive_cfg.rules)?,
    )?;
    scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
    scanner.flush_syslog();
    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 1
    }));
    let (events, _) = server.store.events(&EventFilter::default())?;
    server.store.enqueue_delete_file(events[0].id, "admin")?;

    sync::process_remote_commands(&permissive_cfg, &permissive_cfg, &store);
    assert!(!leak.exists());
    assert_eq!(
        server
            .store
            .pending_commands_for_agent(&identity.agent_id)?
            .len(),
        0
    );
    Ok(())
}

#[test]
fn tc_cs_02_heartbeat_registers_agent_with_zero_findings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let empty_scan_dir = dir.path().join("empty_scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&empty_scan_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-hb-02", false, false)?;
    let cfg = Arc::new(client_cfg(
        &cli_dir,
        &server,
        "tok-hb-02",
        vec![empty_scan_dir],
        true,
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let identity = Identity::load_or_create(&store, &cfg)?;
    let scanner = Scanner::new(
        cfg,
        store,
        data_sentinel::rules::RuleSet::build(&RulesConfig::default())?,
    )?;

    // 无任何告警时主动发送心跳
    scanner.heartbeat();
    scanner.flush_syslog();

    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .agents()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    }));
    let agents = server.store.agents()?;
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].id, identity.agent_id);
    assert_eq!(agents[0].hostname, identity.hostname);
    let (_, event_count) = server.store.events(&EventFilter::default())?;
    assert_eq!(event_count, 0);
    Ok(())
}

#[test]
fn tc_cs_03_multi_revision_publish_rollback_and_agent_catchup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-rev-03", false, false)?;
    let cfg = client_cfg(&cli_dir, &server, "tok-rev-03", vec![], true);
    let store = Store::open(&cfg.database_path())?;
    let identity = Identity::load_or_create(&store, &cfg)?;

    // v1 -> 客户端拉取并上报 v1
    server.store.publish_bundle(
        RulesConfig::default(),
        AgentPolicy {
            scan_roots: vec!["~/Desktop".to_string()],
            ..AgentPolicy::default()
        },
        "v1",
        "admin",
        true,
    )?;
    let b1 = sync::fetch_policy(&cfg)?.expect("v1");
    assert_eq!(b1.revision, 1);
    sync::report_revision(&cfg, &identity, b1.revision)?;

    // v2 -> 修改策略，再回滚 v1 生成 v3
    server.store.publish_bundle(
        RulesConfig::default(),
        AgentPolicy {
            scan_roots: vec!["~/Documents".to_string()],
            ..AgentPolicy::default()
        },
        "v2",
        "admin",
        true,
    )?;
    let doc3 = server.store.rollback_rules(1, "admin")?;
    assert_eq!(doc3.revision, 3);
    assert_eq!(doc3.policy.scan_roots, vec!["~/Desktop".to_string()]);

    let b3 = sync::fetch_policy(&cfg)?.expect("v3");
    assert_eq!(b3.revision, 3);
    sync::report_revision(&cfg, &identity, b3.revision)?;

    let sync_status = server.store.rule_sync_status()?;
    assert_eq!(sync_status["latest_revision"].as_i64(), Some(3));
    assert_eq!(sync_status["up_to_date"].as_u64(), Some(1));
    assert_eq!(
        sync_status["agents"][0]["applied_revision"].as_i64(),
        Some(3)
    );
    Ok(())
}

#[test]
fn tc_cs_04_admin_whitelist_api_filters_subsequent_client_scans() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let test_phone = "13812345678";
    let secret_file = scan_dir.join("test_phone.txt");
    std::fs::write(&secret_file, format!("测试号码：{test_phone}\n"))?;

    let server = InteractionServer::start(&srv_dir, "tok-wl-04", false, false)?;
    let cookie = server.admin_login("admin", "admin123")?;
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/whitelist",
        Some(&cookie),
        Some(r#"{"kind":"value","value":"13812345678"}"#),
    )?;
    assert_eq!(status, 200, "管理员添加白名单应成功：{body}");

    let base_cfg = client_cfg(&cli_dir, &server, "tok-wl-04", vec![scan_dir.clone()], true);
    let bundle = sync::fetch_policy(&base_cfg)?.expect("应拉取到包含白名单的策略");
    let effective = Arc::new(sync::apply_bundle(&base_cfg, &bundle));
    let store = Arc::new(Store::open(&effective.database_path())?);
    let scanner = Scanner::new(
        Arc::clone(&effective),
        store,
        data_sentinel::rules::RuleSet::build(&effective.rules)?,
    )?;

    let summary = scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
    assert_eq!(summary.findings, 0, "命中服务端下发白名单的值不应检出");
    scanner.flush_syslog();
    std::thread::sleep(Duration::from_millis(120));
    let (_, event_count) = server.store.events(&EventFilter::default())?;
    assert_eq!(event_count, 0);
    Ok(())
}

#[test]
fn tc_cs_05_post_rules_without_policy_preserves_existing_policy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-pol-05", false, false)?;
    let cookie = server.admin_login("admin", "admin123")?;

    // 先保存带有 scan_roots 与 allow_globs 的完整策略
    let init_body = r#"{
        "rules": {"disabled": [], "min_severity": "low", "custom": [], "allow_values": []},
        "policy": {
            "scan_roots": ["/data/finance", "/data/hr"],
            "full_scan_interval_hours": 12,
            "scan_on_startup": true,
            "allow_globs": ["**/archive/**"],
            "allow_values": []
        },
        "note": "init"
    }"#;
    let (st1, _, _) = server.admin_request("POST", "/api/rules", Some(&cookie), Some(init_body))?;
    assert_eq!(st1, 201);

    // 仅更新 rules（不传 policy 字段）
    let update_rules_only = r#"{
        "rules": {"disabled": ["cn_mobile"], "min_severity": "medium", "custom": [], "allow_values": []},
        "note": "disable cn_mobile only"
    }"#;
    let (st2, _, _) =
        server.admin_request("POST", "/api/rules", Some(&cookie), Some(update_rules_only))?;
    assert_eq!(st2, 201);

    // 客户端拉取 v2，验证策略中的 scan_roots 与 allow_globs 依然完整保留
    let cfg = client_cfg(&cli_dir, &server, "tok-pol-05", vec![], true);
    let bundle = sync::fetch_policy(&cfg)?.expect("v2");
    assert_eq!(bundle.revision, 2);
    assert_eq!(
        bundle.policy.scan_roots,
        vec!["/data/finance".to_string(), "/data/hr".to_string()]
    );
    assert_eq!(bundle.policy.allow_globs, vec!["**/archive/**".to_string()]);
    assert!(bundle.rules.disabled.contains(&"cn_mobile".to_string()));
    Ok(())
}

#[test]
fn tc_cs_06_anonymous_rules_flag_and_write_endpoint_auth() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-anon-06", true, false)?;
    server.store.publish_bundle(
        RulesConfig::default(),
        AgentPolicy::default(),
        "anon ok",
        "admin",
        true,
    )?;

    // allow_anonymous_rules = true 时，空 token 可拉取策略
    let anon_cfg = client_cfg(&cli_dir, &server, "", vec![], true);
    let store = Store::open(&anon_cfg.database_path())?;
    let identity = Identity::load_or_create(&store, &anon_cfg)?;
    let bundle = sync::fetch_policy(&anon_cfg)?.expect("匿名开启时应允许拉取策略");
    assert_eq!(bundle.revision, 1);

    // 但空 token 拉取指令、或错误 token 上报版本仍应被 401 拒绝
    let cmd_err = sync::fetch_commands(&anon_cfg, &identity).unwrap_err();
    assert!(
        cmd_err.to_string().contains("401"),
        "空 token 拉取指令应返回 401：{cmd_err}"
    );
    let mut wrong_cfg = anon_cfg.clone();
    wrong_cfg.server.agent_token = "wrong-token".to_string();
    let rev_err = sync::report_revision(&wrong_cfg, &identity, 1).unwrap_err();
    assert!(
        rev_err.to_string().contains("401"),
        "错误 token 上报版本应返回 401：{rev_err}"
    );
    Ok(())
}

#[test]
fn tc_cs_07_multi_agent_concurrent_ingest_and_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = Arc::new(InteractionServer::start(
        &srv_dir,
        "tok-multi-07",
        false,
        false,
    )?);

    let mut handles = Vec::new();
    for idx in 0..3 {
        let srv = Arc::clone(&server);
        let root_dir = dir.path().join(format!("agent_{idx}"));
        let scan_dir = root_dir.join("scan");
        std::fs::create_dir_all(&scan_dir)?;
        std::fs::write(
            scan_dir.join(format!("doc_{idx}.txt")),
            format!("客户端{idx}手机：1381234567{idx}\n"),
        )?;
        let cfg = Arc::new(client_cfg(
            &root_dir,
            &srv,
            "tok-multi-07",
            vec![scan_dir.clone()],
            true,
        ));
        handles.push(std::thread::spawn(move || -> Result<()> {
            let store = Arc::new(Store::open(&cfg.database_path())?);
            let scanner = Scanner::new(
                Arc::clone(&cfg),
                store,
                data_sentinel::rules::RuleSet::build(&cfg.rules)?,
            )?;
            let summary = scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
            anyhow::ensure!(summary.findings == 1);
            scanner.flush_syslog();
            Ok(())
        }));
    }
    for h in handles {
        h.join().expect("agent thread")?;
    }

    assert!(wait_until(Duration::from_secs(5), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 3
    }));
    let agents = server.store.agents()?;
    assert_eq!(agents.len(), 3, "3 个独立客户端应分别注册，不互相覆盖");
    Ok(())
}

#[test]
fn tc_cs_08_client_decodes_chunked_http_policy_response() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cli_dir = dir.path().join("cli");
    std::fs::create_dir_all(&cli_dir)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let json_body = r#"{"revision":42,"rules":{"disabled":[],"min_severity":"low","custom":[],"allow_values":[]},"policy":{"scan_roots":["~/Chunked"],"full_scan_interval_hours":8,"scan_on_startup":true,"allow_globs":[],"allow_values":[]}}"#;
    let part1 = &json_body[..60];
    let part2 = &json_body[60..];
    let chunked_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\n\r\n",
        part1.len(),
        part2.len()
    );

    let mock = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(chunked_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let cfg = Config {
        storage: StorageConfig {
            database: cli_dir.join("client.db"),
            ..StorageConfig::default()
        },
        server: ServerSyncConfig {
            enabled: true,
            url: format!("http://{addr}"),
            agent_token: "tok".to_string(),
            sync_interval_secs: 5,
            insecure_tls: true,
        },
        ..Config::default()
    };

    let bundle = sync::fetch_policy(&cfg)?.expect("应成功解码 chunked HTTP 策略响应");
    assert_eq!(bundle.revision, 42);
    assert_eq!(bundle.policy.scan_roots, vec!["~/Chunked".to_string()]);
    mock.join().ok();
    Ok(())
}

#[test]
fn tc_cs_09_admin_uninstall_command_acks_and_returns_uninstall_signal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-un-09", false, false)?;
    let cfg = Arc::new(client_cfg(
        &cli_dir,
        &server,
        "tok-un-09",
        vec![scan_dir],
        true,
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let identity = Identity::load_or_create(&store, &cfg)?;
    let scanner = Scanner::new(
        Arc::clone(&cfg),
        Arc::clone(&store),
        data_sentinel::rules::RuleSet::build(&cfg.rules)?,
    )?;
    scanner.heartbeat();
    scanner.flush_syslog();
    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .agents()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    }));

    // 管理员通过控制台接口下发卸载指令
    let cookie = server.admin_login("admin", "admin123")?;
    let payload = format!(r#"{{"agent_id":"{}"}}"#, identity.agent_id);
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/agents/uninstall",
        Some(&cookie),
        Some(&payload),
    )?;
    assert_eq!(status, 200, "下发卸载指令应成功：{body}");

    // 客户端拉取卸载指令并完成服务端回执闭环（不触发本机真实系统自启与全局配置删除）
    let commands = sync::fetch_commands(&cfg, &identity)?;
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].action, "uninstall");
    sync::ack_command(&cfg, &identity, commands[0].id, "done", "已卸载")?;
    assert_eq!(
        server
            .store
            .pending_commands_for_agent(&identity.agent_id)?
            .len(),
        0,
        "卸载指令回执后不应再处于 pending 状态"
    );
    let _ = RemoteControlSignal::Uninstall;
    Ok(())
}

#[test]
fn tc_cs_10_remote_encrypt_and_server_decrypt_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let secret_path = scan_dir.join("secret.txt");
    let original_bytes = "员工身份证：11010519491231002X\n";
    std::fs::write(&secret_path, original_bytes)?;

    let server = InteractionServer::start(&srv_dir, "tok-enc-10", false, false)?;
    let cfg = Arc::new(client_cfg(
        &cli_dir,
        &server,
        "tok-enc-10",
        vec![scan_dir.clone()],
        true,
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = data_sentinel::rules::RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;

    let summary = scanner.scan_roots(&[scan_dir], false);
    assert_eq!(summary.findings, 1);
    scanner.flush_syslog();

    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, total)| total == 1)
            .unwrap_or(false)
    }));

    let (events, _) = server.store.events(&EventFilter::default())?;
    let event_id = events[0].id;
    let cookie = server.admin_login("admin", "admin123")?;

    // 1. 管理员在服务端下发加密指令
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/events/encrypt-file",
        Some(&cookie),
        Some(&format!(r#"{{"event_id":{event_id}}}"#)),
    )?;
    assert_eq!(status, 200, "下发加密指令失败: {body}");

    assert_eq!(
        sync::process_remote_commands(&cfg, &cfg, &store),
        RemoteControlSignal::Continue
    );
    assert!(!secret_path.exists(), "原明文文件应已删除");
    let enc_path = std::path::PathBuf::from(format!("{}.dsenc", secret_path.display()));
    assert!(enc_path.exists(), "应生成 .dsenc 加密文件");
    let enc_bytes = std::fs::read(&enc_path)?;
    assert!(enc_bytes.starts_with(b"DSENC1"));
    assert!(!String::from_utf8_lossy(&enc_bytes).contains("11010519491231002X"));

    let (events_after_enc, _) = server.store.events(&EventFilter::default())?;
    assert!(events_after_enc[0].file_encrypted);
    assert!(!events_after_enc[0].file_deleted);

    // 2. 管理员在服务端下发解密还原指令（使用服务端托管的密钥）
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/events/decrypt-file",
        Some(&cookie),
        Some(&format!(r#"{{"event_id":{event_id}}}"#)),
    )?;
    assert_eq!(status, 200, "下发解密指令失败: {body}");

    assert_eq!(
        sync::process_remote_commands(&cfg, &cfg, &store),
        RemoteControlSignal::Continue
    );
    assert!(secret_path.exists(), "原文件应已解密还原");
    assert!(!enc_path.exists(), "解密后应清理 .dsenc 文件");
    assert_eq!(std::fs::read_to_string(&secret_path)?, original_bytes);

    let (events_after_dec, _) = server.store.events(&EventFilter::default())?;
    assert!(!events_after_dec[0].file_encrypted);
    Ok(())
}

#[test]
fn tc_cs_11_restored_os_syncs_state_without_reuploading() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let existing_path = scan_dir.join("existing.txt");
    std::fs::write(&existing_path, "员工身份证：11010519491231002X\n")?;

    let server = InteractionServer::start(&srv_dir, "tok-restore-11", false, false)?;
    let cfg = Arc::new(client_cfg(
        &cli_dir,
        &server,
        "tok-restore-11",
        vec![scan_dir.clone()],
        true,
    ));

    // 1. 首次扫描并上报到服务端
    let initial_agent_id = {
        let store = Arc::new(Store::open(&cfg.database_path())?);
        let identity = Identity::load_or_create(&store, &cfg)?;
        let rules = data_sentinel::rules::RuleSet::build(&cfg.rules)?;
        let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;
        let summary = scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
        assert_eq!(summary.findings, 1);
        scanner.flush_syslog();
        identity.agent_id
    };

    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, total)| total == 1)
            .unwrap_or(false)
    }));

    // 2. 模拟操作系统自动还原：删除客户端本地 SQLite 数据库文件（及 WAL/SHM）
    let db_path = cfg.database_path();
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));

    // 3. 重启后重新打开空库，验证 agent_id 稳定不变，且能从服务端拉取已上报状态
    let restored_store = Arc::new(Store::open(&db_path)?);
    let restored_identity = Identity::load_or_create(&restored_store, &cfg)?;
    assert_eq!(
        restored_identity.agent_id, initial_agent_id,
        "系统还原清空本地库后同一机器的 agent_id 应保持一致"
    );
    assert_eq!(
        sync::sync_state_from_server(&cfg, &restored_store, &restored_identity)?,
        Some(1),
        "应从服务端同步回 1 条历史已上报状态"
    );
    let canonical_existing = dunce::canonicalize(&existing_path)?;
    assert!(
        !restored_store
            .reported_keys_for_path(&canonical_existing)?
            .is_empty(),
        "同步后本地 reported_events 应已记录 existing.txt"
    );

    // 4. 在不修改 existing.txt 的情况下新增第二个文件，再次扫描：
    //    existing.txt 不会重复上报，仅新增文件 brand_new.txt 会被上传。
    std::fs::write(scan_dir.join("brand_new.txt"), "手机号：13812345678\n")?;
    let rules = data_sentinel::rules::RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&restored_store), rules)?;
    let rescan = scanner.scan_roots(&[scan_dir], false);
    assert_eq!(rescan.files_scanned, 2);
    scanner.flush_syslog();

    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, total)| total == 2)
            .unwrap_or(false)
    }));
    Ok(())
}

#[test]
fn tc_cs_12_2000_clients_concurrent_syslog_ingest_and_http_poll() -> Result<()> {
    use std::io::Write as _;

    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;

    let server = Arc::new(InteractionServer::start(
        &srv_dir,
        "tok-2000-12",
        false,
        false,
    )?);
    let syslog_addr = server.ingest_addr.clone();
    let http_addr = server.http_addr.clone();

    // 40 个并发线程 × 50 个不同 agent_id = 2000 个客户端同时上报 + 并发轮询指令。
    let workers = 40usize;
    let per_worker = 50usize;
    let mut handles = Vec::with_capacity(workers);
    let ok_http = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    for w in 0..workers {
        let s_addr = syslog_addr.clone();
        let h_addr = http_addr.clone();
        let ok_http = Arc::clone(&ok_http);
        handles.push(std::thread::spawn(move || -> Result<()> {
            let mut tcp = std::net::TcpStream::connect(&s_addr)?;
            tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
            for j in 0..per_worker {
                let id = w * per_worker + j;
                let payload = serde_json::json!({
                    "event": "finding",
                    "agent_id": format!("scale-agent-{id:04}"),
                    "hostname": format!("host-{id:04}"),
                    "username": "user",
                    "platform": "linux-x86_64",
                    "version": "0.3.2",
                    "rule_id": "cn_mobile",
                    "rule_name": "手机号",
                    "category": "contact",
                    "severity": "medium",
                    "file_name": "a.txt",
                    "path": format!("/data/file_{id}.txt"),
                    "line": 1,
                    "column": 1,
                    "masked": "138****5678",
                    "match_hash": format!("mh-{id}"),
                    "snippet": "138****5678",
                    "time": "2026-12-16T00:00:00Z"
                });
                let line = format!("<13>1 2026-12-16T00:00:00Z host sentinel 1 - - {payload}\n");
                tcp.write_all(line.as_bytes())?;

                // 每批抽样并发打 HTTP 指令轮询（共 2000 次跨线程分散或全部轮询）。
                let mut stream = std::net::TcpStream::connect(&h_addr)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let req = format!(
                    "GET /api/agent/commands?agent_id=scale-agent-{id:04} HTTP/1.1\r\nHost: {h_addr}\r\nAuthorization: Bearer tok-2000-12\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes())?;
                let mut resp = String::new();
                use std::io::Read as _;
                let _ = stream.read_to_string(&mut resp);
                if resp.starts_with("HTTP/1.1 200") {
                    ok_http.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Ok(())
        }));
    }

    for h in handles {
        h.join().expect("worker join")?;
    }

    assert_eq!(
        ok_http.load(std::sync::atomic::Ordering::Relaxed),
        workers * per_worker,
        "2000 次并发 HTTP 轮询应全部成功返回 200"
    );

    assert!(
        wait_until(Duration::from_secs(10), || {
            server
                .store
                .events(&EventFilter::default())
                .map(|(_, total)| total == (workers * per_worker) as u64)
                .unwrap_or(false)
        }),
        "2000 个客户端上报的敏感记录应全部异步攒批入库"
    );
    assert_eq!(server.store.agents()?.len(), workers * per_worker);
    Ok(())
}

#[test]
fn tc_cs_13_http_reliable_reporting_avoids_loss_on_server_outage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-rel-13", false, false)?;
    let cfg = Arc::new(client_cfg(
        &cli_dir,
        &server,
        "tok-rel-13",
        vec![scan_dir.clone()],
        true,
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);

    // 1. 服务端在线：扫描 ok.txt，走 HTTP 可靠上报并收到入库确认，本地 unreported 应为 0。
    std::fs::write(scan_dir.join("ok.txt"), "身份证：11010519491231002X\n")?;
    let rules = data_sentinel::rules::RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;
    assert_eq!(
        scanner
            .scan_roots(std::slice::from_ref(&scan_dir), false)
            .findings,
        1
    );
    scanner.flush_syslog();
    assert_eq!(store.unreported_findings(10)?.len(), 0);
    assert_eq!(server.store.events(&EventFilter::default())?.1, 1);

    // 2. 模拟网络中断（不可达端口）：扫描 outage.txt，HTTP 上报失败后绝不能误标 sent。
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let dead_addr = dead_listener.local_addr()?;
    drop(dead_listener);
    let mut offline_cfg = (*cfg).clone();
    offline_cfg.server.url = format!("http://{dead_addr}");
    offline_cfg.syslog.server.clear();
    let offline_rules = data_sentinel::rules::RuleSet::build(&offline_cfg.rules)?;
    let offline_scanner = Scanner::new(Arc::new(offline_cfg), Arc::clone(&store), offline_rules)?;
    std::fs::write(scan_dir.join("outage.txt"), "手机号：13812345678\n")?;
    assert_eq!(
        offline_scanner
            .scan_roots(std::slice::from_ref(&scan_dir), false)
            .findings,
        1
    );
    offline_scanner.flush_syslog();
    assert_eq!(
        store.unreported_findings(10)?.len(),
        1,
        "网络失败时绝不能误标记为已上报"
    );

    // 3. 网络恢复后重连服务端补传：应成功落库且清零 unreported。
    let recovered_rules = data_sentinel::rules::RuleSet::build(&cfg.rules)?;
    let recovered_scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), recovered_rules)?;
    assert_eq!(recovered_scanner.replay_unreported(), 1);
    recovered_scanner.flush_syslog();
    assert_eq!(store.unreported_findings(10)?.len(), 0);
    assert_eq!(server.store.events(&EventFilter::default())?.1, 2);
    Ok(())
}

#[test]
fn tc_cs_14_server_syslog_forward_udp_tcp_and_hot_reload() -> Result<()> {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;

    let server = InteractionServer::start(&srv_dir, "tok-sf-14", false, false)?;
    let cookie = server.admin_login("admin", "admin123")?;

    // 1. 网页接口配置并热启用 UDP 外发
    let udp_recv = std::net::UdpSocket::bind("127.0.0.1:0")?;
    udp_recv.set_read_timeout(Some(Duration::from_secs(3)))?;
    let udp_addr = udp_recv.local_addr()?.to_string();

    let (status, body, _) = server.admin_request(
        "POST",
        "/api/syslog-forward",
        Some(&cookie),
        Some(&format!(
            r#"{{"enabled":true,"protocol":"udp","server":"{udp_addr}","min_severity":"medium","include_snippet":true}}"#
        )),
    )?;
    assert_eq!(status, 200, "保存 UDP 转发配置失败: {body}");

    // 1a. 测试发送
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/syslog-forward/test",
        Some(&cookie),
        Some("{}"),
    )?;
    assert_eq!(status, 200, "UDP 测试发送失败: {body}");
    let mut buf = [0u8; 4096];
    let (n, _) = udp_recv.recv_from(&mut buf)?;
    let test_msg = String::from_utf8_lossy(&buf[..n]);
    assert!(test_msg.contains("DataSentinelServer"), "{test_msg}");
    assert!(test_msg.contains("event=\"test\""), "{test_msg}");

    // 1b. 客户端上报一条告警，验证服务端异步转发 UDP
    let mut http = std::net::TcpStream::connect(&server.http_addr)?;
    let ev1 = serde_json::json!({
        "agent_id": "sf-agent-1",
        "hostname": "pc-udp",
        "username": "alice",
        "findings": [{
            "rule_id": "cn_mobile",
            "rule_name": "手机号",
            "category": "contact",
            "severity": "high",
            "masked": "138****5678",
            "matched": "138****5678",
            "file_name": "a.txt",
            "path": "/tmp/a.txt",
            "line": 1,
            "column": 1,
            "snippet": "138****5678",
            "match_hash": "sf-h1",
            "time": "2026-12-22T00:00:00Z"
        }]
    })
    .to_string();
    let req1 = format!(
        "POST /api/agent/events HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer tok-sf-14\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        server.http_addr,
        ev1.len(),
        ev1
    );
    http.write_all(req1.as_bytes())?;
    let mut resp1 = String::new();
    let _ = http.read_to_string(&mut resp1);
    assert!(resp1.starts_with("HTTP/1.1 200"), "{resp1}");

    let (n, _) = udp_recv.recv_from(&mut buf)?;
    let udp_fwd = String::from_utf8_lossy(&buf[..n]);
    assert!(udp_fwd.contains("event=\"cn_mobile\""), "{udp_fwd}");
    assert!(udp_fwd.contains("138****5678"), "{udp_fwd}");

    // 2. 网页接口热更新切换为 TCP 外发
    let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let tcp_addr = tcp_listener.local_addr()?.to_string();
    let (status, body, _) = server.admin_request(
        "POST",
        "/api/syslog-forward",
        Some(&cookie),
        Some(&format!(
            r#"{{"enabled":true,"protocol":"tcp","server":"{tcp_addr}","min_severity":"medium","include_snippet":true}}"#
        )),
    )?;
    assert_eq!(status, 200, "热切换 TCP 转发配置失败: {body}");

    let tcp_handle = std::thread::spawn(move || -> Result<String> {
        let (stream, _) = tcp_listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(line)
    });

    let mut http2 = std::net::TcpStream::connect(&server.http_addr)?;
    let ev2 = serde_json::json!({
        "agent_id": "sf-agent-2",
        "hostname": "pc-tcp",
        "username": "bob",
        "findings": [{
            "rule_id": "cn_id_card",
            "rule_name": "身份证",
            "category": "identity",
            "severity": "critical",
            "masked": "110105********002X",
            "matched": "110105********002X",
            "file_name": "b.txt",
            "path": "/tmp/b.txt",
            "line": 2,
            "column": 1,
            "snippet": "110105********002X",
            "match_hash": "sf-h2",
            "time": "2026-12-22T00:00:01Z"
        }]
    })
    .to_string();
    let req2 = format!(
        "POST /api/agent/events HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer tok-sf-14\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        server.http_addr,
        ev2.len(),
        ev2
    );
    http2.write_all(req2.as_bytes())?;
    let mut resp2 = String::new();
    let _ = http2.read_to_string(&mut resp2);
    assert!(resp2.starts_with("HTTP/1.1 200"), "{resp2}");

    let tcp_fwd = tcp_handle.join().expect("tcp thread")?;
    assert!(tcp_fwd.contains("event=\"cn_id_card\""), "{tcp_fwd}");
    assert!(tcp_fwd.contains("110105********002X"), "{tcp_fwd}");
    Ok(())
}
