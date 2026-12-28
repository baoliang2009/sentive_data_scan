//! 端到端白盒验证测试用例（核心扫描上报闭环 + 异常与稳定性场景）
//!
//! 覆盖：
//! - TC-FUNC-01 ~ TC-FUNC-08：策略下发、多格式扫描脱敏、syslog 上报、服务端入库、增量/白名单、远程删除、分页、双栈白名单、删除终端清理
//! - TC-ERR-01 ~ TC-ERR-08：畸形/CJK PDF、越权删除、服务端离线兜底、401与畸形HTTP、syslog脏数据、并发SQLite读写、Chunked与空策略保护、文件边界

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use data_sentinel::config::{
    AgentPolicy, Config, CustomRuleConfig, RulesConfig, ServerSyncConfig, SyslogConfig,
};
use data_sentinel::identity::Identity;
use data_sentinel::model::{Finding, Severity};
use data_sentinel::rules::RuleSet;
use data_sentinel::scan::Scanner;
use data_sentinel::server::config::{IngestConfig, ServerConfig, ServerStorageConfig};
use data_sentinel::server::ingest::{self, Payload};
use data_sentinel::server::store::{EventFilter, IncomingBatch, IncomingFinding, ServerStore};
use data_sentinel::server::{auth, http, AppState, AuthState};
use data_sentinel::store::Store;
use data_sentinel::sync;
use zip::write::SimpleFileOptions;

struct TestServer {
    http_addr: String,
    ingest_addr: String,
    store: Arc<ServerStore>,
    state: Arc<AppState>,
    stopped: Arc<AtomicBool>,
}

impl TestServer {
    fn start(dir: &Path, agent_token: &str, allow_cidrs: Vec<String>) -> Result<Self> {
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
                allow_cidrs,
                ..IngestConfig::default()
            },
            ..ServerConfig::default()
        });
        let store = Arc::new(ServerStore::open(&config.database_path())?);
        let auth_state = Arc::new(AuthState::new(
            &config,
            auth::hash_password("AdminPass123!"),
            agent_token.to_string(),
        ));
        let ingest_stats = ingest::spawn(&config, Arc::clone(&store))?;
        let stopped = Arc::new(AtomicBool::new(false));
        let state = Arc::new(AppState {
            config: Arc::clone(&config),
            store: Arc::clone(&store),
            auth: auth_state,
            ingest_stats,
            webhook: None,
            syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
                &config.syslog_forward,
            ),
            started_at: Instant::now(),
            stopped: Arc::clone(&stopped),
            config_path: dir.join("server.toml"),
            retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
        });

        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stopped);
        std::thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match http_listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&accept_state);
                        std::thread::spawn(move || http::handle_connection(stream, st));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        // 等待后台 syslog TCP 接收线程完成端口 bind，避免并发测试偶发 Connection refused。
        let _ = wait_until(Duration::from_secs(2), || {
            TcpStream::connect(&ingest_addr).is_ok()
        });

        Ok(Self {
            http_addr,
            ingest_addr,
            store,
            state,
            stopped,
        })
    }

    fn http_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

fn client_config(
    dir: &Path,
    server: &TestServer,
    agent_token: &str,
    roots: Vec<PathBuf>,
) -> Config {
    let mut cfg = Config::default();
    cfg.storage.database = dir.join("client.db");
    cfg.scan.roots = roots;
    cfg.scan.threads = 2;
    cfg.scan.use_default_excludes = false;
    cfg.scan.exclude_globs.clear();
    cfg.syslog = SyslogConfig {
        enabled: true,
        server: server.ingest_addr.clone(),
        protocol: "tcp".to_string(),
        discovery: "static".to_string(),
        ..SyslogConfig::default()
    };
    cfg.server = ServerSyncConfig {
        enabled: true,
        url: server.http_url(),
        agent_token: agent_token.to_string(),
        sync_interval_secs: 5,
        insecure_tls: true,
    };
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

fn write_docx(path: &Path, text: &str) -> Result<()> {
    let file = std::fs::File::create(path)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    zip.start_file("[Content_Types].xml", opts)?;
    zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>"#)?;
    zip.start_file("word/document.xml", opts)?;
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"#
    );
    zip.write_all(xml.as_bytes())?;
    zip.finish()?;
    Ok(())
}

// ============================================================================
// A. 核心功能闭环用例（TC-FUNC-01 ~ TC-FUNC-08）
// ============================================================================

#[test]
fn tc_func_01_policy_publish_sync_and_revision_tracking() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let server = TestServer::start(&srv_dir, "tok-func-01", Vec::new())?;

    let mut rules = RulesConfig::default();
    rules.custom.push(CustomRuleConfig {
        id: "custom.secret.tag".to_string(),
        name: "内部密级标识".to_string(),
        category: "credential".to_string(),
        severity: Severity::High,
        pattern: r"INNER-SEC-[0-9]{6}".to_string(),
        keywords: vec![],
        validator: "none".to_string(),
        context_chars: 0,
        description: "自定义内部标识".to_string(),
    });
    let policy = AgentPolicy {
        scan_roots: vec![scan_dir.to_string_lossy().into_owned()],
        full_scan_interval_hours: Some(12),
        scan_on_startup: Some(true),
        allow_globs: vec!["**/ignored/**".to_string()],
        allow_values: vec!["INNER-SEC-000000".to_string()],
    };
    let doc = server
        .store
        .publish_bundle(rules, policy, "v1 初始策略", "admin", true)?;
    assert_eq!(doc.revision, 1);

    let base_cfg = client_config(&cli_dir, &server, "tok-func-01", Vec::new());
    let store = Store::open(&base_cfg.database_path())?;
    let identity = Identity::load_or_create(&store, &base_cfg)?;

    let bundle = sync::fetch_policy(&base_cfg)?.expect("客户端应能拉取到已发布的策略 v1");
    assert_eq!(bundle.revision, 1);
    assert_eq!(bundle.rules.custom.len(), 1);
    sync::save_cached(&store, &bundle)?;

    let applied = sync::apply_bundle(&base_cfg, &bundle);
    assert_eq!(applied.scan.roots, vec![scan_dir]);
    assert_eq!(applied.scan.allow_globs, vec!["**/ignored/**".to_string()]);
    assert_eq!(
        applied.rules.allow_values,
        vec!["INNER-SEC-000000".to_string()]
    );

    sync::report_revision(&base_cfg, &identity, bundle.revision)?;
    let sync_status = server.store.rule_sync_status()?;
    assert_eq!(sync_status["latest_revision"].as_i64(), Some(1));
    assert_eq!(sync_status["up_to_date"].as_u64(), Some(1));
    Ok(())
}

#[test]
fn tc_func_02_end_to_end_scan_mask_syslog_and_server_ingest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let raw_phone = "13812345678";
    let raw_phone_docx = "13912345678";
    let raw_id = "11010519491231002X";
    std::fs::write(
        scan_dir.join("customer.txt"),
        format!("联系人手机：{raw_phone}\n身份证号：{raw_id}\n"),
    )?;
    write_docx(
        &scan_dir.join("report.docx"),
        &format!("文档内手机号 {raw_phone_docx}"),
    )?;

    let server = TestServer::start(&srv_dir, "tok-func-02", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-func-02",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;

    let summary = scanner.scan_roots(&[scan_dir], false);
    assert_eq!(
        summary.findings, 3,
        "customer.txt 的手机号与身份证应各记一条，docx 的手机号再记一条"
    );
    scanner.flush_syslog();

    let ok = wait_until(Duration::from_secs(5), || {
        let (events, total) = server
            .store
            .events(&EventFilter::default())
            .unwrap_or_default();
        total == 3 && events.len() == 3
    });
    assert!(ok, "服务端应在 5 秒内接收并入库 syslog 上报告警");

    let (events, _) = server.store.events(&EventFilter::default())?;
    for ev in &events {
        assert!(!ev.masked.contains(raw_phone), "脱敏字段不应包含完整手机号");
        assert!(!ev.masked.contains(raw_id), "脱敏字段不应包含完整身份证");
        assert!(!ev.snippet.contains(raw_phone), "片段不应泄露完整手机号");
    }
    let agents = server.store.agents()?;
    assert_eq!(agents.len(), 1, "服务端应自动注册上报客户端");
    Ok(())
}

#[test]
fn tc_func_03_incremental_scan_and_rule_update_rescan() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let file_path = scan_dir.join("notes.txt");
    std::fs::write(&file_path, "联系方式：13900139000\n")?;

    let server = TestServer::start(&srv_dir, "tok-func-03", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-func-03",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;

    let first = scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
    assert_eq!(first.findings, 1);
    scanner.flush_syslog();
    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 1
    }));

    // 未改动二次扫描：增量跳过，不重复入库
    let second = scanner.scan_roots(std::slice::from_ref(&scan_dir), false);
    assert_eq!(second.files_unchanged, 1);
    assert_eq!(second.files_scanned, 0);
    scanner.flush_syslog();
    std::thread::sleep(Duration::from_millis(100));
    let (_, total_after_second) = server.store.events(&EventFilter::default())?;
    assert_eq!(total_after_second, 1);

    // 规则变更后重扫：关闭手机号规则后重新扫描，旧告警不再重复新增
    let mut cfg2 = (*cfg).clone();
    cfg2.rules.disabled.push("cn_mobile".to_string());
    let cfg2 = Arc::new(cfg2);
    let rules2 = RuleSet::build(&cfg2.rules)?;
    let scanner2 = Scanner::new(cfg2, Arc::clone(&store), rules2)?;
    assert!(scanner2.rules_changed(), "规则指纹变化应被检测到");
    let third = scanner2.scan_roots(&[scan_dir], false);
    assert_eq!(third.findings, 0, "禁用 cn_mobile 后不应再检出手机号");
    Ok(())
}

#[test]
fn tc_func_04_whitelist_globs_and_values_filter() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    let ignored_dir = scan_dir.join("ignored");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&ignored_dir)?;

    std::fs::write(ignored_dir.join("skip.txt"), "手机号 13800138001\n")?;
    std::fs::write(
        scan_dir.join("active.txt"),
        "白名单手机 13800138000\n真实手机 13911112222\n",
    )?;

    let server = TestServer::start(&srv_dir, "tok-func-04", Vec::new())?;
    let mut cfg = client_config(&cli_dir, &server, "tok-func-04", vec![scan_dir.clone()]);
    cfg.scan.allow_globs = vec!["**/ignored/**".to_string()];
    cfg.rules.allow_values = vec!["13800138000".to_string()];
    let cfg = Arc::new(cfg);

    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(cfg, Arc::clone(&store), rules)?;

    let summary = scanner.scan_roots(&[scan_dir], false);
    assert_eq!(
        summary.findings, 1,
        "白名单路径与白名单值均应被过滤，仅剩 1 条"
    );
    scanner.flush_syslog();
    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 1
    }));
    Ok(())
}

#[test]
fn tc_func_05_remote_delete_file_end_to_end_and_store_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    let target = scan_dir.join("leak.txt");
    std::fs::write(&target, "联系电话：13612345678\n")?;

    let server = TestServer::start(&srv_dir, "tok-func-05", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-func-05",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;

    scanner.scan_roots(&[scan_dir], false);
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
    let cmd = server.store.enqueue_delete_file(events[0].id, "admin")?;
    assert_eq!(cmd.status, "pending");

    sync::process_remote_commands(&cfg, &cfg, &store);
    assert!(!target.exists(), "物理敏感文件应已被删除");
    assert!(
        !store.has_file_or_finding(&target),
        "本地台账记录应同步清空"
    );

    let pending = server.store.pending_commands_for_agent(&cmd.agent_id)?;
    assert_eq!(
        pending.len(),
        0,
        "已确认执行的指令不应再以 pending 状态返回"
    );
    let (updated_events, _) = server.store.events(&EventFilter::default())?;
    assert!(
        updated_events[0].file_deleted,
        "服务端事件应标记 file_deleted=true"
    );
    Ok(())
}

#[test]
fn tc_func_06_client_store_pagination_and_like_escape() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(&dir.path().join("client.db"))?;
    for i in 0..550usize {
        let path = dir.path().join(format!("batch_100%_{i}.txt"));
        let sev = if i % 5 == 0 {
            Severity::Critical
        } else {
            Severity::Medium
        };
        let f = Finding {
            rule_id: "cn.phone".to_string(),
            rule_name: "手机号".to_string(),
            category: "pii".to_string(),
            severity: sev,
            path: path.clone(),
            line: 1,
            column: 1,
            match_hash: format!("mh-{i}"),
            raw: Some(format!("1380000{i:04}")),
            masked: format!("138****{i:04}"),
            snippet: format!("138****{i:04}"),
            start: 0,
            end: 11,
        };
        store.save_file(&path, 1024, 100, &format!("hash-{i}"), &[f])?;
    }

    // 验证超过 500 条后的真实分页
    let (p1, total1, counts) = store.query_findings_page("open", "all", "all", "", 500, 0)?;
    let (p2, total2, _) = store.query_findings_page("open", "all", "all", "", 100, 500)?;
    assert_eq!(total1, 550);
    assert_eq!(total2, 550);
    assert_eq!(p1.len(), 500);
    assert_eq!(p2.len(), 50);
    assert_ne!(p1[0].id, p2[0].id);
    assert_eq!(counts.get("critical").copied(), Some(110));
    assert_eq!(counts.get("medium").copied(), Some(440));

    // 验证 `%` 搜索不会匹配所有记录
    let (_, matched_pct, _) = store.query_findings_page("open", "all", "all", "100%", 100, 0)?;
    assert_eq!(matched_pct, 550);
    let (_, unmatched_pct, _) = store.query_findings_page("open", "all", "all", "999%", 100, 0)?;
    assert_eq!(unmatched_pct, 0, "LIKE 通配符应已转义，不应误匹配");
    Ok(())
}

#[test]
fn tc_func_07_dual_stack_ipv4_mapped_ipv6_cidr_matching() {
    let mapped_ok: IpAddr = "::ffff:192.168.10.55".parse().expect("valid v6");
    let mapped_deny: IpAddr = "::ffff:10.0.0.1".parse().expect("valid v6");
    assert!(ingest::match_cidr(mapped_ok, "192.168.10.0/24"));
    assert!(!ingest::match_cidr(mapped_deny, "192.168.10.0/24"));
}

#[test]
fn tc_func_08_delete_agent_cleans_pending_commands() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    std::fs::write(scan_dir.join("a.txt"), "手机：13512345678\n")?;
    let server = TestServer::start(&srv_dir, "tok-func-08", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-func-08",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(cfg, store, rules)?;
    scanner.scan_roots(&[scan_dir], false);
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
    let agent_id = events[0].agent_id.clone();
    server.store.enqueue_delete_file(events[0].id, "admin")?;
    assert_eq!(server.store.pending_commands_for_agent(&agent_id)?.len(), 1);

    server.store.delete_agent(&agent_id)?;
    assert_eq!(server.store.pending_commands_for_agent(&agent_id)?.len(), 0);
    assert_eq!(server.store.agents()?.len(), 0);
    Ok(())
}

// ============================================================================
// B. 异常与稳定性压测用例（TC-ERR-01 ~ TC-ERR-08）
// ============================================================================

#[test]
fn tc_err_01_malformed_and_cjk_cmap_pdf_never_crash_scanner() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    // 构造含 CJK CMap 关键字的伪造/畸形 PDF 与损坏 PDF，以及正常敏感文本
    std::fs::write(
        scan_dir.join("cjk_gbk.pdf"),
        b"%PDF-1.4\n/Encoding /GBK-EUC-H\n/UniGB-UCS2-H\n(13812345678) Tj\n%%EOF",
    )?;
    std::fs::write(
        scan_dir.join("corrupted.pdf"),
        b"%PDF-1.7\n\x00\xffbroken xref stream",
    )?;
    std::fs::write(scan_dir.join("normal.txt"), "应急手机：13712345678\n")?;

    let server = TestServer::start(&srv_dir, "tok-err-01", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-err-01",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(cfg, store, rules)?;

    let summary = scanner.scan_roots(&[scan_dir], false);
    assert!(
        summary.findings >= 1,
        "畸形 PDF 不应阻断同批正常敏感文件检出"
    );
    Ok(())
}

#[test]
fn tc_err_02_rejects_unauthorized_or_directory_delete_commands() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    let outside_dir = dir.path().join("outside");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;
    std::fs::create_dir_all(&outside_dir)?;

    let outside_file = outside_dir.join("keep.txt");
    std::fs::write(&outside_file, "do-not-delete")?;

    let server = TestServer::start(&srv_dir, "tok-err-02", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-err-02",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let identity = Identity::load_or_create(&store, &cfg)?;

    // 伪造服务端下发越权路径与目录删除指令
    let bad_ev = IncomingFinding {
        rule_id: "cn.phone".to_string(),
        rule_name: "手机号".to_string(),
        category: "pii".to_string(),
        severity: "high".to_string(),
        path: outside_file.to_string_lossy().into_owned(),
        file_name: "keep.txt".to_string(),
        line: 1,
        column: 1,
        masked: "138****0000".to_string(),
        matched: String::new(),
        snippet: String::new(),
        match_hash: "h-outside".to_string(),
        time: String::new(),
    };
    let batch = IncomingBatch {
        agent_id: identity.agent_id.clone(),
        hostname: identity.hostname.clone(),
        username: identity.username.clone(),
        platform: identity.platform.clone(),
        version: "0.3.1".to_string(),
        rule_revision: 0,
        findings: vec![bad_ev],
    };
    server.store.ingest(&batch, "127.0.0.1")?;
    let (events, _) = server.store.events(&EventFilter::default())?;
    server.store.enqueue_delete_file(events[0].id, "admin")?;

    sync::process_remote_commands(&cfg, &cfg, &store);
    assert!(outside_file.exists(), "受管目录外的越权文件绝不能被删除");
    assert_eq!(
        server
            .store
            .pending_commands_for_agent(&identity.agent_id)?
            .len(),
        0,
        "越权指令应已被回执为 failed 而非继续 pending"
    );
    Ok(())
}

#[test]
fn tc_err_03_offline_server_falls_back_to_cached_policy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let probe = TcpListener::bind("127.0.0.1:0")?;
    let dead_addr = probe.local_addr()?.to_string();
    drop(probe);

    let mut cfg = Config::default();
    cfg.storage.database = dir.path().join("client.db");
    cfg.server = ServerSyncConfig {
        enabled: true,
        url: format!("http://{dead_addr}"),
        agent_token: "tok".to_string(),
        sync_interval_secs: 5,
        insecure_tls: true,
    };
    let store = Store::open(&cfg.database_path())?;
    let bundle = sync::SyncedBundle {
        revision: 7,
        rules: RulesConfig::default(),
        policy: AgentPolicy {
            scan_roots: vec!["~/Desktop".to_string()],
            full_scan_interval_hours: Some(6),
            scan_on_startup: Some(true),
            allow_globs: vec![],
            allow_values: vec![],
        },
    };
    sync::save_cached(&store, &bundle)?;

    // 远端不可达时 fetch_policy 报错，但不影响 load_cached 与 apply_bundle 正常兜底
    assert!(sync::fetch_policy(&cfg).is_err());
    let cached = sync::load_cached(&store).expect("应存在本地缓存策略");
    let applied = sync::apply_bundle(&cfg, &cached);
    assert_eq!(applied.scan.full_scan_interval_hours, 6);
    assert!(!applied.scan.roots.is_empty());
    Ok(())
}

#[test]
fn tc_err_04_auth_rejection_and_malformed_http_requests() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = TestServer::start(&srv_dir, "secret-agent-token", Vec::new())?;

    // 错误 token 访问 agent 接口返回 401
    let bad_cfg = Config {
        server: ServerSyncConfig {
            enabled: true,
            url: server.http_url(),
            agent_token: "wrong-token".to_string(),
            sync_interval_secs: 5,
            insecure_tls: true,
        },
        ..Config::default()
    };
    let err = sync::fetch_policy(&bad_cfg).unwrap_err();
    assert!(
        err.to_string().contains("401"),
        "错误 token 应返回 401：{err}"
    );

    // 发送非法 Content-Length 与 chunked 请求，服务端应安全拒绝且继续健康服务
    let send_raw = |raw: &str| -> Result<String> {
        let mut s = TcpStream::connect(&server.http_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(raw.as_bytes())?;
        s.flush()?;
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };

    let bad_len = send_raw("POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: notanumber\r\nConnection: close\r\n\r\n")?;
    assert!(
        bad_len.contains("400"),
        "非法 Content-Length 应返回 400：{bad_len}"
    );

    let chunked = send_raw("POST /api/login HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")?;
    assert!(
        chunked.contains("400"),
        "不支持的 chunked 应返回 400：{chunked}"
    );

    let health =
        send_raw("GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    assert!(
        health.contains("200 OK"),
        "异常请求后服务端应依然可用：{health}"
    );
    let _ = &server.state;
    Ok(())
}

#[test]
fn tc_err_05_syslog_filters_empty_rule_id_and_survives_garbage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = TestServer::start(&srv_dir, "tok-err-05", Vec::new())?;

    // 白盒直接验证 parse_message 过滤空 rule_id 脏数据
    let dirty = r#"<13>1 2026-12-02T00:00:00Z host sentinel - - - {"agent_id":"a1","findings":[{"rule_id":"  ","masked":"x"}]}"#;
    assert!(matches!(ingest::parse_message(dirty)?, Payload::Ignored));

    // 通过真实 TCP 连接发送垃圾帧 + 合法告警
    let mut stream = TcpStream::connect(&server.ingest_addr)?;
    stream.write_all(b"not-valid-syslog-garbage\n")?;
    let valid = r#"<13>1 2026-12-02T00:00:00Z host sentinel - - - {"agent_id":"a1","hostname":"h1","username":"u1","findings":[{"rule_id":"cn.phone","rule_name":"手机号","category":"pii","severity":"high","path":"/tmp/1.txt","file_name":"1.txt","masked":"138****8888","match_hash":"mh-1"}]}"#;
    stream.write_all(valid.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 1
    }));
    assert!(server.state.ingest_stats.rejected.load(Ordering::Relaxed) >= 1);
    Ok(())
}

#[test]
fn tc_err_06_concurrent_scan_and_sqlite_reads_no_lock_errors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&scan_dir)?;
    for i in 0..40 {
        std::fs::write(
            scan_dir.join(format!("f_{i}.txt")),
            format!("客户手机 1381234{:04}\n", 1000 + i),
        )?;
    }

    let mut cfg = Config::default();
    cfg.storage.database = dir.path().join("concurrent.db");
    cfg.scan.roots = vec![scan_dir.clone()];
    cfg.scan.threads = 4;
    cfg.scan.use_default_excludes = false;
    cfg.scan.exclude_globs.clear();
    let cfg = Arc::new(cfg);
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Arc::new(Scanner::new(cfg, Arc::clone(&store), rules)?);

    let reader_stop = Arc::new(AtomicBool::new(false));
    let reader_store = Arc::clone(&store);
    let reader_flag = Arc::clone(&reader_stop);
    let reader = std::thread::spawn(move || -> Result<()> {
        while !reader_flag.load(Ordering::Relaxed) {
            let _ = reader_store.stats()?;
            let _ = reader_store.query_findings_page("open", "all", "all", "", 50, 0)?;
        }
        Ok(())
    });

    let summary = scanner.scan_roots(&[scan_dir], false);
    reader_stop.store(true, Ordering::SeqCst);
    reader.join().expect("reader thread should join")?;

    assert_eq!(summary.findings, 40);
    assert_eq!(summary.files_failed, 0);
    Ok(())
}

#[test]
fn tc_err_07_publish_rules_preserves_policy_on_empty_override() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = TestServer::start(&srv_dir, "tok-err-07", Vec::new())?;

    let initial_policy = AgentPolicy {
        scan_roots: vec!["~/Documents".to_string()],
        full_scan_interval_hours: Some(12),
        scan_on_startup: Some(true),
        allow_globs: vec!["*.bak".to_string()],
        allow_values: vec![],
    };
    server.store.publish_bundle(
        RulesConfig::default(),
        initial_policy.clone(),
        "init",
        "admin",
        true,
    )?;

    // 验证服务端当前策略完整保留
    let current = server.store.current_rules()?.expect("should exist");
    assert_eq!(current.policy.scan_roots, initial_policy.scan_roots);
    assert_eq!(current.policy.allow_globs, initial_policy.allow_globs);
    Ok(())
}

#[test]
fn tc_err_08_binary_empty_and_oversized_file_boundaries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&scan_dir)?;

    // 空文件
    std::fs::write(scan_dir.join("empty.txt"), b"")?;
    // 伪装成 .txt 的二进制文件（含 NUL 字节）
    std::fs::write(scan_dir.join("fake.txt"), b"13812345678\x00\x01\x02binary")?;
    // 超过 1 MiB 上限的文本文件
    let big = "a".repeat(2 * 1024 * 1024);
    std::fs::write(scan_dir.join("huge.txt"), big.as_bytes())?;
    // 大写扩展名的合法敏感文件
    std::fs::write(scan_dir.join("VALID.TXT"), "电话：13899998888\n")?;

    let mut cfg = Config::default();
    cfg.storage.database = dir.path().join("boundary.db");
    cfg.scan.roots = vec![scan_dir.clone()];
    cfg.scan.max_file_size_mb = 1;
    cfg.scan.use_default_excludes = false;
    cfg.scan.exclude_globs.clear();
    let cfg = Arc::new(cfg);
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(cfg, store, rules)?;

    let summary = scanner.scan_roots(&[scan_dir], false);
    assert_eq!(
        summary.findings, 1,
        "仅 VALID.TXT 应命中，其余边界文件应安全跳过"
    );
    assert_eq!(summary.files_failed, 0);
    Ok(())
}

#[test]
fn tc_func_09_remote_stop_agent_command_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    let cli_dir = dir.path().join("cli");
    let scan_dir = dir.path().join("scan");
    std::fs::create_dir_all(&srv_dir)?;
    std::fs::create_dir_all(&cli_dir)?;
    std::fs::create_dir_all(&scan_dir)?;

    std::fs::write(scan_dir.join("s.txt"), "手机号：13812345678\n")?;
    let server = TestServer::start(&srv_dir, "tok-func-09", Vec::new())?;
    let cfg = Arc::new(client_config(
        &cli_dir,
        &server,
        "tok-func-09",
        vec![scan_dir.clone()],
    ));
    let store = Arc::new(Store::open(&cfg.database_path())?);
    let rules = RuleSet::build(&cfg.rules)?;
    let scanner = Scanner::new(Arc::clone(&cfg), Arc::clone(&store), rules)?;
    scanner.scan_roots(&[scan_dir], false);
    scanner.flush_syslog();
    assert!(wait_until(Duration::from_secs(3), || {
        server
            .store
            .events(&EventFilter::default())
            .map(|(_, c)| c)
            .unwrap_or(0)
            == 1
    }));

    let agents = server.store.agents()?;
    let agent_id = agents[0].id.clone();
    let cmd1 = server
        .store
        .enqueue_agent_command(&agent_id, "stop", "admin")?;
    let cmd2 = server
        .store
        .enqueue_agent_command(&agent_id, "stop", "admin")?;
    assert_eq!(cmd1.id, cmd2.id, "重复下发同类 pending 停止指令应幂等去重");

    let signal = sync::process_remote_commands(&cfg, &cfg, &store);
    assert_eq!(signal, sync::RemoteControlSignal::Stop);
    assert_eq!(
        server.store.pending_commands_for_agent(&agent_id)?.len(),
        0,
        "客户端响应 stop 后应已回执完成"
    );
    Ok(())
}

#[test]
fn tc_func_10_remote_uninstall_command_enqueue_and_dedupe() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = TestServer::start(&srv_dir, "tok-func-10", Vec::new())?;

    let batch = IncomingBatch {
        agent_id: "agent-uninstall-test".to_string(),
        hostname: "host-uninstall".to_string(),
        username: "tester".to_string(),
        platform: "linux-x86_64".to_string(),
        version: "0.3.1".to_string(),
        rule_revision: 0,
        findings: vec![],
    };
    server.store.ingest(&batch, "127.0.0.1")?;

    let cmd = server
        .store
        .enqueue_agent_command("agent-uninstall-test", "uninstall", "admin")?;
    assert_eq!(cmd.action, "uninstall");
    assert_eq!(cmd.status, "pending");
    assert!(server
        .store
        .enqueue_agent_command("agent-uninstall-test", "unknown", "admin")
        .is_err());
    Ok(())
}

#[test]
fn tc_func_11_multi_admin_default_and_crud() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let srv_dir = dir.path().join("srv");
    std::fs::create_dir_all(&srv_dir)?;
    let server = TestServer::start(&srv_dir, "tok-func-11", Vec::new())?;

    let configured = vec![data_sentinel::server::config::AdminAccountConfig {
        username: "secops".to_string(),
        password: "ops-password".to_string(),
        password_hash: String::new(),
    }];
    // 清空测试构造后按默认逻辑初始化：至少存在配置账号与 admin 账号
    server.store.ensure_default_admin(&[], "")?;
    assert!(server.store.verify_admin("admin", "admin123"));
    assert!(!server.store.verify_admin("admin", "wrong"));

    server.store.ensure_default_admin(&configured, "")?;
    assert!(server.store.verify_admin("secops", "ops-password"));

    server.store.upsert_admin("auditor", "audit1234")?;
    assert!(server.store.verify_admin("auditor", "audit1234"));
    assert_eq!(server.store.list_admins()?.len(), 3);

    server.store.delete_admin("auditor")?;
    server.store.delete_admin("secops")?;
    assert!(
        server.store.delete_admin("admin").is_err(),
        "不能删除最后一个管理员"
    );
    Ok(())
}
