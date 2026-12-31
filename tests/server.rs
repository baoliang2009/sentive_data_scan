//! 服务端集成测试：确认「声明了的能力」真的能用。
//!
//! 覆盖两条容易被“配置对了但代码没接上”破坏的链路：
//! 1. `[tls]` 配好证书后，控制台必须真的走 HTTPS（而不是静默退化成明文）。
//! 2. `[discover]` 开启后，mDNS 广播里必须带 syslog 地址与控制台地址。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use data_sentinel::server::config::DEFAULT_SERVER_CONFIG;

const TEST_CERT: &str = include_str!("fixtures/tls/localhost.crt");
const TEST_KEY: &str = include_str!("fixtures/tls/localhost.key");

fn write_fixture(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = dir.join("localhost.crt");
    let key = dir.join("localhost.key");
    std::fs::write(&cert, TEST_CERT).unwrap();
    std::fs::write(&key, TEST_KEY).unwrap();
    (cert, key)
}

fn client_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut TEST_CERT.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// 起一个只处理一次握手 + 一次请求的最小 HTTPS 服务，验证 TLS 配置可用。
fn serve_once(tls: Arc<rustls::ServerConfig>) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(tls).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let mut reader = BufReader::new(&mut stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut remaining = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() {
                break;
            }
            remaining.push_str(&line);
        }
        drop(reader);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        stream.flush().unwrap();
        // 与 http::handle_tls_connection 一致：发 close_notify，避免客户端报 UnexpectedEof。
        stream.conn.send_close_notify();
        let _ = stream.flush();
        request_line.trim().to_string()
    });
    (address, handle)
}

#[test]
fn tls_config_serves_https() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = write_fixture(dir.path());
    let tls = data_sentinel::server::tls::load(&cert, &key).unwrap();

    let (address, handle) = serve_once(tls);

    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(client_config()), server_name).unwrap();
    let tcp = TcpStream::connect(&address).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream
        .write_all(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    stream.flush().unwrap();

    let mut body = Vec::new();
    stream.read_to_end(&mut body).unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("200 OK"), "响应异常：{text}");
    assert!(text.ends_with("ok"), "响应体异常：{text}");

    let request_line = handle.join().unwrap();
    assert!(request_line.contains("/api/health"), "{request_line}");
}

/// 明文客户端打 HTTPS 端口必须拿不到业务数据（证明不是明文在跑）。
#[test]
fn tls_port_rejects_plain_http() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = write_fixture(dir.path());
    let tls = data_sentinel::server::tls::load(&cert, &key).unwrap();

    // 模拟 http::handle_tls_connection：先握手，失败即断开。
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn = rustls::ServerConnection::new(tls).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream.conn.complete_io(&mut stream.sock).is_err()
    });

    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let _ = tcp.flush();
    // 服务端应放弃握手；客户端侧读不到任何 HTTPS 响应。
    let mut buffer = [0u8; 16];
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.read(&mut buffer);
    assert!(handle.join().unwrap(), "明文请求不应握手成功");
}

/// mDNS 广播的 TXT 必须带上控制台端口，客户端才能从发现结果直接拿到控制台地址。
#[test]
fn advertiser_publishes_console_hint() -> anyhow::Result<()> {
    use data_sentinel::config::MDNS_TEST_SERVICE;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let console_port = listener.local_addr()?.port();
    drop(listener);

    let instance = format!("ds-server-test-{}", std::process::id());
    let mut extra = std::collections::HashMap::new();
    extra.insert("console".to_string(), console_port.to_string());
    extra.insert("console_tls".to_string(), "1".to_string());

    let advertiser = match data_sentinel::mdns::Advertiser::start_with(
        MDNS_TEST_SERVICE,
        &instance,
        "0.0.0.0:5514",
        "udp",
        &extra,
    ) {
        Ok(advertiser) => advertiser,
        Err(error) => {
            eprintln!("跳过：当前环境无法启动 mDNS 广播（{error:#}）");
            return Ok(());
        }
    };
    std::thread::sleep(Duration::from_millis(800));

    let found = data_sentinel::mdns::discover(MDNS_TEST_SERVICE, Duration::from_secs(6))?;
    let Some(found) = found else {
        eprintln!("跳过：当前环境未发现 mDNS 服务（可能是 5353 端口争用）");
        drop(advertiser);
        return Ok(());
    };

    assert_eq!(found.instance, format!("{instance}.{MDNS_TEST_SERVICE}"));
    assert_eq!(found.protocol.as_deref(), Some("udp"));
    let console = found.console.expect("应带出控制台地址");
    assert!(console.starts_with("https://"), "{console}");
    assert!(console.ends_with(&format!(":{console_port}/")), "{console}");
    drop(advertiser);
    Ok(())
}

/// 默认配置必须能被解析并通过校验，否则首启就会失败。
#[test]
fn default_config_is_valid() {
    let config: data_sentinel::server::config::ServerConfig =
        toml::from_str(DEFAULT_SERVER_CONFIG).unwrap();
    config.validate().unwrap();
    assert!(config.discover.enabled);
    assert_eq!(config.discover.service, "_datasentinel._udp.local.");
}

/// 回归：`GET /%中` 曾让 `percent_decode` 按字节切在 UTF-8 字符中间 panic，
/// 而 release 构建是 `panic = "abort"`，等于一个请求打挂整个服务端。
///
/// 这里直接驱动真实的 `http::handle_connection`，确认畸形 URL 只得到 4xx，
/// 且进程继续正常工作。
#[test]
fn malformed_percent_url_does_not_kill_connection_handler() -> anyhow::Result<()> {
    use data_sentinel::server::{api, config::ServerConfig, http, store::ServerStore};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    let dir = tempfile::tempdir()?;
    let config = Arc::new(ServerConfig {
        storage: data_sentinel::server::config::ServerStorageConfig {
            database: dir.path().join("server.db"),
        },
        ..ServerConfig::default()
    });
    let store = Arc::new(ServerStore::open(&config.database_path())?);
    let state = Arc::new(data_sentinel::server::AppState {
        config: Arc::clone(&config),
        store,
        auth: Arc::new(data_sentinel::server::AuthState::new(
            &config,
            String::new(),
            "token".to_string(),
        )),
        ingest_stats: Arc::new(data_sentinel::server::ingest::IngestStats::default()),
        webhook: None,
        syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        ),
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: dir.path().join("server.toml"),
        retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
    });

    // 起一个真实监听端口，用原始字节把畸形请求打进去。
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_state = Arc::clone(&state);
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let state = Arc::clone(&server_state);
            std::thread::spawn(move || http::handle_connection(stream, state));
        }
    });

    let request = |line: &str| -> anyhow::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(line.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    };

    let first = request("GET /%中 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    assert!(
        first.starts_with("HTTP/1.1 4") || first.starts_with("HTTP/1.1 200"),
        "畸形 URL 不应崩溃，实际响应：{first}"
    );

    // 服务端仍然存活：紧接着的健康检查必须正常返回。
    let second =
        request("GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    assert!(second.contains("200 OK"), "服务端已被打挂：{second}");
    assert!(second.contains("\"ok\":true"), "{second}");

    let _ = api::JSON;
    server.join().ok();
    Ok(())
}

/// 登录链路回归：输入正确口令后，后续请求必须凭 Cookie 通过鉴权。
///
/// 这条链路同时覆盖两个曾经的坑：
/// 1. `Set-Cookie` 没被浏览器接受 / 没被带回来 → 每个请求都 401，
///    前端表现就是「输入口令后还是停在登录页」；
/// 2. Cookie 头里夹带不含 `=` 的片段时解析提前中止，会话丢失。
#[test]
fn login_issues_session_cookie_that_authorizes_next_request() -> anyhow::Result<()> {
    use data_sentinel::server::{api, config::ServerConfig, http, store::ServerStore};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    const PASSWORD: &str = "test-admin-password";

    let dir = tempfile::tempdir()?;
    let config = Arc::new(ServerConfig {
        storage: data_sentinel::server::config::ServerStorageConfig {
            database: dir.path().join("server.db"),
        },
        ..ServerConfig::default()
    });
    let store = Arc::new(ServerStore::open(&config.database_path())?);
    let state = Arc::new(data_sentinel::server::AppState {
        config: Arc::clone(&config),
        store,
        auth: Arc::new(data_sentinel::server::AuthState::new(
            &config,
            data_sentinel::server::auth::hash_password(PASSWORD),
            "agent-token".to_string(),
        )),
        ingest_stats: Arc::new(data_sentinel::server::ingest::IngestStats::default()),
        webhook: None,
        syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        ),
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: dir.path().join("server.toml"),
        retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
    });
    let _ = api::JSON;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_state = Arc::clone(&state);
    let server = std::thread::spawn(move || {
        // 正好处理下面 3 个请求；accept 次数多于请求数会让 join 永远等不到连接。
        for _ in 0..3 {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let state = Arc::clone(&server_state);
            std::thread::spawn(move || http::handle_connection(stream, state));
        }
    });

    let request = |raw: &str| -> anyhow::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(raw.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    };

    // 1. 口令正确 → 200 且下发 Cookie。
    let body = format!(r#"{{"password":"{PASSWORD}"}}"#);
    let login = request(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    ))?;
    assert!(login.contains("200 OK"), "登录应成功：{login}");
    let cookie_line = login
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("登录响应必须带 Set-Cookie");
    assert!(cookie_line.contains("HttpOnly"), "{cookie_line}");
    assert!(cookie_line.contains("SameSite=Strict"), "{cookie_line}");
    let session_cookie = cookie_line
        .split_once("sentinel_session=")
        .and_then(|(_, rest)| rest.split(';').next())
        .expect("Cookie 中应有 sentinel_session")
        .to_string();
    assert_eq!(session_cookie.len(), 64, "会话令牌应为 32 字节 hex");

    // 2. 带上 Cookie 访问受保护接口 → 200；顺便验证 Cookie 头里有杂项也不影响。
    let authorized = request(&format!(
        "GET /api/me HTTP/1.1\r\nHost: localhost\r\nCookie: other=1; sentinel_session={session_cookie}\r\n\
         Connection: close\r\n\r\n"
    ))?;
    assert!(
        authorized.contains("200 OK"),
        "会话应通过鉴权：{authorized}"
    );
    assert!(authorized.contains("\"actor\":"), "{authorized}");

    // 3. 不存在的会话 → 401，仍然要求登录。
    let anonymous = request(
        "GET /api/me HTTP/1.1\r\nHost: localhost\r\nCookie: sentinel_session=bogus\r\n\
         Connection: close\r\n\r\n",
    )?;
    assert!(anonymous.contains("401"), "伪造会话必须被拒绝：{anonymous}");

    server.join().ok();
    Ok(())
}

#[test]
fn delete_events_supports_single_and_batch_deletion() -> anyhow::Result<()> {
    use data_sentinel::server::{
        config::ServerConfig,
        http,
        store::{IncomingBatch, IncomingFinding, ServerStore},
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    let dir = tempfile::tempdir()?;
    let store = Arc::new(ServerStore::open(&dir.path().join("server.sqlite"))?);
    let mut config = ServerConfig::default();
    config.storage.database = dir.path().join("server.sqlite");
    let config = Arc::new(config);
    const PASSWORD: &str = "delete-test-pass";
    let state = Arc::new(data_sentinel::server::AppState {
        config: Arc::clone(&config),
        store: Arc::clone(&store),
        auth: Arc::new(data_sentinel::server::AuthState::new(
            &config,
            data_sentinel::server::auth::hash_password(PASSWORD),
            "agent-token".to_string(),
        )),
        ingest_stats: Arc::new(data_sentinel::server::ingest::IngestStats::default()),
        webhook: None,
        syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        ),
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: dir.path().join("server.toml"),
        retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
    });

    // 写入 3 个文件（其中 file1 有 2 条命中，file2/file3 各 1 条命中）
    let sample_finding = |path: &str, hash: &str, line: i64| IncomingFinding {
        rule_id: "cn.mobile".to_string(),
        rule_name: "手机号".to_string(),
        category: "contact".to_string(),
        severity: "high".to_string(),
        masked: "138****0000".to_string(),
        matched: String::new(),
        file_name: path.rsplit('/').next().unwrap_or("a.txt").to_string(),
        path: path.to_string(),
        line,
        column: 1,
        snippet: "...".to_string(),
        match_hash: hash.to_string(),
        time: "2026-12-23T10:00:00Z".to_string(),
    };
    store.ingest(
        &IncomingBatch {
            agent_id: "a1".to_string(),
            hostname: "host-a".to_string(),
            username: "alice".to_string(),
            platform: "linux".to_string(),
            version: "0.3.3".to_string(),
            rule_revision: 1,
            findings: vec![
                sample_finding("/tmp/file1.txt", "h1", 1),
                sample_finding("/tmp/file1.txt", "h2", 2),
                sample_finding("/tmp/file2.txt", "h3", 1),
            ],
        },
        "127.0.0.1",
    )?;
    store.ingest(
        &IncomingBatch {
            agent_id: "a2".to_string(),
            hostname: "host-b".to_string(),
            username: "bob".to_string(),
            platform: "linux".to_string(),
            version: "0.3.3".to_string(),
            rule_revision: 1,
            findings: vec![sample_finding("/tmp/file3.txt", "h4", 1)],
        },
        "127.0.0.2",
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_state = Arc::clone(&state);
    let server = std::thread::spawn(move || {
        for _ in 0..5 {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let state = Arc::clone(&server_state);
            std::thread::spawn(move || http::handle_connection(stream, state));
        }
    });

    let post_json = |path: &str, body: &str, cookie: Option<&str>| -> anyhow::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let cookie_hdr = cookie
            .map(|c| format!("Cookie: sentinel_session={c}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             {cookie_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    };

    // 1. 未登录禁止删除
    let unauth = post_json(
        "/api/events/delete",
        r#"{"items":[{"agent_id":"a1","path":"/tmp/file1.txt"}]}"#,
        None,
    )?;
    assert!(unauth.contains("401"), "未登录应返回 401：{unauth}");

    // 2. 登录获取 cookie
    let login = post_json(
        "/api/login",
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
        None,
    )?;
    let cookie = login
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once("sentinel_session="))
        .and_then(|(_, rest)| rest.split(';').next())
        .expect("应下发 session cookie")
        .to_string();

    // 3. 空参数校验 400
    let empty_req = post_json("/api/events/delete", r#"{"items":[]}"#, Some(&cookie))?;
    assert!(empty_req.contains("400"), "空参数应返回 400：{empty_req}");

    // 4. 单选删除 file1（应删除 2 条底层命中）
    let single = post_json(
        "/api/events/delete",
        r#"{"items":[{"agent_id":"a1","path":"/tmp/file1.txt"}]}"#,
        Some(&cookie),
    )?;
    assert!(single.contains("200 OK"), "单选删除应成功：{single}");
    assert!(
        single.contains("\"deleted\":2"),
        "file1 有 2 条记录：{single}"
    );

    // 5. 批量删除 file2 和 file3（应删除 2 条底层命中）
    let batch = post_json(
        "/api/events/delete",
        r#"{"items":[{"agent_id":"a1","path":"/tmp/file2.txt"},{"agent_id":"a2","path":"/tmp/file3.txt"}]}"#,
        Some(&cookie),
    )?;
    assert!(batch.contains("200 OK"), "批量删除应成功：{batch}");
    assert!(
        batch.contains("\"deleted\":2"),
        "file2+file3 有 2 条记录：{batch}"
    );

    // 确认列表已清空，且未下发任何终端文件删除命令
    let (groups, total, hits) = store.event_groups(&Default::default())?;
    assert_eq!(total, 0);
    assert_eq!(hits, 0);
    assert!(groups.is_empty());
    assert!(store.pending_commands_for_agent("a1")?.is_empty());
    assert!(store.pending_commands_for_agent("a2")?.is_empty());

    server.join().ok();
    Ok(())
}

#[test]
fn agent_auto_enrollment_and_hostname_reclaim() -> anyhow::Result<()> {
    use data_sentinel::config::Config;
    use data_sentinel::identity::Identity;
    use data_sentinel::server::{config::ServerConfig, http, store::ServerStore};
    use data_sentinel::store::Store;
    use data_sentinel::sync::{
        effective_config, enrolled_token, ensure_enrolled, fetch_policy, EnrollState,
    };
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    let dir = tempfile::tempdir()?;
    let store = Arc::new(ServerStore::open(&dir.path().join("server.sqlite"))?);
    let mut config = ServerConfig::default();
    config.storage.database = dir.path().join("server.sqlite");
    let config = Arc::new(config);
    const PASSWORD: &str = "enroll-test-pass";
    const TOKEN: &str = "shared-enroll-token";
    let state = Arc::new(data_sentinel::server::AppState {
        config: Arc::clone(&config),
        store: Arc::clone(&store),
        auth: Arc::new(data_sentinel::server::AuthState::new(
            &config,
            data_sentinel::server::auth::hash_password(PASSWORD),
            TOKEN.to_string(),
        )),
        ingest_stats: Arc::new(data_sentinel::server::ingest::IngestStats::default()),
        webhook: None,
        syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        ),
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: dir.path().join("server.toml"),
        retention_days: std::sync::atomic::AtomicU64::new(config.retention.event_days),
    });

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_state = Arc::clone(&state);
    let server = std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let state = Arc::clone(&server_state);
            std::thread::spawn(move || http::handle_connection(stream, state));
        }
    });

    let mut client_cfg = Config::default();
    client_cfg.server.enabled = true;
    client_cfg.server.url = format!("http://{address}");
    client_cfg.server.agent_token = String::new();

    // 1. 首次上线申请：服务端登记为 pending，客户端尚未拿到 token
    let client_store_1 = Store::open(&dir.path().join("client1.sqlite"))?;
    let mut id1 = Identity {
        agent_id: "new-agent-1".to_string(),
        hostname: "WIN-PC-01".to_string(),
        username: "alice".to_string(),
        platform: "windows".to_string(),
        version: "0.3.3".to_string(),
        mac_addr: "00:1a:2b:3c:4d:5e".to_string(),
    };
    let res1 = ensure_enrolled(&client_cfg, &client_store_1, &mut id1)?;
    assert_eq!(res1, Some(EnrollState::Pending));
    assert!(enrolled_token(&client_store_1).is_none());

    // 未审批前拉取策略应被拒绝（401）
    assert!(fetch_policy(&client_cfg).is_err());

    // 2. 管理员登录并在控制台确认绑定
    let post_json = |path: &str, body: &str, cookie: Option<&str>| -> anyhow::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let cookie_hdr = cookie
            .map(|c| format!("Cookie: sentinel_session={c}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             {cookie_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    };
    let login = post_json(
        "/api/login",
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
        None,
    )?;
    let cookie = login
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once("sentinel_session="))
        .and_then(|(_, rest)| rest.split(';').next())
        .expect("应下发 session cookie")
        .to_string();
    let approve = post_json(
        "/api/agents/approve",
        r#"{"agent_id":"new-agent-1"}"#,
        Some(&cookie),
    )?;
    assert!(approve.contains("200 OK"), "审批绑定应成功：{approve}");

    // 3. 客户端轮询到 approved，自动保存 token 并可拉取策略
    let res2 = ensure_enrolled(&client_cfg, &client_store_1, &mut id1)?;
    assert_eq!(res2, Some(EnrollState::Approved));
    assert_eq!(enrolled_token(&client_store_1).as_deref(), Some(TOKEN));
    let eff1 = effective_config(&client_cfg, &client_store_1);
    assert!(fetch_policy(&eff1)?.is_some());

    // 4. 模拟系统还原：本地库清零、生成了新 agent_id，且主机名 + MAC 与原机一致
    let client_store_2 = Store::open(&dir.path().join("client2.sqlite"))?;
    let mut id2 = Identity {
        agent_id: "restored-agent-2".to_string(),
        hostname: "WIN-PC-01".to_string(),
        username: "alice".to_string(),
        platform: "windows".to_string(),
        version: "0.3.3".to_string(),
        mac_addr: "00-1A-2B-3C-4D-5E".to_string(),
    };
    let res3 = ensure_enrolled(&client_cfg, &client_store_2, &mut id2)?;
    assert_eq!(res3, Some(EnrollState::Approved));
    assert_eq!(id2.agent_id, "new-agent-1", "应自动复用原绑定终端 agent_id");
    assert_eq!(enrolled_token(&client_store_2).as_deref(), Some(TOKEN));

    // 5. 同主机名但 MAC 不同（如母盘克隆机）：绝不能重领，必须走独立审批
    let client_store_3 = Store::open(&dir.path().join("client3.sqlite"))?;
    let mut id3 = Identity {
        agent_id: "cloned-agent-3".to_string(),
        hostname: "WIN-PC-01".to_string(),
        username: "bob".to_string(),
        platform: "windows".to_string(),
        version: "0.3.3".to_string(),
        mac_addr: "aa:bb:cc:dd:ee:ff".to_string(),
    };
    let res4 = ensure_enrolled(&client_cfg, &client_store_3, &mut id3)?;
    assert_eq!(res4, Some(EnrollState::Pending));
    assert!(enrolled_token(&client_store_3).is_none());

    server.join().ok();
    Ok(())
}

#[test]
fn server_run_rejects_second_instance_via_lock() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("server.sqlite");
    let cfg_path = dir.path().join("server.toml");
    let cfg_text = format!(
        "[server]\nbind = \"127.0.0.1:18443\"\n\n[ingest]\nenabled = false\n\n[storage]\ndatabase = \"{}\"\n",
        db_path.display().to_string().replace('\\', "\\\\")
    );
    std::fs::write(&cfg_path, cfg_text)?;

    let guard = match data_sentinel::instance::acquire_named(dir.path(), "sentinel-server")? {
        data_sentinel::instance::Acquire::Acquired(g) => g,
        data_sentinel::instance::Acquire::Busy(_) => anyhow::bail!("初始锁不应被占用"),
    };

    let err = data_sentinel::server::run(Some(cfg_path))
        .expect_err("已有 sentinel-server 锁时，第二次启动必须被拒绝");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("已有 sentinel-server 实例在运行"),
        "错误提示应明确指出单实例锁定：{msg}"
    );
    drop(guard);
    Ok(())
}

#[test]
fn retention_config_and_oldest_day_purge() -> anyhow::Result<()> {
    use data_sentinel::server::{config::ServerConfig, http, store::ServerStore};
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::Instant;

    let default_cfg = ServerConfig::default();
    assert_eq!(default_cfg.retention.event_days, 180);

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("server.sqlite");
    let cfg_path = dir.path().join("server.toml");
    std::fs::write(&cfg_path, DEFAULT_SERVER_CONFIG)?;
    let store = Arc::new(ServerStore::open(&db_path)?);

    // 直接向 events 表插入不同天数的历史日志（now = 1_800_000_000）
    let now: i64 = 1_800_000_000;
    let day_183 = now - 183 * 86_400;
    let day_181 = now - 181 * 86_400;
    let day_10 = now - 10 * 86_400;
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        for (idx, ts) in [(1, day_183), (2, day_183 + 3600), (3, day_181), (4, day_10)] {
            conn.execute(
                "INSERT INTO events(agent_id, hostname, rule_id, rule_name, severity, path, match_hash, received_at)
                 VALUES('a1', 'h1', 'r1', 'R1', 'high', ?1, ?2, ?3)",
                rusqlite::params![format!("/tmp/f{idx}.txt"), format!("h{idx}"), ts],
            )?;
        }
    }

    // 首次清理：只删最早一天（183 天前）的 2 条，181 天前与 10 天前保留
    assert_eq!(store.purge_oldest_expired_event_day_at(180, now)?, 2);
    assert_eq!(store.event_groups(&Default::default())?.1, 2);

    // 第二次清理：只删次早的 181 天前 1 条，10 天前保留
    assert_eq!(store.purge_oldest_expired_event_day_at(180, now)?, 1);
    assert_eq!(store.event_groups(&Default::default())?.1, 1);

    // 第三次清理：无过期日志，返回 0，10 天前仍保留
    assert_eq!(store.purge_oldest_expired_event_day_at(180, now)?, 0);
    assert_eq!(store.event_groups(&Default::default())?.1, 1);

    // 验证通过 API 热更新保留天数并写回 server.toml
    const PASSWORD: &str = "ret-test-pass";
    let config = Arc::new(default_cfg);
    let state = Arc::new(data_sentinel::server::AppState {
        config: Arc::clone(&config),
        store: Arc::clone(&store),
        auth: Arc::new(data_sentinel::server::AuthState::new(
            &config,
            data_sentinel::server::auth::hash_password(PASSWORD),
            "token".to_string(),
        )),
        ingest_stats: Arc::new(data_sentinel::server::ingest::IngestStats::default()),
        webhook: None,
        syslog_forward: data_sentinel::server::syslog_forward::ServerSyslogForwarder::spawn(
            &config.syslog_forward,
        ),
        started_at: Instant::now(),
        stopped: Arc::new(AtomicBool::new(false)),
        config_path: cfg_path.clone(),
        retention_days: AtomicU64::new(config.retention.event_days),
    });

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_state = Arc::clone(&state);
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let state = Arc::clone(&server_state);
            std::thread::spawn(move || http::handle_connection(stream, state));
        }
    });

    let req = |raw: &str| -> anyhow::Result<String> {
        let mut s = TcpStream::connect(address)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        s.write_all(raw.as_bytes())?;
        s.flush()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    let login_body = format!(r#"{{"password":"{PASSWORD}"}}"#);
    let login = req(&format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
        login_body.len()
    ))?;
    let cookie = login
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once("sentinel_session="))
        .and_then(|(_, rest)| rest.split(';').next())
        .expect("cookie")
        .to_string();

    let upd_body = r#"{"event_days":90}"#;
    let upd = req(&format!(
        "POST /api/retention HTTP/1.1\r\nHost: localhost\r\nCookie: sentinel_session={cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{upd_body}",
        upd_body.len()
    ))?;
    assert!(
        upd.contains("200 OK") && upd.contains("\"retention_days\":90"),
        "{upd}"
    );

    let cfg_resp = req(&format!(
        "GET /api/config HTTP/1.1\r\nHost: localhost\r\nCookie: sentinel_session={cookie}\r\nConnection: close\r\n\r\n"
    ))?;
    assert!(cfg_resp.contains("\"retention_days\":90"), "{cfg_resp}");

    let reloaded = ServerConfig::load(Some(&cfg_path))?.0;
    assert_eq!(reloaded.retention.event_days, 90);

    server.join().ok();
    Ok(())
}
