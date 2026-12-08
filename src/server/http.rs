//! 服务端 HTTP 层：Web 控制台与 JSON API。
//!
//! 复用客户端控制台的「零依赖阻塞 HTTP/1.1」实现思路——服务端同样需要能在
//! 离线麒麟机器上直接跑，不想为单个控制台引入 hyper/axum 整套异步栈。

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use super::api;
use super::AppState;

const INDEX_HTML: &str = include_str!("assets/index.html");
const APP_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");
const LOGIN_BG: &[u8] = include_bytes!("assets/img/login-bg.webp");
const LOGIN_LOGO: &str = include_str!("assets/img/logo.svg");
const LOGIN_PRODUCT: &str = include_str!("assets/img/product.svg");
const VDC_HOME_VDC: &str = include_str!("assets/img/vdc/vdc.7852fc22.svg");
const VDC_HOME_WARN: &str = include_str!("assets/img/vdc/warn.f3aa69b3.svg");
const VDC_HOME_LICENSE: &str = include_str!("assets/img/vdc/all_authorize_icon.svg");
const VDC_HOME_NET: &str = include_str!("assets/img/vdc/net.d2d3e728.svg");
const VDC_HOME_LOCKED: &str = include_str!("assets/img/vdc/lockeduser.fd6659ea.svg");

const MAX_HEADER_BYTES: usize = 64 * 1024;
/// 单请求体上限。
///
/// 请求体会按 `Content-Length` 一次性预分配；在“每连接一线程 + 有并发上限”
/// 的前提下，16 MiB 的上限叠加 256 并发就是 4 GiB 的瞬时内存，足以打穿
/// 一台小内存服务器。规则发布这类接口的真实载荷远小于 4 MiB。
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub remote: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn query_params(&self) -> HashMap<String, String> {
        parse_query(&self.query)
    }

    pub fn json(&self) -> Result<serde_json::Value, String> {
        if self.body.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&self.body)
            .map_err(|error| format!("请求体不是合法的 JSON: {error}"))
    }

    /// 从 `Authorization: Bearer xxx` 或 `X-Sentinel-Token` 取令牌。
    pub fn bearer(&self) -> Option<&str> {
        if let Some(value) = self.header("authorization") {
            if let Some(token) = value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
            {
                return Some(token.trim());
            }
        }
        self.header("x-sentinel-token").map(str::trim)
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        let raw = self.header("cookie")?;
        for part in raw.split(';') {
            // 注意不能用 `?`：浏览器或中间件可能先发一个不含 `=` 的非法片段，
            // 那样会让整个 Cookie 头解析失败，表现为“登录成功但下一个请求又要求登录”。
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            if key.trim() == name {
                return Some(value.trim().to_string());
            }
        }
        None
    }
}

/// 并发已满时的统一拒绝响应（服务端与控制台共用）。
///
/// 直接 `drop(stream)` 会让客户端看到连接被重置；回一个 503 至少能说明
/// “服务还在，只是忙”，也便于前端提示重试。
pub fn reject_overloaded(mut stream: TcpStream) {
    let body = "{\"error\":\"服务繁忙，请稍后重试\"}".as_bytes();
    let head = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    tracing::warn!("HTTP 并发连接已达上限，已拒绝新连接");
}

pub type Response = (u16, &'static str, Vec<u8>);

/// 明文连接入口（`[tls]` 未配置时使用）。
pub fn handle_connection(mut stream: TcpStream, state: Arc<AppState>) {
    configure_socket(&stream);
    let remote = peer_label(&stream);
    serve(&mut stream, &state, remote);
}

/// HTTPS 连接入口：先完成 TLS 握手，再复用同一套请求解析与路由。
///
/// 握手失败只记 debug 日志并断开：公网扫描器经常直接打明文 HTTP 到 HTTPS 端口，
/// 每次失败都刷一条 warn 会把正常日志淹没。
pub fn handle_tls_connection(
    stream: TcpStream,
    state: Arc<AppState>,
    tls: Arc<rustls::ServerConfig>,
) {
    configure_socket(&stream);
    let remote = peer_label(&stream);
    let conn = match rustls::ServerConnection::new(tls) {
        Ok(conn) => conn,
        Err(error) => {
            tracing::warn!(error = %error, "初始化 TLS 会话失败");
            return;
        }
    };
    let mut tls_stream = rustls::StreamOwned::new(conn, stream);
    if let Err(error) = tls_stream.conn.complete_io(&mut tls_stream.sock) {
        tracing::debug!(error = %error, "TLS 握手失败（可能对端发送了明文 HTTP）");
        return;
    }
    serve(&mut tls_stream, &state, remote);
    // 显式发 close_notify：否则严格的 TLS 客户端会把“连接被直接断开”
    // 记为 UnexpectedEof，curl/浏览器通常容忍但日志会很吵。
    tls_stream.conn.send_close_notify();
    let _ = tls_stream.flush();
}

fn configure_socket(stream: &TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);
}

fn peer_label(stream: &TcpStream) -> String {
    stream
        .peer_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// 与传输层无关的主流程：读请求 → 路由 → 写响应。
///
/// 明文 `TcpStream` 与 `rustls::StreamOwned` 都满足 `Read + Write`，
/// 因此路由、鉴权、Cookie 逻辑只写一份。
fn serve<S: Read + Write>(stream: &mut S, state: &AppState, remote: String) {
    let request = match read_request(stream, remote) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(error) => {
            let (status, ctype, body) = api::error_response(400, error);
            respond(stream, status, ctype, &body, &[], &[]);
            return;
        }
    };

    let res = route(&request, state);
    respond(
        stream,
        res.status,
        res.content_type,
        &res.body,
        &res.cookies,
        &res.headers,
    );
}

struct RouteOutcome {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    cookies: Vec<String>,
    headers: Vec<(String, String)>,
}

fn route(request: &Request, state: &AppState) -> RouteOutcome {
    let mut cookies = Vec::new();
    let mut extra_headers = Vec::new();
    let (status, content_type, body) = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => (
            200,
            "text/html; charset=utf-8",
            cached_index_html().as_bytes().to_vec(),
        ),
        ("GET", "/static/app.css") => (
            200,
            "text/css; charset=utf-8",
            cached_app_css().as_bytes().to_vec(),
        ),
        ("GET", "/static/app.js") => (
            200,
            "application/javascript; charset=utf-8",
            cached_app_js().as_bytes().to_vec(),
        ),
        ("GET", "/static/img/login-bg.webp") => (200, "image/webp", LOGIN_BG.to_vec()),
        ("GET", "/static/img/logo.svg") => (200, "image/svg+xml", LOGIN_LOGO.as_bytes().to_vec()),
        ("GET", "/static/img/product.svg") => (
            200,
            "image/svg+xml",
            LOGIN_PRODUCT.as_bytes().to_vec(),
        ),
        ("GET", "/static/img/vdc/vdc.svg") => {
            (200, "image/svg+xml", VDC_HOME_VDC.as_bytes().to_vec())
        }
        ("GET", "/static/img/vdc/warn.svg") => {
            (200, "image/svg+xml", VDC_HOME_WARN.as_bytes().to_vec())
        }
        ("GET", "/static/img/vdc/license.svg") => (
            200,
            "image/svg+xml",
            VDC_HOME_LICENSE.as_bytes().to_vec(),
        ),
        ("GET", "/static/img/vdc/net.svg") => {
            (200, "image/svg+xml", VDC_HOME_NET.as_bytes().to_vec())
        }
        ("GET", "/static/img/vdc/locked.svg") => (
            200,
            "image/svg+xml",
            VDC_HOME_LOCKED.as_bytes().to_vec(),
        ),
        ("GET", "/favicon.ico") => (204, "image/x-icon", Vec::new()),
        ("GET", "/api/health") => api::ok(serde_json::json!({
            "ok": true,
            "service": "sentinel-server",
            "version": env!("CARGO_PKG_VERSION"),
        })),
        // 登录不需要会话；登出需要清理。
        ("POST", "/api/login") => {
            let (response, cookie) = api::login(&state.auth, request);
            if let Some(cookie) = cookie {
                cookies.push(cookie);
            }
            response
        }
        ("POST", "/api/logout") => {
            let (response, cookie) = api::logout(&state.auth, request);
            if let Some(cookie) = cookie {
                cookies.push(cookie);
            }
            response
        }
        // 报表下载接口（需管理员会话）
        ("GET", "/api/events/export") => match api::authorize(&state.auth, request) {
            Ok(_) => {
                let (status, ctype, body, disposition) = api::export_events(request, state);
                if let Some(disp) = disposition {
                    extra_headers.push(("Content-Disposition".to_string(), disp));
                }
                (status, ctype, body)
            }
            Err(response) => response,
        },
        // Agent 侧接口：只认共享 Token，不走控制台会话。
        (_, path) if path.starts_with("/api/agent/") => api::handle_agent(request, state),
        (_, path) if path.starts_with("/api/") => match api::authorize(&state.auth, request) {
            Ok(actor) => api::handle(request, state, &actor),
            Err(response) => response,
        },
        ("GET", _) => (404, "text/plain; charset=utf-8", b"Not Found".to_vec()),
        _ => api::error_response(405, "不支持的方法"),
    };
    RouteOutcome {
        status,
        content_type,
        body,
        cookies,
        headers: extra_headers,
    }
}

fn cached_index_html() -> &'static str {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        INDEX_HTML
            .replace("__VERSION__", env!("CARGO_PKG_VERSION"))
            .replace("__PLATFORM__", &crate::webui::platform_label())
    })
}

fn cached_app_css() -> &'static str {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| APP_CSS.replace("__VERSION__", env!("CARGO_PKG_VERSION")))
}

fn cached_app_js() -> &'static str {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| APP_JS.replace("__VERSION__", env!("CARGO_PKG_VERSION")))
}

fn read_request<S: Read>(stream: &mut S, remote: String) -> Result<Option<Request>, String> {
    let mut reader = BufReader::new(stream);

    let mut line_bytes = Vec::new();
    let read = crate::util::read_line_bounded(&mut reader, &mut line_bytes, MAX_HEADER_BYTES)
        .map_err(|error| format!("读取请求失败: {error}"))?;
    if read == 0 {
        return Ok(None);
    }
    let request_line = String::from_utf8_lossy(&line_bytes);
    let request_line = request_line.trim_end();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let target = parts.next().unwrap_or("/").to_string();
    if method.is_empty() {
        return Err("无法解析请求行".to_string());
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target, String::new()),
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_bytes = request_line.len();
    loop {
        let read = crate::util::read_line_bounded(&mut reader, &mut line_bytes, MAX_HEADER_BYTES)
            .map_err(|error| format!("读取请求头失败: {error}"))?;
        if read == 0 {
            break;
        }
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err("请求头过大".to_string());
        }
        let line = String::from_utf8_lossy(&line_bytes);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return Err("暂不支持 Transfer-Encoding: chunked".to_string());
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .trim()
            .parse::<usize>()
            .map_err(|_| "Content-Length 非法".to_string())?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err("请求体过大".to_string());
    }
    // 不按 Content-Length 无条件预分配，并限制总读取时长（30 秒），防 Slowloris 慢速占槽。
    let mut body = Vec::new();
    if content_length > 0 {
        body.reserve(content_length.min(64 * 1024));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut chunk = [0u8; 8192];
        while body.len() < content_length {
            if std::time::Instant::now() >= deadline {
                return Err("读取请求体超时".to_string());
            }
            let remaining = content_length - body.len();
            let to_read = remaining.min(chunk.len());
            let n = reader
                .read(&mut chunk[..to_read])
                .map_err(|error| format!("读取请求体失败: {error}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() != content_length {
            return Err("请求体长度与 Content-Length 不一致".to_string());
        }
    }

    Ok(Some(Request {
        method,
        path: crate::util::percent_decode(&path),
        query,
        headers,
        body,
        remote,
    }))
}

fn respond<S: Write>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
    cookies: &[String],
    extra_headers: &[(String, String)],
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n",
        body.len()
    );
    for cookie in cookies {
        head.push_str("Set-Cookie: ");
        head.push_str(cookie);
        head.push_str("\r\n");
    }
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub fn parse_query(query: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        params.insert(
            crate::util::percent_decode(raw_key),
            crate::util::percent_decode(raw_value),
        );
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_paths_and_queries() {
        assert_eq!(crate::util::percent_decode("/%E6%A1%8C%E9%9D%A2"), "/桌面");
        assert_eq!(crate::util::percent_decode("a+b"), "a b");
        let params = parse_query("user=%E5%BC%A0%E4%B8%89&limit=20&flag");
        assert_eq!(params.get("user").map(String::as_str), Some("张三"));
        assert_eq!(params.get("flag").map(String::as_str), Some(""));
    }

    /// 回归：`.app` / `.auth-wrap` 都显式写了 `display: grid`，选择器优先级
    /// 高于浏览器默认的 `[hidden] { display: none }`，导致 JS 设置
    /// `el.hidden = true` 无效——登录成功后登录框仍盖在控制台上，
    /// 用户看到的就是「输入口令后又回到登录页」。
    #[test]
    fn hidden_attribute_is_not_overridden_by_layout_classes() {
        assert!(
            APP_CSS.contains("display: none !important"),
            "样式表必须让 [hidden] 生效，否则登录成功后登录框不会消失"
        );
        assert!(INDEX_HTML.contains(r#"id="auth-view" hidden"#));
        assert!(INDEX_HTML.contains(r#"id="app-view" hidden"#));
    }

    /// 回归：`%` 后跟多字节字符时不能 panic（曾导致整个服务端进程 abort）。
    #[test]
    fn malformed_percent_encoding_does_not_panic() {
        assert_eq!(crate::util::percent_decode("/%中"), "/%中");
        let params = parse_query("q=%中&x=%");
        assert_eq!(params.get("q").map(String::as_str), Some("%中"));
        assert_eq!(params.get("x").map(String::as_str), Some("%"));
    }
}
