//! Strict loopback-only Streamable HTTP MCP server (zero external HTTP crates).

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{Value, json};

use crate::server::McpServer;

/// Default port for the local loopback Streamable HTTP MCP endpoint.
pub const DEFAULT_HTTP_PORT: u16 = 17890;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Configuration for the loopback-only HTTP MCP server.
#[derive(Debug, Clone)]
pub struct HttpMcpConfig {
    pub host: String,
    pub port: u16,
    pub auth_token: Option<String>,
}

impl Default for HttpMcpConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: DEFAULT_HTTP_PORT,
            auth_token: None,
        }
    }
}

/// Validates that `host` strictly resolves to a loopback address (`127.0.0.1`, `localhost`, `::1`, etc.).
pub fn validate_loopback_host(host: &str) -> Result<IpAddr, String> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if unbracketed.is_empty() {
        return Err(
            "Wirefin HTTP MCP host must not be empty; strictly loopback addresses (127.0.0.1, localhost, ::1) are allowed."
                .to_string(),
        );
    }

    if unbracketed.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    match unbracketed.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => Ok(ip),
        Ok(ip) => Err(format!(
            "Refusing to bind Wirefin HTTP MCP to non-loopback address '{ip}'. Wirefin HTTP MCP strictly binds to loopback addresses only (127.0.0.1, localhost, ::1)."
        )),
        Err(_) => Err(format!(
            "Invalid Wirefin HTTP MCP host '{trimmed}'. Wirefin HTTP MCP strictly binds to loopback addresses only (127.0.0.1, localhost, ::1)."
        )),
    }
}

/// Running handle for a background loopback HTTP MCP server thread.
pub struct HttpMcpHandle {
    bound_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    request_count: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl HttpMcpHandle {
    /// Binds to a loopback address and starts serving Streamable HTTP MCP requests in the background.
    pub fn start(server: Arc<Mutex<McpServer>>, config: HttpMcpConfig) -> Result<Self, String> {
        let ip = validate_loopback_host(&config.host)?;
        let auth_token = config
            .auth_token
            .as_deref()
            .and_then(crate::installer::normalize_bearer_token)
            .ok_or(crate::installer::BEARER_TOKEN_REQUIRED)?
            .to_owned();
        let addr = SocketAddr::new(ip, config.port);
        let listener = TcpListener::bind(addr)
            .map_err(|e| format!("failed to bind HTTP MCP server on {addr}: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect bound address: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to configure non-blocking accept loop: {e}"))?;

        let addr_str = bound_addr.to_string();

        wirefin_core::audit::audit_event(
            "mcp.http.start",
            wirefin_core::LogLevel::Info,
            &format!("HTTP MCP server listening on {addr_str}"),
            &[("addr", &addr_str), ("auth_enabled", "true")],
        );

        let stop_flag = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let request_count = Arc::new(AtomicU64::new(0));

        let stop_c = Arc::clone(&stop_flag);
        let running_c = Arc::clone(&running);
        let count_c = Arc::clone(&request_count);

        let thread = thread::Builder::new()
            .name("wirefin-mcp-http".to_string())
            .spawn(move || {
                accept_loop(listener, server, auth_token, stop_c, running_c, count_c);
            })
            .map_err(|e| format!("failed to spawn HTTP MCP thread: {e}"))?;

        Ok(Self {
            bound_addr,
            stop_flag,
            running,
            request_count,
            thread: Some(thread),
        })
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub fn endpoint_url(&self) -> String {
        match self.bound_addr.ip() {
            IpAddr::V6(v6) => format!("http://[{v6}]:{}/mcp", self.bound_addr.port()),
            IpAddr::V4(v4) => format!("http://{v4}:{}/mcp", self.bound_addr.port()),
        }
    }

    pub fn health_url(&self) -> String {
        match self.bound_addr.ip() {
            IpAddr::V6(v6) => format!("http://[{v6}]:{}/health", self.bound_addr.port()),
            IpAddr::V4(v4) => format!("http://{v4}:{}/health", self.bound_addr.port()),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let was_running = self.running.swap(false, Ordering::AcqRel);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if was_running {
            let addr_str = self.bound_addr.to_string();
            wirefin_core::audit::audit_event(
                "mcp.http.stop",
                wirefin_core::LogLevel::Info,
                &format!("HTTP MCP server stopped on {addr_str}"),
                &[("addr", &addr_str)],
            );
        }
    }
}

impl Drop for HttpMcpHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the loopback HTTP MCP server and blocks until the listener thread terminates.
pub fn run_http_blocking(
    server: Arc<Mutex<McpServer>>,
    config: HttpMcpConfig,
) -> Result<(), String> {
    let mut handle = HttpMcpHandle::start(server, config)?;
    eprintln!(
        "wirefin-mcp HTTP server listening on {} (health: {})",
        handle.endpoint_url(),
        handle.health_url()
    );
    if let Some(thread) = handle.thread.take() {
        let _ = thread.join();
    }
    handle.running.store(false, Ordering::Release);
    Ok(())
}

fn accept_loop(
    listener: TcpListener,
    server: Arc<Mutex<McpServer>>,
    auth_token: String,
    stop_flag: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    request_count: Arc<AtomicU64>,
) {
    let active_workers = Arc::new(AtomicUsize::new(0));
    let auth_token = Arc::<str>::from(auth_token);

    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                request_count.fetch_add(1, Ordering::Relaxed);
                let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNECTIONS {
                    active_workers.fetch_sub(1, Ordering::AcqRel);
                    let _ = write_json_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        &json!({ "error": "too many concurrent HTTP MCP connections" }).to_string(),
                        None,
                        None,
                    );
                    continue;
                }
                let server_c = Arc::clone(&server);
                let token_c = auth_token.clone();
                let workers_c = Arc::clone(&active_workers);
                let _ = thread::Builder::new()
                    .name("wirefin-mcp-http-worker".to_string())
                    .spawn(move || {
                        let _ = handle_connection(stream, &server_c, &token_c);
                        workers_c.fetch_sub(1, Ordering::AcqRel);
                    });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
    running.store(false, Ordering::Release);
}

struct ParsedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

enum ParseError {
    Io,
    BadRequest(String),
    PayloadTooLarge(String),
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedRequest>, ParseError> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|_| ParseError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    header_bytes += n;
    if header_bytes > MAX_HEADER_BYTES {
        return Err(ParseError::BadRequest("request line too large".to_string()));
    }

    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP method".to_string()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP target".to_string()))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|_| ParseError::Io)?;
        if n == 0 {
            return Err(ParseError::BadRequest(
                "unexpected EOF in headers".to_string(),
            ));
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(ParseError::BadRequest(
                "headers exceed 32 KiB limit".to_string(),
            ));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len: usize = len_str
            .parse()
            .map_err(|_| ParseError::BadRequest("invalid Content-Length".to_string()))?;
        if len > MAX_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge(
                "request body exceeds 4 MiB limit".to_string(),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| ParseError::Io)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(ParsedRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn read_chunked_body(reader: &mut impl BufRead) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|_| ParseError::Io)?;
        if n == 0 {
            return Err(ParseError::BadRequest(
                "unexpected EOF in chunk size".to_string(),
            ));
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ParseError::BadRequest("invalid chunk size".to_string()))?;
        if size == 0 {
            // Drain trailing headers until empty line.
            loop {
                let mut trail = String::new();
                let tn = reader.read_line(&mut trail).map_err(|_| ParseError::Io)?;
                if tn == 0 || trail.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge(
                "chunked request body exceeds 4 MiB limit".to_string(),
            ));
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).map_err(|_| ParseError::Io)?;
        out.extend_from_slice(&chunk);

        let mut crlf = String::new();
        reader.read_line(&mut crlf).map_err(|_| ParseError::Io)?;
    }
    Ok(out)
}

fn is_valid_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return false;
    }
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        inside
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };

    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_only.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_valid_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    // Strictly forbid userinfo (`@`), paths, queries, fragments, or trailing garbage.
    if rest.is_empty() || rest.contains(['@', '/', '?', '#']) {
        return false;
    }
    is_valid_loopback_host_header(rest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_bearer_auth(headers: &HashMap<String, String>, expected: &str) -> bool {
    let Some(auth_header) = headers.get("authorization") else {
        return false;
    };
    let Some(provided) = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.trim().as_bytes(), expected.as_bytes())
}

fn handle_connection(
    mut stream: TcpStream,
    server: &Arc<Mutex<McpServer>>,
    auth_token: &str,
) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(ParseError::PayloadTooLarge(msg)) => {
            return write_json_response(
                &mut stream,
                413,
                "Payload Too Large",
                &json!({ "error": msg }).to_string(),
                None,
                None,
            );
        }
        Err(ParseError::BadRequest(msg)) => {
            return write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &json!({ "error": msg }).to_string(),
                None,
                None,
            );
        }
        Err(ParseError::Io) => return Ok(()),
    };

    // DNS rebinding guard: require Host header pointing strictly to loopback.
    let Some(host_hdr) = req.headers.get("host") else {
        return write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "missing Host header (loopback DNS rebinding protection)" })
                .to_string(),
            None,
            None,
        );
    };
    if !is_valid_loopback_host_header(host_hdr) {
        return write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "invalid Host header (loopback only)" }).to_string(),
            None,
            None,
        );
    }

    // Origin guard: if Origin header is present, it must be loopback HTTP.
    let allowed_origin = if let Some(origin) = req.headers.get("origin") {
        if !is_valid_loopback_origin(origin) {
            return write_json_response(
                &mut stream,
                403,
                "Forbidden",
                &json!({ "error": "origin not allowed (loopback only)" }).to_string(),
                None,
                None,
            );
        }
        Some(origin.as_str())
    } else {
        None
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("OPTIONS", "/mcp") | ("OPTIONS", "/") => {
            let mut extra = Vec::new();
            if let Some(origin) = allowed_origin {
                extra.push(("Access-Control-Allow-Origin", origin));
                extra.push(("Vary", "Origin"));
            }
            extra.push(("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS"));
            extra.push((
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, MCP-Protocol-Version",
            ));
            write_empty_response(&mut stream, 204, "No Content", &extra)
        }
        ("GET", "/health") => {
            let auth_required = true;
            if !check_bearer_auth(&req.headers, auth_token) {
                let body = json!({
                    "ok": true,
                    "auth_required": true,
                })
                .to_string();
                return write_json_response(&mut stream, 200, "OK", &body, allowed_origin, None);
            }
            let (source, flows, packets, tools) = {
                let guard = match server.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return write_json_response(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &json!({ "error": "server state poisoned" }).to_string(),
                            allowed_origin,
                            None,
                        );
                    }
                };
                let packets: usize = guard.flows.iter().map(|f| f.packet_count()).sum();
                let tools = if guard.allow_live_capture {
                    crate::server::TOOL_NAMES.len()
                } else {
                    crate::server::READONLY_TOOL_NAMES.len()
                };
                (
                    guard
                        .source_label
                        .as_deref()
                        .map(|label| guard.redactor.redact_text(label))
                        .unwrap_or_else(|| "none".to_string()),
                    guard.flows.len(),
                    packets,
                    tools,
                )
            };
            let body = json!({
                "ok": true,
                "transport": "http-loopback",
                "source": source,
                "flows": flows,
                "packets": packets,
                "tools": tools,
                "auth_required": auth_required,
            })
            .to_string();
            write_json_response(&mut stream, 200, "OK", &body, allowed_origin, None)
        }
        ("DELETE", "/mcp") | ("DELETE", "/") => {
            if !check_bearer_auth(&req.headers, auth_token) {
                wirefin_core::audit::audit_event(
                    "mcp.http.auth_denied",
                    wirefin_core::LogLevel::Warn,
                    "HTTP MCP DELETE request denied: invalid or missing bearer token",
                    &[("method", "DELETE"), ("path", req.path.as_str())],
                );
                return write_json_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    &json!({ "error": "invalid or missing bearer token" }).to_string(),
                    allowed_origin,
                    None,
                );
            }
            write_json_response(
                &mut stream,
                200,
                "OK",
                &json!({ "ok": true }).to_string(),
                allowed_origin,
                None,
            )
        }
        ("POST", "/mcp") | ("POST", "/") => {
            if !check_bearer_auth(&req.headers, auth_token) {
                wirefin_core::audit::audit_event(
                    "mcp.http.auth_denied",
                    wirefin_core::LogLevel::Warn,
                    "HTTP MCP POST request denied: invalid or missing bearer token",
                    &[("method", "POST"), ("path", req.path.as_str())],
                );
                return write_json_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    &json!({ "error": "invalid or missing bearer token" }).to_string(),
                    allowed_origin,
                    None,
                );
            }
            let body_str = match std::str::from_utf8(&req.body) {
                Ok(s) => s.trim(),
                Err(_) => {
                    return write_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({ "error": "request body must be valid UTF-8" }).to_string(),
                        allowed_origin,
                        None,
                    );
                }
            };
            if body_str.is_empty() {
                return write_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &json!({ "error": "empty JSON-RPC body" }).to_string(),
                    allowed_origin,
                    None,
                );
            }

            if body_str.starts_with('[') {
                let items: Vec<Value> = match serde_json::from_str(body_str) {
                    Ok(v) => v,
                    Err(e) => {
                        let err_body = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32700,\"message\":{}}}}}",
                            crate::json::json_quote(&format!("parse error: {e}"))
                        );
                        return write_json_response(
                            &mut stream,
                            200,
                            "OK",
                            &err_body,
                            allowed_origin,
                            Some(MCP_PROTOCOL_VERSION),
                        );
                    }
                };
                let mut guard = match server.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return write_json_response(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &json!({ "error": "server state poisoned" }).to_string(),
                            allowed_origin,
                            None,
                        );
                    }
                };
                let mut replies = Vec::new();
                for item in items {
                    let line = item.to_string();
                    if let Some(reply) = guard.handle_line(&line) {
                        replies.push(reply);
                    }
                }
                if replies.is_empty() {
                    let mut extra = Vec::new();
                    if let Some(origin) = allowed_origin {
                        extra.push(("Access-Control-Allow-Origin", origin));
                        extra.push(("Vary", "Origin"));
                    }
                    extra.push(("MCP-Protocol-Version", MCP_PROTOCOL_VERSION));
                    write_empty_response(&mut stream, 202, "Accepted", &extra)
                } else {
                    let batch_body = format!("[{}]", replies.join(","));
                    write_json_response(
                        &mut stream,
                        200,
                        "OK",
                        &batch_body,
                        allowed_origin,
                        Some(MCP_PROTOCOL_VERSION),
                    )
                }
            } else {
                let reply = {
                    let mut guard = match server.lock() {
                        Ok(g) => g,
                        Err(_) => {
                            return write_json_response(
                                &mut stream,
                                500,
                                "Internal Server Error",
                                &json!({ "error": "server state poisoned" }).to_string(),
                                allowed_origin,
                                None,
                            );
                        }
                    };
                    guard.handle_line(body_str)
                };
                match reply {
                    None => {
                        let mut extra = Vec::new();
                        if let Some(origin) = allowed_origin {
                            extra.push(("Access-Control-Allow-Origin", origin));
                            extra.push(("Vary", "Origin"));
                        }
                        extra.push(("MCP-Protocol-Version", MCP_PROTOCOL_VERSION));
                        write_empty_response(&mut stream, 202, "Accepted", &extra)
                    }
                    Some(json_reply) => write_json_response(
                        &mut stream,
                        200,
                        "OK",
                        &json_reply,
                        allowed_origin,
                        Some(MCP_PROTOCOL_VERSION),
                    ),
                }
            }
        }
        (_, "/mcp") | (_, "/") | (_, "/health") => write_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &json!({ "error": "method not allowed" }).to_string(),
            allowed_origin,
            None,
        ),
        _ => write_json_response(
            &mut stream,
            404,
            "Not Found",
            &json!({ "error": "not found" }).to_string(),
            allowed_origin,
            None,
        ),
    }
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    allowed_origin: Option<&str>,
    protocol_version: Option<&str>,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(origin) = allowed_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"
        ));
    }
    if let Some(ver) = protocol_version {
        head.push_str(&format!("MCP-Protocol-Version: {ver}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn write_empty_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_accepts_any_loopback_ip_and_rejects_external() {
        assert!(is_valid_loopback_host_header("127.0.0.1"));
        assert!(is_valid_loopback_host_header("127.0.0.1:17890"));
        assert!(is_valid_loopback_host_header("127.0.0.2:17890"));
        assert!(is_valid_loopback_host_header("127.0.0.2"));
        assert!(is_valid_loopback_host_header("localhost:17890"));
        assert!(is_valid_loopback_host_header("[::1]:17890"));
        assert!(is_valid_loopback_host_header("[::1]"));
        assert!(is_valid_loopback_host_header("::1"));

        assert!(!is_valid_loopback_host_header("evil.com"));
        assert!(!is_valid_loopback_host_header("127.0.0.1:80@evil.com"));
        assert!(!is_valid_loopback_host_header("localhost:notaport"));
        assert!(!is_valid_loopback_host_header("192.168.1.1:17890"));
    }

    #[test]
    fn origin_header_strictly_blocks_userinfo_and_suffix_bypasses() {
        assert!(is_valid_loopback_origin("http://127.0.0.1:17890"));
        assert!(is_valid_loopback_origin("https://127.0.0.1"));
        assert!(is_valid_loopback_origin("http://127.0.0.2:8080"));
        assert!(is_valid_loopback_origin("http://localhost:3000"));
        assert!(is_valid_loopback_origin("http://[::1]:17890"));

        assert!(!is_valid_loopback_origin("http://127.0.0.1:80@evil.com"));
        assert!(!is_valid_loopback_origin("http://localhost:evil.com"));
        assert!(!is_valid_loopback_origin("http://127.0.0.1/evil"));
        assert!(!is_valid_loopback_origin("http://127.0.0.1.evil.com"));
        assert!(!is_valid_loopback_origin("https://evil.com"));
    }
}
