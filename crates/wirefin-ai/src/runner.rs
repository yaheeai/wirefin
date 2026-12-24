//! Zero-dependency LLM HTTP request builders and external CLI agent command runners.

use std::env;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cli_detect::cli_search_dirs;
use crate::config::{ApiProtocol, CliAgentConfig, CliAgentKind, ProviderConfig};
use crate::json::{JsonVal, parse_json};

/// Incremental chunk emitted while streaming an LLM HTTP or CLI response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiStreamChunk {
    /// Incremental chain-of-thought / reasoning token.
    Thinking(String),
    /// Incremental final assistant reply token.
    Content(String),
}

/// Single conversational turn in a multi-turn LLM request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatTurn {
    /// Role of the message author (`"user"` or `"assistant"`).
    pub role: String,
    /// Message text content.
    pub content: String,
}

/// Prepared HTTP request specification for a direct LLM API call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpChatRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_json: String,
    pub proxy_url: Option<String>,
    pub timeout_secs: u32,
    pub missing_api_key_env: Option<String>,
}

/// Prepared subprocess invocation for an external CLI agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInvocation {
    pub program: String,
    pub args: Vec<String>,
}

/// Builds a protocol-specific HTTP JSON request from a [`ProviderConfig`] and prompt pair.
///
/// Resolves credentials from `provider.api_key` (direct key or `$ENV_VAR`) with fallback to
/// `provider.api_key_env`, merges `extra_headers`, and carries `proxy_url` & `timeout_secs`.
pub fn build_http_request(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> HttpChatRequest {
    let turns = [ChatTurn {
        role: "user".to_string(),
        content: user_prompt.to_string(),
    }];
    build_http_request_with_turns_inner(provider, model, system_prompt, &turns, false)
}

/// Builds a streaming (SSE) protocol-specific HTTP JSON request across all 4 supported protocols.
pub fn build_http_stream_request(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> HttpChatRequest {
    let turns = [ChatTurn {
        role: "user".to_string(),
        content: user_prompt.to_string(),
    }];
    build_http_request_with_turns_inner(provider, model, system_prompt, &turns, true)
}

/// Builds a streaming (SSE) multi-turn protocol-specific HTTP JSON request across all 4 supported
/// protocols (`OpenAiChatCompletions`, `OpenAiResponses`, `AnthropicMessages`, and
/// `GeminiGenerateContent`).
pub fn build_http_stream_request_with_turns(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    turns: &[ChatTurn],
) -> HttpChatRequest {
    build_http_request_with_turns_inner(provider, model, system_prompt, turns, true)
}

fn normalize_chat_turns(turns: &[ChatTurn], merge_consecutive: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for turn in turns {
        let role = if matches!(
            turn.role.trim().to_ascii_lowercase().as_str(),
            "assistant" | "model"
        ) {
            "assistant"
        } else {
            "user"
        };
        if merge_consecutive
            && let Some((last_role, last_content)) = out.last_mut()
            && last_role == role
        {
            if !last_content.is_empty() && !turn.content.is_empty() {
                last_content.push_str("\n\n");
            }
            last_content.push_str(&turn.content);
            continue;
        }
        out.push((role.to_string(), turn.content.clone()));
    }
    out
}

fn build_http_request_with_turns_inner(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    turns: &[ChatTurn],
    stream: bool,
) -> HttpChatRequest {
    let (resolved_key, missing_api_key_env) = provider.resolve_api_key();
    let url = if stream {
        provider.stream_chat_url(model)
    } else {
        provider.chat_url(model)
    };
    let proxy_url = provider
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let timeout_secs = provider.effective_timeout_secs();
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if stream {
        headers.push(("Accept".to_string(), "text/event-stream".to_string()));
    }

    let stream_field = if stream { ",\"stream\":true" } else { "" };
    let body_json = match provider.protocol {
        ApiProtocol::OpenAiChatCompletions => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            let normalized = normalize_chat_turns(turns, false);
            let mut msgs = Vec::with_capacity(normalized.len() + 1);
            msgs.push(format!(
                "{{\"role\":\"system\",\"content\":{}}}",
                json_escape(system_prompt)
            ));
            for (role, content) in normalized {
                msgs.push(format!(
                    "{{\"role\":{},\"content\":{}}}",
                    json_escape(&role),
                    json_escape(&content)
                ));
            }
            format!(
                "{{\"model\":{}{stream_field},\"messages\":[{}]}}",
                json_escape(model),
                msgs.join(","),
            )
        }
        ApiProtocol::OpenAiResponses => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            let is_single_user =
                turns.len() == 1 && turns[0].role.trim().eq_ignore_ascii_case("user");
            let input_json = if is_single_user {
                json_escape(&turns[0].content)
            } else {
                let normalized = normalize_chat_turns(turns, false);
                let items: Vec<String> = normalized
                    .into_iter()
                    .map(|(role, content)| {
                        format!(
                            "{{\"role\":{},\"content\":{}}}",
                            json_escape(&role),
                            json_escape(&content)
                        )
                    })
                    .collect();
                format!("[{}]", items.join(","))
            };
            format!(
                "{{\"model\":{}{stream_field},\"instructions\":{},\"input\":{input_json}}}",
                json_escape(model),
                json_escape(system_prompt),
            )
        }
        ApiProtocol::AnthropicMessages => {
            headers.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
            if let Some(ref key) = resolved_key {
                headers.push(("x-api-key".to_string(), key.clone()));
            }
            let max_tokens = if stream { 4096 } else { 1024 };
            let normalized = normalize_chat_turns(turns, true);
            let msgs: Vec<String> = normalized
                .into_iter()
                .map(|(role, content)| {
                    format!(
                        "{{\"role\":{},\"content\":{}}}",
                        json_escape(&role),
                        json_escape(&content)
                    )
                })
                .collect();
            format!(
                "{{\"model\":{},\"max_tokens\":{max_tokens}{stream_field},\"system\":{},\"messages\":[{}]}}",
                json_escape(model),
                json_escape(system_prompt),
                msgs.join(","),
            )
        }
        ApiProtocol::GeminiGenerateContent => {
            if let Some(ref key) = resolved_key {
                headers.push(("x-goog-api-key".to_string(), key.clone()));
            }
            let normalized = normalize_chat_turns(turns, true);
            let contents: Vec<String> = normalized
                .into_iter()
                .map(|(role, content)| {
                    let gemini_role = if role == "assistant" { "model" } else { "user" };
                    format!(
                        "{{\"role\":\"{gemini_role}\",\"parts\":[{{\"text\":{}}}]}}",
                        json_escape(&content)
                    )
                })
                .collect();
            format!(
                "{{\"systemInstruction\":{{\"parts\":[{{\"text\":{}}}]}},\"contents\":[{}]}}",
                json_escape(system_prompt),
                contents.join(","),
            )
        }
    };

    for (k, v) in &provider.extra_headers {
        let key = k.trim();
        let val = v.trim();
        if !key.is_empty() && !val.is_empty() {
            headers.push((key.to_string(), val.to_string()));
        }
    }

    HttpChatRequest {
        url,
        headers,
        body_json,
        proxy_url,
        timeout_secs,
        missing_api_key_env,
    }
}

/// Builds a safe, shell-free subprocess invocation for a configured external CLI agent.
pub fn build_cli_command(agent: &CliAgentConfig, prompt: &str) -> CliInvocation {
    let mut args = agent.extra_args.clone();
    let explicit_model = agent
        .selected_model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("default"));

    match agent.kind {
        CliAgentKind::Antigravity => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("--disable-slash-commands".to_string());
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        CliAgentKind::ClaudeCode => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        CliAgentKind::Codex => {
            args.push("exec".to_string());
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push(prompt.to_string());
        }
        CliAgentKind::GeminiCli => {
            if let Some(m) = explicit_model {
                args.push("-m".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        CliAgentKind::Custom => {
            args.push(prompt.to_string());
        }
    }

    CliInvocation {
        program: agent.executable.clone(),
        args,
    }
}

/// Executes an enabled external CLI agent without invoking a shell and returns trimmed stdout.
#[cfg(target_os = "windows")]
fn suppress_windows_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(target_os = "windows"))]
fn suppress_windows_console(_cmd: &mut Command) {}

/// RAII guard for a private temporary file holding an HTTP request JSON body so it never appears
/// on `curl`'s command line argv or hits Windows/Linux argv length limits.
struct TempBodyFile {
    path: PathBuf,
}

impl TempBodyFile {
    fn create(contents: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir();
        let path = dir.join(format!("wirefin-req-{pid}-{seq}-{nanos}.json"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| format!("创建临时请求体文件失败：{e}"))?;
        file.write_all(contents.as_bytes())
            .map_err(|e| format!("写入临时请求体文件失败：{e}"))?;
        file.flush()
            .map_err(|e| format!("刷新临时请求体文件失败：{e}"))?;
        Ok(Self { path })
    }

    #[cfg(test)]
    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn curl_data_binary_arg(&self) -> String {
        format!("@{}", self.path.to_string_lossy())
    }
}

impl Drop for TempBodyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn is_windows_batch_script(program: &str) -> bool {
    let lower = program.trim().to_ascii_lowercase();
    lower.ends_with(".cmd") || lower.ends_with(".bat")
}

/// Builds a platform-aware subprocess invocation, returning an optional prompt string to pipe via
/// `stdin` instead of passing multiline/large prompts on argv to Windows `.cmd`/`.bat` shims
/// (which triggers Rust's CVE-2024-24576 `InvalidInput` error on `cmd.exe`).
pub fn build_cli_command_for_platform(
    agent: &CliAgentConfig,
    prompt: &str,
    is_windows: bool,
) -> (CliInvocation, Option<String>) {
    let use_stdin = is_windows
        && is_windows_batch_script(&agent.executable)
        && (prompt.contains(['\n', '\r']) || prompt.len() > 4096)
        && matches!(
            agent.kind,
            CliAgentKind::Antigravity
                | CliAgentKind::ClaudeCode
                | CliAgentKind::Codex
                | CliAgentKind::GeminiCli
        );
    if !use_stdin {
        return (build_cli_command(agent, prompt), None);
    }

    let mut args = agent.extra_args.clone();
    let explicit_model = agent
        .selected_model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("default"));

    match agent.kind {
        CliAgentKind::Antigravity => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("--disable-slash-commands".to_string());
            args.push("-p".to_string());
        }
        CliAgentKind::ClaudeCode => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
        }
        CliAgentKind::Codex => {
            args.push("exec".to_string());
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("-".to_string());
        }
        CliAgentKind::GeminiCli => {
            if let Some(m) = explicit_model {
                args.push("-m".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
            args.push(String::new());
        }
        CliAgentKind::Custom => {
            args.push(prompt.to_string());
            return (
                CliInvocation {
                    program: agent.executable.clone(),
                    args,
                },
                None,
            );
        }
    }

    (
        CliInvocation {
            program: agent.executable.clone(),
            args,
        },
        Some(prompt.to_string()),
    )
}

pub fn run_cli_agent(agent: &CliAgentConfig, prompt: &str) -> Result<String, String> {
    if !agent.enabled {
        return Err(format!("CLI Agent「{}」已禁用", agent.display_name));
    }
    if agent.executable.trim().is_empty() {
        return Err(format!(
            "CLI Agent「{}」未配置可执行文件路径",
            agent.display_name
        ));
    }
    let (inv, stdin_prompt) =
        build_cli_command_for_platform(agent, prompt, cfg!(target_os = "windows"));
    let mut cmd = Command::new(&inv.program);
    suppress_windows_console(&mut cmd);
    cmd.args(&inv.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_prompt.is_some() {
        cmd.stdin(Stdio::piped());
    }
    if let Ok(joined_path) = env::join_paths(cli_search_dirs()) {
        cmd.env("PATH", joined_path);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 `{}` 失败：{e}", inv.program))?;
    if let Some(prompt_text) = stdin_prompt
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(prompt_text.as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待 `{}` 退出失败：{e}", inv.program))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("`{}` 退出码异常：{:?}", inv.program, output.status.code())
        } else {
            format!("`{}` 执行失败：{detail}", inv.program)
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Streams stdout from an external CLI agent incrementally into `on_chunk`, splitting any inline
/// `<think>...</think>` blocks into [`AiStreamChunk::Thinking`] and supporting cancellation.
pub fn run_cli_agent_stream<F>(
    agent: &CliAgentConfig,
    prompt: &str,
    cancel: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(AiStreamChunk),
{
    if !agent.enabled {
        return Err(format!("CLI Agent「{}」已禁用", agent.display_name));
    }
    if agent.executable.trim().is_empty() {
        return Err(format!(
            "CLI Agent「{}」未配置可执行文件路径",
            agent.display_name
        ));
    }
    let (inv, stdin_prompt) =
        build_cli_command_for_platform(agent, prompt, cfg!(target_os = "windows"));
    let mut cmd = Command::new(&inv.program);
    suppress_windows_console(&mut cmd);
    cmd.args(&inv.args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_prompt.is_some() {
        cmd.stdin(Stdio::piped());
    }
    if let Ok(joined_path) = env::join_paths(cli_search_dirs()) {
        cmd.env("PATH", joined_path);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 `{}` 失败：{e}", inv.program))?;

    if let Some(prompt_text) = stdin_prompt
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(prompt_text.as_bytes());
    }

    let stdout_opt = child.stdout.take();
    let stderr_handle = child.stderr.take().map(|mut err_pipe| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err_pipe.read_to_string(&mut s);
            s
        })
    });

    let child_arc = Arc::new(Mutex::new(child));
    let done = Arc::new(AtomicBool::new(false));
    let mut splitter = ThinkTagSplitter::new();
    let mut read_err: Option<String> = None;

    std::thread::scope(|scope| {
        let child_watch = Arc::clone(&child_arc);
        let done_watch = Arc::clone(&done);
        let watcher = scope.spawn(move || {
            while !done_watch.load(Ordering::Acquire) {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok(mut c) = child_watch.lock() {
                        let _ = c.kill();
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        if let Some(mut stdout) = stdout_opt {
            let mut read_buf = [0u8; 1024];
            let mut utf8_pending: Vec<u8> = Vec::new();
            loop {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok(mut c) = child_arc.lock() {
                        let _ = c.kill();
                    }
                    break;
                }
                match stdout.read(&mut read_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        utf8_pending.extend_from_slice(&read_buf[..n]);
                        let text = drain_valid_utf8(&mut utf8_pending);
                        if !text.is_empty() {
                            splitter.push(&text, &mut on_chunk);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if let Ok(mut c) = child_arc.lock() {
                            let _ = c.kill();
                        }
                        read_err = Some(format!("读取 `{}` 输出失败：{e}", inv.program));
                        break;
                    }
                }
            }
            if !cancel.load(Ordering::Relaxed) && !utf8_pending.is_empty() {
                let tail = String::from_utf8_lossy(&utf8_pending).into_owned();
                if !tail.is_empty() {
                    splitter.push(&tail, &mut on_chunk);
                }
            }
        }

        done.store(true, Ordering::Release);
        let _ = watcher.join();
    });

    splitter.finish(&mut on_chunk);

    let status = child_arc
        .lock()
        .map_err(|_| format!("锁定 `{}` 进程句柄失败", inv.program))?
        .wait()
        .map_err(|e| format!("等待 `{}` 退出失败：{e}", inv.program))?;
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    if let Some(err) = read_err {
        return Err(err);
    }
    if !status.success() {
        let detail = stderr_text.trim();
        return Err(if detail.is_empty() {
            format!("`{}` 退出码异常：{:?}", inv.program, status.code())
        } else {
            format!("`{}` 执行失败：{detail}", inv.program)
        });
    }
    Ok(())
}

fn drain_valid_utf8(buf: &mut Vec<u8>) -> String {
    let mut out = String::new();
    while !buf.is_empty() {
        match std::str::from_utf8(buf) {
            Ok(s) => {
                out.push_str(s);
                buf.clear();
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(s) = std::str::from_utf8(&buf[..valid_up_to]) {
                        out.push_str(s);
                    }
                    buf.drain(..valid_up_to);
                } else if let Some(invalid_len) = err.error_len() {
                    buf.drain(..invalid_len);
                    out.push('\u{FFFD}');
                } else {
                    break;
                }
            }
        }
    }
    out
}

/// Streams a prepared HTTP LLM request via `curl -N` (SSE), emitting real-time thinking & content
/// chunks into `on_chunk`, falling back cleanly to non-streaming JSON responses and HTTP errors.
pub fn run_http_request_stream<F>(
    protocol: ApiProtocol,
    req: &HttpChatRequest,
    cancel: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(AiStreamChunk),
{
    const STATUS_SENTINEL: &str = "__WIREFIN_HTTP_STATUS__:";

    if let Some(ref env_var) = req.missing_api_key_env {
        return Err(format!(
            "缺少 API 密钥（环境变量 {env_var} 未设置），请在设置中填写 API 密钥"
        ));
    }

    let body_file = TempBodyFile::create(&req.body_json)?;
    let data_arg = body_file.curl_data_binary_arg();

    let mut curl_cfg = String::new();
    for (k, v) in &req.headers {
        curl_cfg.push_str(&format!(
            "header = {}\n",
            curl_config_quote(&format!("{k}: {v}"))
        ));
    }
    if let Some(ref proxy) = req.proxy_url
        && !proxy.trim().is_empty()
    {
        curl_cfg.push_str(&format!("proxy = {}\n", curl_config_quote(proxy.trim())));
    }
    let timeout_str = req.timeout_secs.clamp(5, 600).to_string();

    let mut cmd = Command::new("curl");
    suppress_windows_console(&mut cmd);
    let mut child = cmd
        .args([
            "-sS",
            "-N",
            "--max-time",
            &timeout_str,
            "-w",
            "\n__WIREFIN_HTTP_STATUS__:%{http_code}\n",
            "-X",
            "POST",
            "-K",
            "-",
            "--data-binary",
            &data_arg,
            &req.url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 curl 失败：{e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(curl_cfg.as_bytes())
            .map_err(|e| format!("写入请求配置失败：{e}"))?;
    }

    let stdout_opt = child.stdout.take();
    let stderr_handle = child.stderr.take().map(|mut err_pipe| {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err_pipe.read_to_string(&mut s);
            s
        })
    });

    let child_arc = Arc::new(Mutex::new(child));
    let done = Arc::new(AtomicBool::new(false));

    let mut splitter = ThinkTagSplitter::new();
    let mut http_status: Option<u16> = None;
    let mut saw_sse_data = false;
    let mut emitted_any = false;
    let mut sse_error: Option<String> = None;
    let mut non_sse_body = String::new();
    let mut sse_data_lines: Vec<String> = Vec::new();
    let mut read_err: Option<String> = None;

    let dispatch_sse_event = |data_lines: &mut Vec<String>,
                              emitted_any: &mut bool,
                              sse_error: &mut Option<String>,
                              splitter: &mut ThinkTagSplitter,
                              on_chunk: &mut F| {
        if data_lines.is_empty() {
            return;
        }
        let payload = data_lines.join("\n");
        data_lines.clear();
        let trimmed = payload.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return;
        }
        match parse_sse_data_line(protocol, trimmed, *emitted_any) {
            Ok(chunks) => {
                for chunk in chunks {
                    *emitted_any = true;
                    match chunk {
                        AiStreamChunk::Thinking(t) => {
                            if !t.is_empty() {
                                on_chunk(AiStreamChunk::Thinking(t));
                            }
                        }
                        AiStreamChunk::Content(c) => {
                            if !c.is_empty() {
                                splitter.push(&c, on_chunk);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                *sse_error = Some(err);
            }
        }
    };

    std::thread::scope(|scope| {
        let child_watch = Arc::clone(&child_arc);
        let done_watch = Arc::clone(&done);
        let watcher = scope.spawn(move || {
            while !done_watch.load(Ordering::Acquire) {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok(mut c) = child_watch.lock() {
                        let _ = c.kill();
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        if let Some(stdout) = stdout_opt {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok(mut c) = child_arc.lock() {
                        let _ = c.kill();
                    }
                    break;
                }
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        // Flush any trailing SSE event without a final blank line.
                        dispatch_sse_event(
                            &mut sse_data_lines,
                            &mut emitted_any,
                            &mut sse_error,
                            &mut splitter,
                            &mut on_chunk,
                        );
                        break;
                    }
                    Ok(_) => {
                        let trimmed_end = line.trim_end_matches(['\r', '\n']);
                        if let Some(code_str) = trimmed_end.strip_prefix(STATUS_SENTINEL) {
                            dispatch_sse_event(
                                &mut sse_data_lines,
                                &mut emitted_any,
                                &mut sse_error,
                                &mut splitter,
                                &mut on_chunk,
                            );
                            if let Ok(code) = code_str.trim().parse::<u16>()
                                && (100..=599).contains(&code)
                            {
                                http_status = Some(code);
                            }
                            continue;
                        }
                        if trimmed_end.is_empty() {
                            dispatch_sse_event(
                                &mut sse_data_lines,
                                &mut emitted_any,
                                &mut sse_error,
                                &mut splitter,
                                &mut on_chunk,
                            );
                            continue;
                        }
                        if let Some(rest) = trimmed_end.strip_prefix("data:") {
                            saw_sse_data = true;
                            let data_part = rest.strip_prefix(' ').unwrap_or(rest);
                            sse_data_lines.push(data_part.to_string());
                        } else if !trimmed_end.starts_with("event:")
                            && !trimmed_end.starts_with("id:")
                            && !trimmed_end.starts_with("retry:")
                            && !trimmed_end.starts_with(':')
                        {
                            non_sse_body.push_str(trimmed_end);
                            non_sse_body.push('\n');
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if let Ok(mut c) = child_arc.lock() {
                            let _ = c.kill();
                        }
                        read_err = Some(format!("读取流式响应失败：{e}"));
                        break;
                    }
                }
            }
        }

        done.store(true, Ordering::Release);
        let _ = watcher.join();
    });

    splitter.finish(&mut on_chunk);

    let status = child_arc
        .lock()
        .map_err(|_| "锁定 curl 进程句柄失败".to_string())?
        .wait()
        .map_err(|e| format!("等待 curl 响应失败：{e}"))?;
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    if let Some(err) = read_err {
        return Err(err);
    }
    if let Some(ref err) = sse_error {
        return Err(err.clone());
    }
    if !status.success() {
        return Err(format!("HTTP 请求失败：{}", stderr_text.trim()));
    }
    if let Some(code) = http_status
        && code >= 400
    {
        if !saw_sse_data && !non_sse_body.trim().is_empty() {
            parse_http_response_parts_with_status(protocol, http_status, &non_sse_body)?;
        }
        return Err(format_http_error(protocol, code, sse_error.as_deref()));
    }

    // Fallback: gateway returned an error JSON or ignored `stream: true` and returned a full JSON.
    if !saw_sse_data || (!emitted_any && !non_sse_body.trim().is_empty()) {
        let (thinking, content) =
            parse_http_response_parts_with_status(protocol, http_status, &non_sse_body)?;
        if let Some(t) = thinking
            && !t.is_empty()
        {
            on_chunk(AiStreamChunk::Thinking(t));
        }
        if !content.is_empty() {
            let mut fb_split = ThinkTagSplitter::new();
            fb_split.push(&content, &mut on_chunk);
            fb_split.finish(&mut on_chunk);
        }
        return Ok(());
    }

    if !emitted_any {
        return Err("服务端未返回有效内容".to_string());
    }

    Ok(())
}

/// Parses a single SSE `data:` JSON payload into zero or more incremental [`AiStreamChunk`]s.
pub(crate) fn parse_sse_data_line(
    protocol: ApiProtocol,
    data_json: &str,
    already_emitted: bool,
) -> Result<Vec<AiStreamChunk>, String> {
    let Ok(root) = parse_json(data_json) else {
        return Ok(Vec::new());
    };
    if let Some(err_msg) = extract_api_error(&root) {
        return Err(format!("API 返回错误：{err_msg}"));
    }
    let event_type = root.get("type").and_then(JsonVal::as_str).unwrap_or("");
    if event_type == "error" || event_type == "response.failed" {
        let msg = root
            .get("response")
            .and_then(extract_api_error)
            .or_else(|| {
                root.get("message")
                    .and_then(JsonVal::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "流式生成失败".to_string());
        return Err(format!("API 返回错误：{msg}"));
    }

    let mut out = Vec::new();
    match protocol {
        ApiProtocol::OpenAiChatCompletions => {
            if let Some(delta) = root
                .get("choices")
                .and_then(JsonVal::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("delta").or_else(|| c.get("message")))
            {
                if let Some(r) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(JsonVal::as_str)
                    && !r.is_empty()
                {
                    out.push(AiStreamChunk::Thinking(r.to_string()));
                }
                if let Some(c) = delta.get("content").and_then(JsonVal::as_str)
                    && !c.is_empty()
                {
                    out.push(AiStreamChunk::Content(c.to_string()));
                }
            }
        }
        ApiProtocol::OpenAiResponses => {
            if matches!(
                event_type,
                "response.reasoning_summary_text.delta"
                    | "response.reasoning_text.delta"
                    | "response.reasoning.delta"
            ) {
                if let Some(d) = root.get("delta").and_then(JsonVal::as_str)
                    && !d.is_empty()
                {
                    out.push(AiStreamChunk::Thinking(d.to_string()));
                }
            } else if event_type == "response.output_text.delta" {
                if let Some(d) = root.get("delta").and_then(JsonVal::as_str)
                    && !d.is_empty()
                {
                    out.push(AiStreamChunk::Content(d.to_string()));
                }
            } else if event_type == "response.completed" && !already_emitted {
                if let Some(resp) = root.get("response") {
                    if let Some(r) = extract_openai_responses_reasoning(resp) {
                        out.push(AiStreamChunk::Thinking(r));
                    }
                    if let Some(t) = extract_openai_responses_text(resp) {
                        out.push(AiStreamChunk::Content(t));
                    }
                }
            } else if let Some(delta) = root
                .get("choices")
                .and_then(JsonVal::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("delta"))
            {
                // Compatibility for gateways emitting Chat Completions SSE on `/responses`.
                if let Some(r) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(JsonVal::as_str)
                    && !r.is_empty()
                {
                    out.push(AiStreamChunk::Thinking(r.to_string()));
                }
                if let Some(c) = delta.get("content").and_then(JsonVal::as_str)
                    && !c.is_empty()
                {
                    out.push(AiStreamChunk::Content(c.to_string()));
                }
            }
        }
        ApiProtocol::AnthropicMessages => {
            if event_type == "content_block_delta"
                && let Some(delta) = root.get("delta")
            {
                let dtype = delta.get("type").and_then(JsonVal::as_str).unwrap_or("");
                if dtype == "thinking_delta"
                    && let Some(t) = delta.get("thinking").and_then(JsonVal::as_str)
                    && !t.is_empty()
                {
                    out.push(AiStreamChunk::Thinking(t.to_string()));
                } else if dtype == "text_delta"
                    && let Some(t) = delta.get("text").and_then(JsonVal::as_str)
                    && !t.is_empty()
                {
                    out.push(AiStreamChunk::Content(t.to_string()));
                }
            }
        }
        ApiProtocol::GeminiGenerateContent => {
            if let Some(parts) = root
                .get("candidates")
                .and_then(JsonVal::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(JsonVal::as_array)
            {
                for part in parts {
                    if let Some(t) = part.get("text").and_then(JsonVal::as_str)
                        && !t.is_empty()
                    {
                        if part.get("thought").and_then(JsonVal::as_bool) == Some(true) {
                            out.push(AiStreamChunk::Thinking(t.to_string()));
                        } else {
                            out.push(AiStreamChunk::Content(t.to_string()));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Stateful streaming splitter for inline `<think>...</think>` reasoning tags emitted by
/// open-weights models (DeepSeek-R1 distills, Qwen3, Ollama, vLLM).
pub(crate) struct ThinkTagSplitter {
    in_think: bool,
    pending: String,
}

impl ThinkTagSplitter {
    pub(crate) fn new() -> Self {
        Self {
            in_think: false,
            pending: String::new(),
        }
    }

    pub(crate) fn push<F: FnMut(AiStreamChunk)>(&mut self, text: &str, emit: &mut F) {
        self.pending.push_str(text);
        loop {
            let tag = if self.in_think { "</think>" } else { "<think>" };
            if let Some(idx) = self.pending.find(tag) {
                let before = self.pending[..idx].to_string();
                self.pending.drain(..idx + tag.len());
                if !before.is_empty() {
                    if self.in_think {
                        emit(AiStreamChunk::Thinking(before));
                    } else {
                        emit(AiStreamChunk::Content(before));
                    }
                }
                self.in_think = !self.in_think;
                continue;
            }
            // Keep up to `tag.len() - 1` trailing bytes that might form a split prefix of `tag`.
            let keep = trailing_tag_prefix_len(&self.pending, tag);
            let flush_len = self.pending.len().saturating_sub(keep);
            if flush_len > 0 {
                let chunk = self.pending[..flush_len].to_string();
                self.pending.drain(..flush_len);
                if self.in_think {
                    emit(AiStreamChunk::Thinking(chunk));
                } else {
                    emit(AiStreamChunk::Content(chunk));
                }
            }
            break;
        }
    }

    pub(crate) fn finish<F: FnMut(AiStreamChunk)>(&mut self, emit: &mut F) {
        if !self.pending.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            if self.in_think {
                emit(AiStreamChunk::Thinking(tail));
            } else {
                emit(AiStreamChunk::Content(tail));
            }
        }
    }
}

fn trailing_tag_prefix_len(s: &str, tag: &str) -> usize {
    let max_k = (tag.len() - 1).min(s.len());
    for k in (1..=max_k).rev() {
        if s.is_char_boundary(s.len() - k) && s.ends_with(&tag[..k]) {
            return k;
        }
    }
    0
}

fn parse_http_response_parts_with_status(
    protocol: ApiProtocol,
    status_code: Option<u16>,
    body_json: &str,
) -> Result<(Option<String>, String), String> {
    let content = parse_http_response_with_status(protocol, status_code, body_json)?;
    let thinking = parse_json(body_json.trim())
        .ok()
        .and_then(|root| match protocol {
            ApiProtocol::OpenAiChatCompletions => root
                .get("choices")
                .and_then(JsonVal::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("reasoning_content").or_else(|| m.get("reasoning")))
                .and_then(JsonVal::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ApiProtocol::OpenAiResponses => extract_openai_responses_reasoning(&root),
            ApiProtocol::AnthropicMessages => root
                .get("content")
                .and_then(JsonVal::as_array)
                .and_then(|blocks| {
                    let parts: Vec<&str> = blocks
                        .iter()
                        .filter(|b| b.get("type").and_then(JsonVal::as_str) == Some("thinking"))
                        .filter_map(|b| b.get("thinking").and_then(JsonVal::as_str))
                        .filter(|s| !s.trim().is_empty())
                        .collect();
                    (!parts.is_empty()).then(|| parts.join("\n"))
                }),
            ApiProtocol::GeminiGenerateContent => root
                .get("candidates")
                .and_then(JsonVal::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(JsonVal::as_array)
                .and_then(|parts| {
                    let thoughts: Vec<&str> = parts
                        .iter()
                        .filter(|p| p.get("thought").and_then(JsonVal::as_bool) == Some(true))
                        .filter_map(|p| p.get("text").and_then(JsonVal::as_str))
                        .filter(|s| !s.trim().is_empty())
                        .collect();
                    (!thoughts.is_empty()).then(|| thoughts.join("\n"))
                }),
        });
    Ok((thinking, content))
}

fn extract_openai_responses_reasoning(root: &JsonVal) -> Option<String> {
    let output = root.get("output")?.as_array()?;
    let mut parts: Vec<String> = Vec::new();
    for item in output {
        if item.get("type").and_then(JsonVal::as_str) != Some("reasoning") {
            continue;
        }
        for field in ["summary", "content"] {
            if let Some(arr) = item.get(field).and_then(JsonVal::as_array) {
                for entry in arr {
                    if let Some(t) = entry.get("text").and_then(JsonVal::as_str)
                        && !t.trim().is_empty()
                    {
                        parts.push(t.to_string());
                    }
                }
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// Executes a prepared HTTP LLM request via system `curl`, passing headers and optional proxy
/// over stdin (`-K -`) so secret API keys and proxy credentials never appear in process arguments.
pub fn run_http_request(protocol: ApiProtocol, req: &HttpChatRequest) -> Result<String, String> {
    if let Some(ref env_var) = req.missing_api_key_env {
        return Err(format!(
            "缺少 API 密钥（环境变量 {env_var} 未设置），请在设置中填写 API 密钥"
        ));
    }
    let body_file = TempBodyFile::create(&req.body_json)?;
    let data_arg = body_file.curl_data_binary_arg();

    let mut curl_cfg = String::new();
    for (k, v) in &req.headers {
        curl_cfg.push_str(&format!(
            "header = {}\n",
            curl_config_quote(&format!("{k}: {v}"))
        ));
    }
    if let Some(ref proxy) = req.proxy_url
        && !proxy.trim().is_empty()
    {
        curl_cfg.push_str(&format!("proxy = {}\n", curl_config_quote(proxy.trim())));
    }
    let timeout_str = req.timeout_secs.clamp(5, 600).to_string();
    let mut cmd = Command::new("curl");
    suppress_windows_console(&mut cmd);
    let mut child = cmd
        .args([
            "-sS",
            "--max-time",
            &timeout_str,
            "-w",
            "\n%{http_code}",
            "-X",
            "POST",
            "-K",
            "-",
            "--data-binary",
            &data_arg,
            &req.url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 curl 失败：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(curl_cfg.as_bytes())
            .map_err(|e| format!("写入请求配置失败：{e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待 curl 响应失败：{e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("HTTP 请求失败：{}", stderr.trim()));
    }
    let raw_out = String::from_utf8_lossy(&output.stdout);
    let (body, status_code) = split_curl_body_and_status(&raw_out);
    parse_http_response_with_status(protocol, status_code, body)
}

fn split_curl_body_and_status(raw: &str) -> (&str, Option<u16>) {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if let Some((body, code_str)) = trimmed.rsplit_once('\n')
        && let Ok(code) = code_str.trim().parse::<u16>()
        && (100..=599).contains(&code)
    {
        return (body, Some(code));
    }
    if let Ok(code) = trimmed.trim().parse::<u16>()
        && (100..=599).contains(&code)
    {
        return ("", Some(code));
    }
    (raw, None)
}

fn curl_config_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Extracts the assistant reply text from a JSON response body across all 4 supported protocols.
pub fn parse_http_response(protocol: ApiProtocol, body_json: &str) -> Result<String, String> {
    parse_http_response_with_status(protocol, None, body_json)
}

/// Parses an HTTP response body together with an optional HTTP status code using a real JSON AST.
///
/// Properly ignores `"error": null` fields (standard in OpenAI Responses API 200 OK payloads),
/// extracts structured text across Chat Completions / Responses / Anthropic / Gemini formats,
/// and surfaces actionable diagnostics when an endpoint returns an HTTP error.
pub fn parse_http_response_with_status(
    protocol: ApiProtocol,
    status_code: Option<u16>,
    body_json: &str,
) -> Result<String, String> {
    let trimmed = body_json.trim();
    let is_http_err = status_code.is_some_and(|c| c >= 400);

    if trimmed.is_empty() {
        if let Some(code) = status_code
            && code >= 400
        {
            return Err(format_http_error(protocol, code, None));
        }
        return Err("服务端返回空响应".to_string());
    }

    let root = match parse_json(trimmed) {
        Ok(v) => v,
        Err(_) => {
            if let Some(code) = status_code
                && code >= 400
            {
                return Err(format_http_error(
                    protocol,
                    code,
                    Some(&truncate_snippet(trimmed, 240)),
                ));
            }
            return Err(format!(
                "服务端未返回有效 JSON：{}",
                truncate_snippet(trimmed, 200)
            ));
        }
    };

    // 1. Check real non-null top-level `error` field (never misclassify `"error": null`).
    if let Some(err_msg) = extract_api_error(&root) {
        return Err(match status_code {
            Some(code) if code >= 400 => format_http_error(protocol, code, Some(&err_msg)),
            _ => format!("API 返回错误：{err_msg}"),
        });
    }

    // 2. Check OpenAI Responses explicit failed status.
    if root.get("status").and_then(JsonVal::as_str) == Some("failed") {
        let reason = root
            .get("incomplete_details")
            .and_then(|d| d.get("reason"))
            .and_then(JsonVal::as_str)
            .unwrap_or("status=failed");
        return Err(format!("API 返回错误：{reason}"));
    }

    // 3. Non-2xx HTTP status without a structured `error` field.
    if is_http_err {
        let code = status_code.unwrap_or(500);
        let detail = root
            .get("message")
            .or_else(|| root.get("detail"))
            .or_else(|| root.get("msg"))
            .and_then(JsonVal::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| truncate_snippet(trimmed, 240));
        return Err(format_http_error(protocol, code, Some(&detail)));
    }

    // 4. Protocol-specific structured reply extraction.
    let extracted = match protocol {
        ApiProtocol::OpenAiChatCompletions => extract_openai_chat_text(&root),
        ApiProtocol::OpenAiResponses => {
            extract_openai_responses_text(&root).or_else(|| extract_openai_chat_text(&root))
        }
        ApiProtocol::AnthropicMessages => extract_anthropic_text(&root),
        ApiProtocol::GeminiGenerateContent => extract_gemini_text(&root),
    };

    extracted
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "未能从响应 JSON 中提取回复文本：{}",
                truncate_snippet(trimmed, 200)
            )
        })
}

fn format_http_error(protocol: ApiProtocol, code: u16, detail: Option<&str>) -> String {
    let hint = if protocol == ApiProtocol::OpenAiResponses && matches!(code, 400 | 404 | 405 | 422)
    {
        "（提示：当前请求格式为 Responses，若该服务商仅支持 Chat Completions，请在服务商配置中切换请求格式）"
    } else {
        ""
    };
    match detail.map(str::trim).filter(|s| !s.is_empty()) {
        Some(msg) => format!("HTTP {code}：{msg}{hint}"),
        None => format!("HTTP {code} 请求失败{hint}"),
    }
}

fn extract_api_error(root: &JsonVal) -> Option<String> {
    let err = root.get("error")?;
    if err.is_null() || err.as_bool() == Some(false) {
        return None;
    }
    if let Some(s) = err.as_str() {
        let t = s.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if err.as_object().is_some() {
        let msg = err
            .get("message")
            .or_else(|| err.get("msg"))
            .or_else(|| err.get("detail"))
            .and_then(JsonVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let code_or_type = err
            .get("code")
            .or_else(|| err.get("type"))
            .and_then(JsonVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        return match (msg, code_or_type) {
            (Some(m), Some(c)) if !m.contains(c) => Some(format!("{m} ({c})")),
            (Some(m), _) => Some(m.to_string()),
            (None, Some(c)) => Some(c.to_string()),
            (None, None) => Some("未知 API 错误".to_string()),
        };
    }
    None
}

fn extract_openai_chat_text(root: &JsonVal) -> Option<String> {
    let choice = root.get("choices")?.as_array()?.first()?;
    let msg = choice.get("message").or_else(|| choice.get("delta"))?;

    if let Some(content) = msg.get("content") {
        if let Some(s) = content.as_str()
            && !s.trim().is_empty()
        {
            return Some(s.to_string());
        }
        if let Some(parts) = content.as_array() {
            let joined = join_text_parts(parts, &["text", "output_text"]);
            if !joined.is_empty() {
                return Some(joined);
            }
        }
    }
    // Fallback for reasoning models when final `content` is empty/null.
    if let Some(reasoning) = msg.get("reasoning_content").and_then(JsonVal::as_str)
        && !reasoning.trim().is_empty()
    {
        return Some(reasoning.to_string());
    }
    // Legacy completions shape (`choices[0].text`)
    choice
        .get("text")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn extract_openai_responses_text(root: &JsonVal) -> Option<String> {
    if let Some(top) = root.get("output_text").and_then(JsonVal::as_str)
        && !top.trim().is_empty()
    {
        return Some(top.to_string());
    }
    let output = root.get("output")?.as_array()?;
    let mut texts: Vec<String> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();

    for item in output {
        let item_type = item.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if item_type == "reasoning" {
            continue;
        }
        if let Some(content) = item.get("content") {
            if let Some(s) = content.as_str()
                && !s.trim().is_empty()
            {
                texts.push(s.to_string());
            } else if let Some(parts) = content.as_array() {
                for part in parts {
                    let ptype = part.get("type").and_then(JsonVal::as_str).unwrap_or("");
                    if matches!(ptype, "output_text" | "text" | "")
                        && let Some(t) = part.get("text").and_then(JsonVal::as_str)
                        && !t.trim().is_empty()
                    {
                        texts.push(t.to_string());
                    } else if ptype == "refusal"
                        && let Some(r) = part.get("refusal").and_then(JsonVal::as_str)
                        && !r.trim().is_empty()
                    {
                        refusals.push(r.to_string());
                    }
                }
            }
        } else if let Some(t) = item.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            texts.push(t.to_string());
        }
    }

    if !texts.is_empty() {
        return Some(texts.join("\n"));
    }
    if !refusals.is_empty() {
        return Some(refusals.join("\n"));
    }
    None
}

fn extract_anthropic_text(root: &JsonVal) -> Option<String> {
    let content = root.get("content")?.as_array()?;
    let mut texts: Vec<String> = Vec::new();
    let mut fallback: Vec<String> = Vec::new();
    for block in content {
        let btype = block.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if btype == "text"
            && let Some(t) = block.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            texts.push(t.to_string());
        } else if btype != "thinking"
            && let Some(t) = block.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            fallback.push(t.to_string());
        }
    }
    if !texts.is_empty() {
        Some(texts.join("\n"))
    } else if !fallback.is_empty() {
        Some(fallback.join("\n"))
    } else {
        None
    }
}

fn extract_gemini_text(root: &JsonVal) -> Option<String> {
    let parts = root
        .get("candidates")?
        .as_array()?
        .first()?
        .get("content")?
        .get("parts")?
        .as_array()?;
    let mut normal: Vec<String> = Vec::new();
    let mut all_text: Vec<String> = Vec::new();
    for part in parts {
        if let Some(t) = part.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            let is_thought = part.get("thought").and_then(JsonVal::as_bool) == Some(true);
            if !is_thought {
                normal.push(t.to_string());
            }
            all_text.push(t.to_string());
        }
    }
    if !normal.is_empty() {
        Some(normal.join("\n"))
    } else if !all_text.is_empty() {
        Some(all_text.join("\n"))
    } else {
        None
    }
}

fn join_text_parts(parts: &[JsonVal], allowed_types: &[&str]) -> String {
    let mut out = Vec::new();
    for part in parts {
        let ptype = part.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if (ptype.is_empty() || allowed_types.contains(&ptype))
            && let Some(t) = part.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            out.push(t);
        }
    }
    out.join("\n")
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let clean: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in clean.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EndpointSpec, ProviderPreset};

    #[test]
    fn builds_protocol_specific_requests() {
        let mut p =
            ProviderConfig::from_preset("oa", ProviderPreset::OpenAi, vec!["gpt-5".to_string()]);
        p.api_key_env = None;

        let chat = build_http_request(&p, "gpt-5", "sys", "hello \"wirefin\"");
        assert!(chat.missing_api_key_env.is_none());
        assert!(chat.url.ends_with("/v1/chat/completions"));
        assert!(chat.body_json.contains("\"messages\""));
        assert!(chat.body_json.contains("hello \\\"wirefin\\\""));

        p.set_protocol(ApiProtocol::OpenAiResponses);
        let resp = build_http_request(&p, "gpt-5", "sys", "ping");
        assert!(resp.url.ends_with("/v1/responses"));
        assert!(resp.body_json.contains("\"instructions\":\"sys\""));

        let mut ant = ProviderConfig::from_preset(
            "ant",
            ProviderPreset::Anthropic,
            vec!["claude-sonnet-4".to_string()],
        );
        ant.api_key_env = None;
        let msg = build_http_request(&ant, "claude-sonnet-4", "sys", "analyze");
        assert!(msg.headers.iter().any(|(k, _)| k == "anthropic-version"));
        assert!(msg.body_json.contains("\"max_tokens\":1024"));

        let mut gem = ProviderConfig::from_preset(
            "gem",
            ProviderPreset::GoogleGemini,
            vec!["gemini-2.5-pro".to_string()],
        );
        gem.api_key_env = None;
        let gem_req = build_http_request(&gem, "gemini-2.5-pro", "sys", "trace");
        assert!(
            gem_req
                .url
                .ends_with("/v1beta/models/gemini-2.5-pro:generateContent")
        );
        assert!(gem_req.body_json.contains("\"systemInstruction\""));
    }

    #[test]
    fn builds_cli_invocations_without_shell() {
        let claude = CliAgentConfig {
            id: "claude".to_string(),
            kind: CliAgentKind::ClaudeCode,
            display_name: "Claude Code".to_string(),
            executable: "claude".to_string(),
            extra_args: Vec::new(),
            selected_model: Some("default".to_string()),
            enabled: true,
        };
        let inv = build_cli_command(&claude, "explain RST");
        assert_eq!(inv.program, "claude");
        assert_eq!(inv.args, vec!["-p", "explain RST"]);

        let codex = CliAgentConfig {
            id: "codex".to_string(),
            kind: CliAgentKind::Codex,
            display_name: "Codex".to_string(),
            executable: "codex".to_string(),
            extra_args: Vec::new(),
            selected_model: Some("o4-mini".to_string()),
            enabled: true,
        };
        let cinv = build_cli_command(&codex, "compare flows");
        assert_eq!(
            cinv.args,
            vec!["exec", "--model", "o4-mini", "compare flows"]
        );

        let agy = CliAgentConfig {
            id: "agy-cli".to_string(),
            kind: CliAgentKind::Antigravity,
            display_name: "Antigravity CLI (agy)".to_string(),
            executable: "/Users/test/.local/bin/agy".to_string(),
            extra_args: Vec::new(),
            selected_model: None,
            enabled: true,
        };
        let ainv = build_cli_command(&agy, "analyze handshake");
        assert_eq!(
            ainv.args,
            vec!["--disable-slash-commands", "-p", "analyze handshake"]
        );
    }

    #[test]
    fn parses_responses_for_all_four_protocols() {
        let openai =
            r#"{"choices":[{"message":{"role":"assistant","content":"TCP RST\nCheck server"}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiChatCompletions, openai).expect("openai ok"),
            "TCP RST\nCheck server"
        );

        let responses = r#"{"output_text":"Keep-Alive reset"}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiResponses, responses).expect("responses ok"),
            "Keep-Alive reset"
        );

        // Real OpenAI/DeepSeek Responses wire format with `"error": null`, float temperature,
        // top-level `"text": {"format": ...}`, and `"type":"message","id":"<uuid>"`.
        let real_responses = r#"{
            "id": "resp_123",
            "object": "response",
            "status": "completed",
            "error": null,
            "temperature": 1.0,
            "text": {"format": {"type": "text"}},
            "output": [
                {"type": "reasoning", "id": "rs_1", "summary": []},
                {
                    "type": "message",
                    "id": "f59c6c98-8000-466d-9c67-8a2f3313af0d",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": "TLS handshake succeeded \uD83D\uDE80"}
                    ]
                }
            ]
        }"#;
        assert_eq!(
            parse_http_response_with_status(
                ApiProtocol::OpenAiResponses,
                Some(200),
                real_responses
            )
            .expect("real responses wire format ok"),
            "TLS handshake succeeded 🚀"
        );

        // Reply text mentioning `"error"` and `"message"` must not false-positive as API error.
        let reply_with_error_word = r#"{"choices":[{"message":{"role":"assistant","content":"Check \"error\" and \"message\" fields"}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiChatCompletions, reply_with_error_word)
                .expect("should not misclassify reply text"),
            "Check \"error\" and \"message\" fields"
        );

        // HTTP 404 on Responses gives a clear status + Chat Completions hint.
        let err_404 = parse_http_response_with_status(
            ApiProtocol::OpenAiResponses,
            Some(404),
            r#"{"error":{"message":"Not Found","type":"not_found"}}"#,
        )
        .unwrap_err();
        assert!(err_404.contains("HTTP 404"));
        assert!(err_404.contains("Chat Completions"));

        let anthropic = r#"{"content":[{"type":"text","text":"DNS timeout"}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::AnthropicMessages, anthropic).expect("anthropic ok"),
            "DNS timeout"
        );

        let gemini = r#"{"candidates":[{"content":{"parts":[{"text":"TLS alert 40"}]}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::GeminiGenerateContent, gemini).expect("gemini ok"),
            "TLS alert 40"
        );

        let api_err = r#"{"error":{"message":"invalid api key"}}"#;
        let err = parse_http_response(ApiProtocol::OpenAiChatCompletions, api_err).unwrap_err();
        assert!(err.contains("invalid api key"));
    }

    #[test]
    fn resolves_base_urls_direct_key_proxy_and_extra_headers() {
        let mut p = ProviderConfig::from_preset(
            "ds",
            ProviderPreset::DeepSeek,
            vec!["deepseek-chat".to_string()],
        );
        p.endpoint = EndpointSpec::parse_endpoint("https://api.deepseek.com/v1").unwrap();
        p.protocol = ApiProtocol::OpenAiResponses;
        p.api_key = Some("sk-direct-secret".to_string());
        p.models_url = Some("https://proxy.corp.local/v1/models".to_string());
        p.proxy_url = Some("socks5://user:pass@127.0.0.1:1080".to_string());
        p.extra_headers = vec![("X-Title".to_string(), "Wirefin".to_string())];
        p.timeout_secs = Some(120);

        assert_eq!(p.display_base_url(), "https://api.deepseek.com/v1");
        assert_eq!(
            p.resolved_models_url(),
            "https://proxy.corp.local/v1/models"
        );

        let req = build_http_request(&p, "deepseek-chat", "sys", "hi");
        assert_eq!(req.url, "https://api.deepseek.com/v1/responses");
        assert!(req.missing_api_key_env.is_none());
        assert_eq!(
            req.proxy_url.as_deref(),
            Some("socks5://user:pass@127.0.0.1:1080")
        );
        assert_eq!(req.timeout_secs, 120);
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer sk-direct-secret")
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "X-Title" && v == "Wirefin")
        );

        let sreq = build_http_stream_request(&p, "deepseek-chat", "sys", "hi");
        assert!(sreq.body_json.contains("\"stream\":true"));
        assert!(
            sreq.headers
                .iter()
                .any(|(k, v)| k == "Accept" && v == "text/event-stream")
        );
    }

    #[test]
    fn parses_sse_streaming_chunks_and_think_tags() {
        // 1. OpenAI Chat Completions with DeepSeek reasoning_content + content
        let r_chunks = parse_sse_data_line(
            ApiProtocol::OpenAiChatCompletions,
            r#"{"choices":[{"delta":{"reasoning_content":"先看三次握手"}}]}"#,
            false,
        )
        .unwrap();
        assert_eq!(
            r_chunks,
            vec![AiStreamChunk::Thinking("先看三次握手".to_string())]
        );

        let c_chunks = parse_sse_data_line(
            ApiProtocol::OpenAiChatCompletions,
            r#"{"choices":[{"delta":{"content":"结论：服务端发送了 RST"}}]}"#,
            true,
        )
        .unwrap();
        assert_eq!(
            c_chunks,
            vec![AiStreamChunk::Content("结论：服务端发送了 RST".to_string())]
        );

        // 2. OpenAI Responses reasoning + output_text deltas
        assert_eq!(
            parse_sse_data_line(
                ApiProtocol::OpenAiResponses,
                r#"{"type":"response.reasoning_summary_text.delta","delta":"检查 RTT"}"#,
                false,
            )
            .unwrap(),
            vec![AiStreamChunk::Thinking("检查 RTT".to_string())]
        );
        assert_eq!(
            parse_sse_data_line(
                ApiProtocol::OpenAiResponses,
                r#"{"type":"response.output_text.delta","delta":"平均延迟 12ms"}"#,
                true,
            )
            .unwrap(),
            vec![AiStreamChunk::Content("平均延迟 12ms".to_string())]
        );

        // 3. Anthropic thinking_delta + text_delta
        assert_eq!(
            parse_sse_data_line(
                ApiProtocol::AnthropicMessages,
                r#"{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Step 1"}}"#,
                false,
            )
            .unwrap(),
            vec![AiStreamChunk::Thinking("Step 1".to_string())]
        );
        assert_eq!(
            parse_sse_data_line(
                ApiProtocol::AnthropicMessages,
                r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"Answer"}}"#,
                true,
            )
            .unwrap(),
            vec![AiStreamChunk::Content("Answer".to_string())]
        );

        // 4. Gemini thought + normal part
        assert_eq!(
            parse_sse_data_line(
                ApiProtocol::GeminiGenerateContent,
                r#"{"candidates":[{"content":{"parts":[{"text":"Thinking","thought":true},{"text":"Final"}]}}]}"#,
                false,
            )
            .unwrap(),
            vec![
                AiStreamChunk::Thinking("Thinking".to_string()),
                AiStreamChunk::Content("Final".to_string()),
            ]
        );

        // 5. ThinkTagSplitter across awkward split boundaries
        let mut splitter = ThinkTagSplitter::new();
        let mut collected = Vec::new();
        for piece in ["<th", "ink>分析中", "...</th", "ink>最终", "结论"] {
            splitter.push(piece, &mut |c| collected.push(c));
        }
        splitter.finish(&mut |c| collected.push(c));
        let thinking: String = collected
            .iter()
            .filter_map(|c| match c {
                AiStreamChunk::Thinking(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        let content: String = collected
            .iter()
            .filter_map(|c| match c {
                AiStreamChunk::Content(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(thinking, "分析中...");
        assert_eq!(content, "最终结论");
    }

    #[test]
    fn builds_multi_turn_stream_requests_across_all_protocols() {
        let turns = vec![
            ChatTurn {
                role: "user".to_string(),
                content: "First question".to_string(),
            },
            ChatTurn {
                role: "user".to_string(),
                content: "Follow-up detail".to_string(),
            },
            ChatTurn {
                role: "assistant".to_string(),
                content: "Tool call".to_string(),
            },
            ChatTurn {
                role: "user".to_string(),
                content: "Tool result".to_string(),
            },
        ];

        // 1. OpenAI Chat Completions preserves all turns + system message.
        let mut p =
            ProviderConfig::from_preset("oa", ProviderPreset::OpenAi, vec!["gpt-5".to_string()]);
        p.api_key_env = None;
        let chat = build_http_stream_request_with_turns(&p, "gpt-5", "sys", &turns);
        assert_eq!(
            chat.body_json,
            r#"{"model":"gpt-5","stream":true,"messages":[{"role":"system","content":"sys"},{"role":"user","content":"First question"},{"role":"user","content":"Follow-up detail"},{"role":"assistant","content":"Tool call"},{"role":"user","content":"Tool result"}]}"#
        );

        // 2. OpenAI Responses uses string input for single user turn and array for multi-turn.
        p.set_protocol(ApiProtocol::OpenAiResponses);
        let resp_single = build_http_stream_request_with_turns(&p, "gpt-5", "sys", &turns[..1]);
        assert_eq!(
            resp_single.body_json,
            r#"{"model":"gpt-5","stream":true,"instructions":"sys","input":"First question"}"#
        );
        let resp_multi = build_http_stream_request_with_turns(&p, "gpt-5", "sys", &turns);
        assert_eq!(
            resp_multi.body_json,
            r#"{"model":"gpt-5","stream":true,"instructions":"sys","input":[{"role":"user","content":"First question"},{"role":"user","content":"Follow-up detail"},{"role":"assistant","content":"Tool call"},{"role":"user","content":"Tool result"}]}"#
        );

        // 3. Anthropic Messages merges consecutive same-role turns with \n\n.
        let mut ant = ProviderConfig::from_preset(
            "ant",
            ProviderPreset::Anthropic,
            vec!["claude-sonnet-4".to_string()],
        );
        ant.api_key_env = None;
        let ant_req = build_http_stream_request_with_turns(&ant, "claude-sonnet-4", "sys", &turns);
        assert_eq!(
            ant_req.body_json,
            r#"{"model":"claude-sonnet-4","max_tokens":4096,"stream":true,"system":"sys","messages":[{"role":"user","content":"First question\n\nFollow-up detail"},{"role":"assistant","content":"Tool call"},{"role":"user","content":"Tool result"}]}"#
        );

        // 4. Gemini GenerateContent maps assistant -> model and merges consecutive same-role turns.
        let mut gem = ProviderConfig::from_preset(
            "gem",
            ProviderPreset::GoogleGemini,
            vec!["gemini-2.5-pro".to_string()],
        );
        gem.api_key_env = None;
        let gem_req = build_http_stream_request_with_turns(&gem, "gemini-2.5-pro", "sys", &turns);
        assert_eq!(
            gem_req.body_json,
            r#"{"systemInstruction":{"parts":[{"text":"sys"}]},"contents":[{"role":"user","parts":[{"text":"First question\n\nFollow-up detail"}]},{"role":"model","parts":[{"text":"Tool call"}]},{"role":"user","parts":[{"text":"Tool result"}]}]}"#
        );
    }

    #[test]
    fn temp_body_file_writes_private_file_and_cleans_up_on_drop() {
        let payload = r#"{"hello":"wirefin","secret":"not-on-argv"}"#;
        let path = {
            let guard = TempBodyFile::create(payload).expect("create temp body file");
            let p = guard.path().to_path_buf();
            assert_eq!(guard.curl_data_binary_arg(), format!("@{}", p.display()));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), payload);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            p
        };
        assert!(!path.exists());
    }

    #[test]
    fn windows_cmd_multiline_prompt_uses_stdin() {
        let claude = CliAgentConfig {
            id: "claude".to_string(),
            kind: CliAgentKind::ClaudeCode,
            display_name: "Claude Code".to_string(),
            executable: r"C:\Users\alice\AppData\Roaming\npm\claude.cmd".to_string(),
            extra_args: Vec::new(),
            selected_model: None,
            enabled: true,
        };
        let (inv, stdin_prompt) = build_cli_command_for_platform(&claude, "line1\nline2", true);
        assert_eq!(inv.args, vec!["-p"]);
        assert_eq!(stdin_prompt.as_deref(), Some("line1\nline2"));

        let (inv_unix, stdin_unix) = build_cli_command_for_platform(&claude, "line1\nline2", false);
        assert_eq!(inv_unix.args, vec!["-p", "line1\nline2"]);
        assert!(stdin_unix.is_none());

        let codex = CliAgentConfig {
            id: "codex".to_string(),
            kind: CliAgentKind::Codex,
            display_name: "Codex".to_string(),
            executable: r"C:\npm\codex.cmd".to_string(),
            extra_args: Vec::new(),
            selected_model: None,
            enabled: true,
        };
        let (cinv, cstdin) = build_cli_command_for_platform(&codex, "line1\nline2", true);
        assert_eq!(cinv.args, vec!["exec", "-"]);
        assert_eq!(cstdin.as_deref(), Some("line1\nline2"));
    }

    #[test]
    fn drain_valid_utf8_drains_all_complete_sequences_and_replaces_bad_bytes() {
        let mut buf = Vec::new();
        buf.extend_from_slice("你好".as_bytes());
        buf.push(0xFF); // invalid byte
        buf.extend_from_slice("世界".as_bytes());
        buf.push(0xE4); // incomplete 3-byte UTF-8 prefix
        let out = drain_valid_utf8(&mut buf);
        assert_eq!(out, "你好\u{FFFD}世界");
        assert_eq!(buf, vec![0xE4]);
    }
}
