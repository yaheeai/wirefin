use std::fs;
use std::io;
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::thread;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use wirefin_analyzer::{
    analyze_packets, build_demo_packets, format_flow_report, read_capture_with_secrets,
    write_pcapng,
};
use wirefin_capture::check_capture_permission;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use wirefin_capture::{CaptureConfig, CaptureStatus, PacketSource};
use wirefin_core::Severity;
use wirefin_mcp::{
    DEFAULT_HTTP_PORT, HttpMcpConfig, McpClientKind, McpInstallOptions, McpServer,
    McpTransportMode, detect_mcp_clients, install_mcp_for_client, load_mcp_settings,
    render_claude_cli_commands, render_mcp_json_snippet, resolve_wirefin_cli_path,
    run_http_blocking, uninstall_mcp_for_client, validate_loopback_host,
};

/// Wirefin — 会话链优先的网络抓包、全协议深度拆包与 AI/MCP 排障命令行工具。
#[derive(Debug, Parser)]
#[command(name = "wirefin", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 读取并分析 .pcap / .pcapng 文件，输出分层会话时序、协议分布或结构化 JSON。
    Inspect {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 以结构化 JSON 格式输出（便于脚本/jq/AI 消费）
        #[arg(long)]
        json: bool,
        /// 仅筛选指定协议（http/https/grpc/ws/sip/sdp/rtp/redis/mysql/pg/kafka/oracle/dns）
        #[arg(long)]
        protocol: Option<String>,
        /// 仅显示存在异常/断口的会话
        #[arg(long)]
        errors: bool,
        /// 排序方式：time | duration | packets | errors
        #[arg(long, default_value = "time")]
        sort: String,
        /// 最多输出的会话数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 禁用敏感字段自动脱敏（仅限本地排障）
        #[arg(long)]
        no_redact: bool,
    },
    /// 提取并展示拆包后的协议事务（HTTP/1.1、HTTP/2、gRPC、WebSocket、SIP/SDP、Redis、MySQL、PostgreSQL、Kafka、Oracle）。
    Txs {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 指定单条会话 ID（省略则遍历全部匹配会话）
        #[arg(long)]
        flow: Option<u64>,
        /// 按协议筛选（http/grpc/ws/sip/sdp/rtp/redis/mysql/pg/kafka/oracle）
        #[arg(long)]
        protocol: Option<String>,
        /// 仅显示异常/报错事务
        #[arg(long)]
        errors: bool,
        /// 按关键词搜索路径/SQL/Key/Topic/错误/载荷
        #[arg(long)]
        search: Option<String>,
        /// 以结构化 JSON 输出完整事务详情
        #[arg(long)]
        json: bool,
        /// 省略请求/响应正文载荷，仅输出摘要
        #[arg(long)]
        no_payloads: bool,
        /// 最多输出的事务条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 禁用敏感字段自动脱敏
        #[arg(long)]
        no_redact: bool,
    },
    /// 全抓包深度检索 URL、SQL、Redis Key、Kafka Topic、Oracle 报错及 JSON/Protobuf 载荷。
    Search {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 搜索关键词（不区分大小写）
        query: String,
        /// 限定协议类型
        #[arg(long)]
        protocol: Option<String>,
        /// 仅搜索异常事务
        #[arg(long)]
        errors: bool,
        /// 最多返回命中条数
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// 输出结构化 JSON
        #[arg(long)]
        json: bool,
        /// 禁用敏感字段自动脱敏
        #[arg(long)]
        no_redact: bool,
    },
    /// 输出全抓包专家级异常诊断报告（网络断口/重传/高延迟 + 各 L7 协议报错）。
    Expert {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 严重度筛选：all | error | warn
        #[arg(long, default_value = "all")]
        severity: String,
        /// 限定协议类型
        #[arg(long)]
        protocol: Option<String>,
        /// 最多返回告警条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 输出结构化 JSON
        #[arg(long)]
        json: bool,
        /// 禁用敏感字段自动脱敏
        #[arg(long)]
        no_redact: bool,
    },
    /// 追踪单条会话的重组流（支持 text / json / hex）。
    Follow {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 目标会话 ID（如 1）
        flow_id: u64,
        /// 输出格式：text | json | hex
        #[arg(long, default_value = "json")]
        format: String,
        /// 最大输出字符数
        #[arg(long, default_value_t = 24000)]
        max_chars: usize,
        /// 禁用敏感字段自动脱敏
        #[arg(long)]
        no_redact: bool,
    },
    /// 生成覆盖 DNS/HTTP Keep-Alive/RST/TLS Alert/超时的确定性测试样本。
    GenFixture {
        /// 输出 .pcapng 文件路径
        #[arg(default_value = "fixtures/demo.pcapng")]
        output: PathBuf,
    },
    /// 列出本机可用于实时抓包的网络接口（直连 libpcap）。
    Interfaces,
    /// 使用 Wirefin 核心（原生 libpcap）自主抓包并输出会话链分析报告。
    Capture {
        /// 抓包网卡名（如 en0、lo0）
        #[arg(long, default_value = "en0")]
        iface: String,
        /// 抓包持续秒数
        #[arg(long, default_value_t = 5)]
        duration: u64,
        /// 可选 BPF 过滤表达式
        #[arg(long, default_value = "not port 5353")]
        filter: String,
        /// 可选：将抓到的原始帧保存为 .pcapng
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// 启动 headless MCP Server（支持免启动 stdio 与仅回环 HTTP 双模式，暴露 16 个深度取证与无头抓包工具），或安装/管理本机客户端配置。
    Mcp {
        /// 可选管理子命令：install | uninstall | status | config
        #[command(subcommand)]
        action: Option<McpAction>,
        /// 使用标准输入输出运行 MCP 协议（默认模式，零端口按需拉起）
        #[arg(long)]
        stdio: bool,
        /// 使用仅限本地回环的 Streamable HTTP 运行 MCP（如 127.0.0.1:17890）
        #[arg(long, value_name = "LOOPBACK_ADDR")]
        http: Option<String>,
        /// HTTP 模式可选 Bearer Token（校验 Authorization: Bearer <token>）
        #[arg(long)]
        token: Option<String>,
        /// 可选：启动时预加载的 .pcap / .pcapng 文件
        #[arg(long)]
        file: Option<PathBuf>,
        /// 禁用敏感字段自动脱敏（仅限本地排障）
        #[arg(long)]
        no_redact: bool,
    },
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// 一键将 Wirefin MCP 写入本机已安装的 AI 客户端配置（非破坏性合并并自动备份）。
    Install {
        /// 注册模式：stdio（免启动，默认）| http（本地回环实时）| both（双模式共存）
        #[arg(long, default_value = "stdio")]
        mode: String,
        /// 目标客户端：all（全部已检测到）| dsh | claude-code | cursor | codex | gemini | antigravity | claude-desktop
        #[arg(long, default_value = "all")]
        client: String,
        /// 本地回环 HTTP MCP 端口（仅绑定 127.0.0.1）
        #[arg(long, default_value_t = DEFAULT_HTTP_PORT)]
        port: u16,
        /// HTTP 模式可选 Bearer Token
        #[arg(long)]
        token: Option<String>,
        /// 显式指定 wirefin 可执行文件路径（默认自动解析）
        #[arg(long)]
        binary: Option<String>,
    },
    /// 从本机 AI 客户端配置中移除 Wirefin MCP 注册项（保留其他配置）。
    Uninstall {
        /// 移除模式：stdio | http | both（默认）
        #[arg(long, default_value = "both")]
        mode: String,
        /// 目标客户端：all | dsh | claude-code | cursor | codex | gemini | antigravity | claude-desktop
        #[arg(long, default_value = "all")]
        client: String,
    },
    /// 检查本机已检测到的 AI 客户端、MCP 注册状态、二进制路径及无头抓包权限。
    Status,
    /// 打印可直接粘贴进客户端的标准 mcpServers JSON 与 Claude CLI 命令。
    Config {
        /// 模式：stdio | http | both
        #[arg(long, default_value = "stdio")]
        mode: String,
        /// 本地回环 HTTP MCP 端口
        #[arg(long, default_value_t = DEFAULT_HTTP_PORT)]
        port: u16,
        /// HTTP 模式可选 Bearer Token
        #[arg(long)]
        token: Option<String>,
        /// 显式指定 wirefin 可执行文件路径
        #[arg(long)]
        binary: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Inspect {
            path,
            json,
            protocol,
            errors,
            sort,
            limit,
            no_redact,
        } => run_inspect(
            &path,
            json,
            protocol.as_deref(),
            errors,
            &sort,
            limit,
            no_redact,
        ),
        Commands::Txs {
            path,
            flow,
            protocol,
            errors,
            search,
            json,
            no_payloads,
            limit,
            no_redact,
        } => run_txs(
            &path,
            flow,
            protocol.as_deref(),
            errors,
            search.as_deref(),
            json,
            !no_payloads,
            limit,
            no_redact,
        ),
        Commands::Search {
            path,
            query,
            protocol,
            errors,
            limit,
            json,
            no_redact,
        } => run_search(
            &path,
            &query,
            protocol.as_deref(),
            errors,
            limit,
            json,
            no_redact,
        ),
        Commands::Expert {
            path,
            severity,
            protocol,
            limit,
            json,
            no_redact,
        } => run_expert(
            &path,
            &severity,
            protocol.as_deref(),
            limit,
            json,
            no_redact,
        ),
        Commands::Follow {
            path,
            flow_id,
            format,
            max_chars,
            no_redact,
        } => run_follow(&path, flow_id, &format, max_chars, no_redact),
        Commands::GenFixture { output } => run_gen_fixture(&output),
        Commands::Interfaces => run_interfaces(),
        Commands::Capture {
            iface,
            duration,
            filter,
            out,
        } => run_capture(&iface, duration, &filter, out.as_ref()),
        Commands::Mcp {
            action,
            stdio,
            http,
            token,
            file,
            no_redact,
        } => match action {
            Some(act) => run_mcp_action(act),
            None => run_mcp(stdio, http.as_deref(), token, file.as_ref(), no_redact),
        },
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn load_server(path: &PathBuf, no_redact: bool) -> Result<McpServer, Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    let cap = read_capture_with_secrets(&bytes)?;
    let mut server = McpServer::new();
    server.redactor.enabled = !no_redact;
    server.load_packets(path.display().to_string(), &cap.packets);
    Ok(server)
}

fn run_inspect(
    path: &PathBuf,
    as_json: bool,
    protocol: Option<&str>,
    errors_only: bool,
    sort: &str,
    limit: usize,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;
    if as_json {
        let summary_str = server.call_tool_direct("get_capture_summary", "{}")?;
        let summary_val: Value = serde_json::from_str(&summary_str).unwrap_or(Value::Null);
        let mut args = json!({
            "only_errors": errors_only,
            "sort_by": sort,
            "limit": limit,
        });
        if let Some(p) = protocol {
            args["protocol"] = Value::String(p.to_string());
        }
        let flows_text = server.call_tool_direct("list_flows", &args.to_string())?;
        let payload = json!({
            "summary": summary_val,
            "flows_preview": flows_text.lines().collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    if protocol.is_none() && !errors_only && sort == "time" {
        let limited = &server.flows[..server.flows.len().min(limit)];
        let report = format_flow_report(limited);
        print!("{}", server.redactor.redact_text(&report));
        return Ok(());
    }

    let mut args = json!({
        "only_errors": errors_only,
        "sort_by": sort,
        "limit": limit,
    });
    if let Some(p) = protocol {
        args["protocol"] = Value::String(p.to_string());
    }
    let out = server.call_tool_direct("list_flows", &args.to_string())?;
    print!("{out}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_txs(
    path: &PathBuf,
    flow_id: Option<u64>,
    protocol: Option<&str>,
    errors_only: bool,
    search: Option<&str>,
    as_json: bool,
    include_payloads: bool,
    limit: usize,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;

    if let Some(fid) = flow_id {
        let mut args = json!({
            "flow_id": fid,
            "only_errors": errors_only,
            "include_payloads": include_payloads,
            "limit": limit,
        });
        if let Some(q) = search {
            args["query"] = Value::String(q.to_string());
        }
        let out = server.call_tool_direct("get_flow_transactions", &args.to_string())?;
        if as_json {
            println!("{out}");
        } else {
            print_tx_json_table(&out);
        }
        return Ok(());
    }

    let target_ids: Vec<u64> = server
        .flows
        .iter()
        .filter(|f| {
            if let Some(p) = protocol {
                let pl = p.to_ascii_lowercase();
                let fl = f.app_proto.label().to_ascii_lowercase();
                let matched = fl == pl
                    || (pl == "postgres" && fl == "pg")
                    || (pl == "websocket" && fl == "ws")
                    || (pl == "tns" && fl == "oracle");
                if !matched {
                    return false;
                }
            }
            if errors_only && f.severity != Severity::Error {
                // Still inspect flows with L7 errors (e.g. HTTP 500 or MySQL ERR)
                // by letting get_flow_transactions filter on transaction severity.
            }
            true
        })
        .map(|f| f.id.0)
        .collect();

    let mut collected: Vec<Value> = Vec::new();
    for fid in target_ids {
        if collected.len() >= limit {
            break;
        }
        let remaining = limit.saturating_sub(collected.len());
        let mut args = json!({
            "flow_id": fid,
            "only_errors": errors_only,
            "include_payloads": include_payloads,
            "limit": remaining,
        });
        if let Some(q) = search {
            args["query"] = Value::String(q.to_string());
        }
        if let Ok(out) = server.call_tool_direct("get_flow_transactions", &args.to_string())
            && let Ok(val) = serde_json::from_str::<Value>(&out)
            && let Some(arr) = val.get("transactions").and_then(Value::as_array)
        {
            for item in arr {
                let mut obj = item.clone();
                if let Some(map) = obj.as_object_mut() {
                    map.insert("flow_id".to_string(), json!(fid));
                }
                collected.push(obj);
                if collected.len() >= limit {
                    break;
                }
            }
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&collected)?);
    } else if collected.is_empty() {
        println!("No decoded L7 transactions matched.");
    } else {
        for item in &collected {
            let fid = item.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("-");
            let tag = item.get("tag").and_then(Value::as_str).unwrap_or("-");
            let op = item.get("operation").and_then(Value::as_str).unwrap_or("-");
            let target = item.get("target").and_then(Value::as_str).unwrap_or("-");
            let status = item.get("status").and_then(Value::as_str).unwrap_or("-");
            let dur = item
                .get("duration_ms")
                .and_then(Value::as_f64)
                .map(|d| format!("{d:.1}ms"))
                .unwrap_or_else(|| "—".to_string());
            println!("#{fid:<4} [{proto:<10}] {tag:<6} {op:<8} {status:<12} {dur:>8}  {target}");
        }
    }
    Ok(())
}

fn print_tx_json_table(raw_json: &str) {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        println!("{raw_json}");
        return;
    };
    let proto = val.get("protocol").and_then(Value::as_str).unwrap_or("-");
    let fid = val.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
    let Some(arr) = val.get("transactions").and_then(Value::as_array) else {
        println!("Flow #{fid} [{proto}]: 0 transactions.");
        return;
    };
    println!("Flow #{fid} [{proto}] — {} transaction(s):", arr.len());
    for item in arr {
        let tag = item.get("tag").and_then(Value::as_str).unwrap_or("-");
        let op = item.get("operation").and_then(Value::as_str).unwrap_or("-");
        let target = item.get("target").and_then(Value::as_str).unwrap_or("-");
        let status = item.get("status").and_then(Value::as_str).unwrap_or("-");
        let dur = item
            .get("duration_ms")
            .and_then(Value::as_f64)
            .map(|d| format!("{d:.1}ms"))
            .unwrap_or_else(|| "—".to_string());
        println!("  {tag:<6} {op:<8} {status:<12} {dur:>8}  {target}");
        if let Some(err) = item.get("error").and_then(Value::as_str) {
            println!("         ERROR: {err}");
        }
    }
}

fn run_search(
    path: &PathBuf,
    query: &str,
    protocol: Option<&str>,
    errors_only: bool,
    limit: usize,
    as_json: bool,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;
    let mut args = json!({
        "query": query,
        "only_errors": errors_only,
        "limit": limit,
    });
    if let Some(p) = protocol {
        args["protocol"] = Value::String(p.to_string());
    }
    let out = server.call_tool_direct("search_payloads", &args.to_string())?;
    if as_json {
        println!("{out}");
    } else if let Ok(val) = serde_json::from_str::<Value>(&out)
        && let Some(matches) = val
            .as_array()
            .or_else(|| val.get("matches").and_then(Value::as_array))
    {
        if matches.is_empty() {
            println!("No payload matches for '{query}'.");
        } else {
            println!("Found {} match(es) for '{query}':", matches.len());
            for m in matches {
                let fid = m.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
                let proto = m.get("protocol").and_then(Value::as_str).unwrap_or("-");
                let op = m.get("operation").and_then(Value::as_str).unwrap_or("-");
                let status = m.get("status").and_then(Value::as_str).unwrap_or("-");
                let target = m.get("target").and_then(Value::as_str).unwrap_or("-");
                let snippet = m.get("match_snippet").and_then(Value::as_str).unwrap_or("");
                println!("  Flow #{fid:<4} [{proto}] {op} {target} ({status})");
                if !snippet.is_empty() {
                    println!("    {snippet}");
                }
            }
        }
    } else {
        println!("{out}");
    }
    Ok(())
}

fn run_expert(
    path: &PathBuf,
    severity: &str,
    protocol: Option<&str>,
    limit: usize,
    as_json: bool,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;
    let mut args = json!({
        "severity": severity,
        "limit": limit,
    });
    if let Some(p) = protocol {
        args["protocol"] = Value::String(p.to_string());
    }
    let out = server.call_tool_direct("get_expert_findings", &args.to_string())?;
    if as_json {
        println!("{out}");
    } else if let Ok(val) = serde_json::from_str::<Value>(&out)
        && let Some(arr) = val.get("findings").and_then(Value::as_array)
    {
        if arr.is_empty() {
            println!("No expert anomalies found.");
        } else {
            println!("Expert Findings ({}):", arr.len());
            for f in arr {
                let sev = f.get("severity").and_then(Value::as_str).unwrap_or("info");
                let fid = f.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
                let cat = f.get("category").and_then(Value::as_str).unwrap_or("-");
                let msg = f.get("summary").and_then(Value::as_str).unwrap_or("-");
                println!("  [{sev:<5}] Flow #{fid:<4} {cat}: {msg}");
            }
        }
    } else {
        println!("{out}");
    }
    Ok(())
}

fn run_follow(
    path: &PathBuf,
    flow_id: u64,
    format: &str,
    max_chars: usize,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;
    let args = json!({
        "flow_id": flow_id,
        "format": format,
        "max_chars": max_chars,
    });
    let out = server.call_tool_direct("follow_stream", &args.to_string())?;
    println!("{out}");
    Ok(())
}

fn run_gen_fixture(output: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let bytes = write_pcapng(&build_demo_packets());
    fs::write(output, bytes)?;
    println!("Wrote deterministic fixture to {}", output.display());
    Ok(())
}

fn run_interfaces() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    let ifaces = wirefin_capture::list_live_interfaces()?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let ifaces = wirefin_capture::default_interfaces();

    for iface in ifaces {
        let kind = if iface.is_loopback { "loopback" } else { "net" };
        let status = if iface.is_up && iface.is_running {
            "UP"
        } else {
            "DOWN"
        };
        if let Some(ip) = iface.primary_address() {
            println!(
                "{:<12} [{:<8}] {:<4} {:<16} {}",
                iface.name, kind, status, ip, iface.label
            );
        } else {
            println!(
                "{:<12} [{:<8}] {:<4} {:<16} {}",
                iface.name, kind, status, "-", iface.label
            );
        }
    }
    Ok(())
}

fn run_capture(
    iface: &str,
    duration_secs: u64,
    filter: &str,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (iface, duration_secs, filter, out);
        return Err("native live capture is not supported on this platform".into());
    }
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let cfg = CaptureConfig {
            iface: iface.to_string(),
            bpf_filter: filter.to_string(),
            snaplen: 65_535,
            promisc: false,
        };
        let mut source = wirefin_capture::LibpcapSource::new(cfg);
        source.start()?;
        eprintln!(
            "Capturing on {} (DLT={}) for {}s with filter '{}'...",
            iface,
            source.link_type().to_dlt(),
            duration_secs,
            filter
        );

        let deadline = Instant::now() + Duration::from_secs(duration_secs.max(1));
        let mut packets = Vec::new();
        let mut capture_error: Option<String> = None;
        while Instant::now() < deadline {
            let batch = source.poll_batch(256);
            let was_empty = batch.is_empty();
            if !was_empty {
                packets.extend(batch);
            }
            match source.status() {
                CaptureStatus::Running | CaptureStatus::Paused => {
                    if was_empty {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
                CaptureStatus::Error(msg) => {
                    capture_error = Some(msg.clone());
                    break;
                }
                CaptureStatus::PermissionRequired { hint } => {
                    capture_error = Some(hint.clone());
                    break;
                }
                CaptureStatus::Stopped | CaptureStatus::Idle => break,
            }
        }
        source.stop();

        if let Some(err) = capture_error {
            if packets.is_empty() {
                return Err(format!("Live capture aborted on '{iface}': {err}").into());
            }
            eprintln!("Warning: live capture stopped early on '{iface}': {err}");
        }

        eprintln!("Captured {} raw packets.", packets.len());
        if let Some(path) = out {
            let bytes = write_pcapng(&packets);
            fs::write(path, bytes)?;
            eprintln!("Saved capture to {}", path.display());
        }
        let flows = analyze_packets(&packets);
        print!("{}", format_flow_report(&flows));
        Ok(())
    }
}

fn parse_loopback_addr(raw: &str) -> Result<(String, u16), Box<dyn std::error::Error>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(("127.0.0.1".to_string(), DEFAULT_HTTP_PORT));
    }
    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or("invalid IPv6 address syntax (expected [::1]:port)")?;
        let p = match tail.strip_prefix(':') {
            Some(ps) => ps.parse::<u16>()?,
            None if tail.is_empty() => DEFAULT_HTTP_PORT,
            None => return Err("invalid port suffix after ]".into()),
        };
        (h.to_string(), p)
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        (trimmed.to_string(), DEFAULT_HTTP_PORT)
    } else if let Some((h, ps)) = trimmed.rsplit_once(':') {
        (h.to_string(), ps.parse::<u16>()?)
    } else if let Ok(p) = trimmed.parse::<u16>() {
        ("127.0.0.1".to_string(), p)
    } else {
        (trimmed.to_string(), DEFAULT_HTTP_PORT)
    };
    validate_loopback_host(&host)?;
    Ok((host, port))
}

fn run_mcp(
    stdio: bool,
    http: Option<&str>,
    token: Option<String>,
    file: Option<&PathBuf>,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let local_cfg = load_mcp_settings();
    let mut server = McpServer::new();
    server.redactor.enabled = !no_redact && local_cfg.redact_secrets;
    if let Some(path) = file {
        let bytes = fs::read(path)?;
        let cap = read_capture_with_secrets(&bytes)?;
        server.load_packets(path.display().to_string(), &cap.packets);
    }

    if let Some(addr) = http {
        if stdio {
            return Err("cannot specify both --stdio and --http at the same time".into());
        }
        let (host, port) = parse_loopback_addr(addr)?;
        let cfg = HttpMcpConfig {
            host,
            port,
            auth_token: token.filter(|t| !t.trim().is_empty()),
        };
        run_http_blocking(Arc::new(Mutex::new(server)), cfg)?;
        return Ok(());
    }

    if !local_cfg.stdio_enabled {
        return Err(
            "Wirefin stdio MCP is disabled in settings (enable it in Settings -> MCP)".into(),
        );
    }
    server.set_allow_live_capture(local_cfg.stdio_allow_capture);

    let stdin = io::stdin();
    let stdout = io::stdout();
    server.run_stdio(stdin.lock(), stdout.lock())?;
    Ok(())
}

fn parse_mode(raw: &str) -> Result<McpTransportMode, Box<dyn std::error::Error>> {
    McpTransportMode::from_str_lossy(raw)
        .ok_or_else(|| format!("invalid mode '{raw}': expected stdio, http, or both").into())
}

fn resolve_target_clients(client: &str) -> Result<Vec<McpClientKind>, Box<dyn std::error::Error>> {
    let key = client.trim().to_ascii_lowercase();
    if key == "all" {
        let detected: Vec<McpClientKind> = detect_mcp_clients()
            .into_iter()
            .filter(|s| s.detected)
            .map(|s| s.kind)
            .collect();
        return Ok(detected);
    }
    let kind = McpClientKind::from_id(&key).ok_or_else(|| {
        format!(
            "unknown client '{client}': expected all, dsh, claude-code, cursor, codex, gemini, antigravity, or claude-desktop"
        )
    })?;
    Ok(vec![kind])
}

fn run_mcp_action(action: McpAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        McpAction::Install {
            mode,
            client,
            port,
            token,
            binary,
        } => {
            let mode = parse_mode(&mode)?;
            let bin = binary.unwrap_or_else(resolve_wirefin_cli_path);
            let opts = McpInstallOptions {
                mode,
                binary_path: bin,
                http_url: format!("http://127.0.0.1:{port}/mcp"),
                auth_token: token.filter(|t| !t.trim().is_empty()),
            };
            let targets = resolve_target_clients(&client)?;
            if targets.is_empty() {
                println!("未检测到已安装的受支持 AI 客户端。可手动粘贴以下配置：\n");
                println!("{}", render_mcp_json_snippet(&opts));
                return Ok(());
            }
            for kind in targets {
                match install_mcp_for_client(kind, &opts) {
                    Ok(path) => println!(
                        "  [OK] {:<15} ({}) -> {}",
                        kind.display_name(),
                        mode.as_str(),
                        path.display()
                    ),
                    Err(err) => eprintln!("  [ERR] {:<14} -> {err}", kind.display_name()),
                }
            }
        }
        McpAction::Uninstall { mode, client } => {
            let mode = parse_mode(&mode)?;
            let targets = resolve_target_clients(&client)?;
            if targets.is_empty() {
                println!("未检测到已安装的受支持 AI 客户端。");
                return Ok(());
            }
            for kind in targets {
                match uninstall_mcp_for_client(kind, mode) {
                    Ok(path) => println!(
                        "  [REMOVED] {:<15} ({}) <- {}",
                        kind.display_name(),
                        mode.as_str(),
                        path.display()
                    ),
                    Err(err) => eprintln!("  [ERR] {:<14} -> {err}", kind.display_name()),
                }
            }
        }
        McpAction::Status => {
            let bin = resolve_wirefin_cli_path();
            let perm = check_capture_permission();
            let local_cfg = load_mcp_settings();
            println!("Wirefin CLI   : {bin}");
            println!(
                "stdio MCP     : {}",
                if local_cfg.stdio_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            println!(
                "Live Capture  : {}",
                if perm.is_ready() {
                    "READY (headless capture_live / start_capture available without Desktop GUI)"
                } else {
                    perm.hint().unwrap_or("NEEDS BPF/CAPTURE PERMISSION")
                }
            );
            println!(
                "Loopback HTTP : http://127.0.0.1:{}/mcp (loopback-only, {})",
                local_cfg.http_port,
                if local_cfg.http_autostart {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            println!("\nAI Clients:");
            for st in detect_mcp_clients() {
                let det = if st.detected { "detected" } else { "not found" };
                let reg = match (st.stdio_installed, st.http_installed) {
                    (true, true) => "stdio + http",
                    (true, false) => "stdio",
                    (false, true) => "http",
                    (false, false) => "-",
                };
                println!(
                    "  {:<15} [{:<9}] registered={:<12} {}",
                    st.kind.display_name(),
                    det,
                    reg,
                    st.config_path.display()
                );
            }
        }
        McpAction::Config {
            mode,
            port,
            token,
            binary,
        } => {
            let mode = parse_mode(&mode)?;
            let bin = binary.unwrap_or_else(resolve_wirefin_cli_path);
            let opts = McpInstallOptions {
                mode,
                binary_path: bin,
                http_url: format!("http://127.0.0.1:{port}/mcp"),
                auth_token: token.filter(|t| !t.trim().is_empty()),
            };
            println!("{}", render_mcp_json_snippet(&opts));
            println!(
                "\n# Claude Code CLI:\n{}",
                render_claude_cli_commands(&opts)
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_loopback_addr_accepts_bare_ipv6() {
        assert_eq!(
            parse_loopback_addr("::1").unwrap(),
            ("::1".to_string(), DEFAULT_HTTP_PORT)
        );
        assert_eq!(
            parse_loopback_addr("[::1]:18000").unwrap(),
            ("::1".to_string(), 18000)
        );
        assert_eq!(
            parse_loopback_addr("127.0.0.1:9000").unwrap(),
            ("127.0.0.1".to_string(), 9000)
        );
        assert!(parse_loopback_addr("0.0.0.0:17890").is_err());
    }
}
