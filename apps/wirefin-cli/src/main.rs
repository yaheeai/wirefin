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
    TopologyGranularity, TopologyOptions, analyze_packets, build_demo_packets,
    build_demo_topology_packets, build_service_topology, estimate_dual_vantage_clock_offsets,
    format_flow_report, read_capture_with_secrets, write_pcapng, write_pcapng_with_dsb,
};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use wirefin_capture::{CaptureConfig, CaptureStatus, PacketSource};
use wirefin_capture::{
    EbpfTlsStack, OpenSshCliTransport, RemoteCaptureConfig, RemoteEbpfConfig, RemotePacketSource,
    RemotePrivilegeMode, SshRuntimeAuth, SshTargetConfig, check_capture_permission,
    discover_local_ebpf_probe, probe_remote_host,
};
use wirefin_core::{
    LogLevel, Severity, audit_event, audit_log_path, init_default_logger, log_dir_path,
    read_recent_audit_events,
};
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
        /// 仅筛选指定协议（http/https/grpc/ws/sip/sdp/rtp/ospf/bgp/isis/bfd/vrrp/eigrp/gre/ipsec/pim/lldp/stp/icmp/icmpv6/igmp/arp/redis/mysql/pg/kafka/oracle/dns）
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
    /// 提取并展示拆包后的协议事务（HTTP/1.1、HTTP/2、gRPC、WebSocket、SIP/SDP、Redis、MySQL、PostgreSQL、Kafka RecordBatch v2、Oracle，含 Trace Context）。
    Txs {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 指定单条会话 ID（省略则遍历全部匹配会话）
        #[arg(long)]
        flow: Option<u64>,
        /// 按协议筛选（http/grpc/ws/sip/sdp/rtp/bgp/bfd/redis/mysql/pg/kafka/oracle）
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
    /// 全抓包深度检索 URL、SQL、Trace ID/Span ID、Redis Key、Kafka Topic/Header、Oracle 报错、路由控制面字段（OSPF/BGP/IS-IS/LLDP/VRRP）及 JSON/Protobuf 载荷。
    Search {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 搜索关键词（不区分大小写）
        query: String,
        /// 限定协议类型（支持 http/sip/rtp/ospf/bgp/isis/bfd/vrrp/eigrp/gre/ipsec/pim/lldp/stp/icmp/arp 等）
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
    /// 输出全抓包专家级异常诊断报告（网络断口/重传/高延迟 + BGP/BFD/IS-IS/VRRP 路由告警 + 各 L7 协议报错）。
    Expert {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 严重度筛选：all | error | warn
        #[arg(long, default_value = "all")]
        severity: String,
        /// 限定协议类型（支持 http/sip/rtp/ospf/bgp/isis/bfd/vrrp/eigrp/gre/ipsec/pim/lldp/stp/icmp/arp 等）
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
    /// 列出全抓包中的分布式 Trace（显式 W3C/B3/SkyWalking sw8/Jaeger/X-Ray/Request-Id/Kafka/SQL/SIP 与无头自动因果推断 auto-*），或按指定 Trace ID 渲染跨流调用瀑布树与底层网络诊断。
    Trace {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 可选：指定要展开跨流调用瀑布的 Trace ID（支持显式 Trace ID 或无头推断 auto-*；省略则列出全部）
        trace_id: Option<String>,
        /// 按 Trace 格式筛选（w3c | b3 | sw8 | jaeger | xray | sqlcommenter | request-id | sip | inferred）
        #[arg(long)]
        format: Option<String>,
        /// 仅显示包含异常 Span 的 Trace
        #[arg(long)]
        errors: bool,
        /// 最多列出的 Trace 条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 输出结构化 JSON
        #[arg(long)]
        json: bool,
        /// 禁用敏感字段自动脱敏
        #[arg(long)]
        no_redact: bool,
    },
    /// 构建服务/主机/混合调用拓扑图（支持 text / json / mermaid 输出、异常过滤与多节点分组）。
    Topology {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
        /// 聚合粒度：service | host | hybrid
        #[arg(long, default_value = "service")]
        granularity: String,
        /// 仅保留存在异常/重传/RST/高延迟的调用边
        #[arg(long)]
        only_anomalies: bool,
        /// 包含 DNS 与路由控制面协议流量
        #[arg(long)]
        include_dns: bool,
        /// 仅筛选指定 Trace ID 的调用路径（支持显式 Trace ID 或无头推断 auto-*）
        #[arg(long)]
        trace: Option<String>,
        /// 输出格式：text | json | mermaid
        #[arg(long, default_value = "text")]
        format: String,
        /// 最大节点数（超出部分自动折叠为 Other Nodes）
        #[arg(long, default_value_t = 24)]
        max_nodes: usize,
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
        /// 生成脱敏多节点微服务调用拓扑与分布式 Trace 展示样本
        #[arg(long)]
        topology: bool,
    },
    /// 列出本机或远端 SSH 主机可用于实时抓包的网络接口。
    Interfaces {
        /// 可选：通过 SSH 探测远端主机网卡（如 root@10.0.0.10 或 ~/.ssh/config 别名）
        #[arg(long)]
        ssh: Option<String>,
        /// 远端 SSH 端口（省略则遵循 ~/.ssh/config 或默认 22）
        #[arg(long)]
        ssh_port: Option<u16>,
        /// 远端 SSH 私钥路径（-i）
        #[arg(long)]
        ssh_key: Option<String>,
        /// 远端 SSH 跳板机（-J，如 bastion 或 user@jump:22）
        #[arg(long)]
        ssh_jump: Option<String>,
        /// 忽略本机 ~/.ssh/config 配置
        #[arg(long)]
        no_ssh_config: bool,
    },
    /// 使用 Wirefin 核心（原生 libpcap 或零部署远端 SSH tcpdump）自主抓包并输出会话链分析报告。
    Capture {
        /// 抓包网卡名（本机如 en0/lo0；远端 SSH 默认 any，也可指定 eth0/ens192）
        #[arg(long)]
        iface: Option<String>,
        /// 抓包持续秒数
        #[arg(long, default_value_t = 5)]
        duration: u64,
        /// 可选 BPF 过滤表达式（本机默认 "not port 5353"，远端 SSH 默认空并自动排除当前 SSH 连接）
        #[arg(long)]
        filter: Option<String>,
        /// 可选：将抓到的原始帧保存为 .pcapng
        #[arg(long)]
        out: Option<PathBuf>,
        /// 可选：零部署远程 SSH 抓包目标（如 root@10.0.0.10 或 ~/.ssh/config 别名；密码仅通过环境变量 WIREFIN_SSH_PASSWORD / WIREFIN_SUDO_PASSWORD 传入）
        #[arg(long)]
        ssh: Option<String>,
        /// 远端 SSH 端口
        #[arg(long)]
        ssh_port: Option<u16>,
        /// 远端 SSH 私钥路径（-i）
        #[arg(long)]
        ssh_key: Option<String>,
        /// 远端 SSH 跳板机（-J）
        #[arg(long)]
        ssh_jump: Option<String>,
        /// 忽略本机 ~/.ssh/config 配置
        #[arg(long)]
        no_ssh_config: bool,
        /// 远端抓包强制使用 sudo（默认 auto 自动探测 root / sudo -n / CAP_NET_RAW）
        #[arg(long)]
        sudo: bool,
        /// 单包截断字节数 snaplen（远端 SSH 默认 2048 控带宽，本机默认 65535）
        #[arg(long)]
        snaplen: Option<u32>,
        /// 可选：最多抓取包数后自动停止（-c）
        #[arg(long)]
        max_packets: Option<u64>,
        /// 远端 SSH 抓包时不自动排除当前 SSH 连接（谨慎使用，易产生回声流量）
        #[arg(long)]
        no_exclude_ssh: bool,
        /// 启用远端 Linux eBPF uprobe 无密钥解密 HTTPS（默认关闭，仅在显式开启时启用并按需注入 /dev/shm）
        #[arg(long)]
        ebpf_tls: bool,
        /// eBPF 解密目标进程（PID 或进程名，如 nginx / 1234；留空自动扫描 OpenSSL/Go 进程）
        #[arg(long)]
        ebpf_target: Option<String>,
        /// eBPF 目标 TLS 栈：auto | openssl | go
        #[arg(long, default_value = "auto")]
        ebpf_stack: String,
        /// eBPF 自动熔断超时秒数（30–3600，默认 300s，超时自动卸载 uprobe）
        #[arg(long, default_value_t = 300)]
        ebpf_timeout: u32,
        /// 可选：本地 wirefin-ebpf Linux 探针二进制路径（用于向远端 /dev/shm 临时注入）
        #[arg(long)]
        ebpf_probe: Option<PathBuf>,
        /// 禁用向远端 /dev/shm 自动临时注入探针（仅复用远端已安装的 wirefin-ebpf / ecapture）
        #[arg(long)]
        ebpf_no_inject: bool,
        /// 导出 --out .pcapng 时将本次 eBPF 提取的 TLS 密钥嵌入 DSB 块（默认关闭，防密钥随文件外泄）
        #[arg(long)]
        embed_keylog: bool,
    },
    /// 启动 headless MCP Server（支持免启动 stdio 与仅回环 HTTP 双模式，暴露 18 个深度取证与无头抓包工具），或安装/管理本机客户端配置。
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
        /// HTTP 模式必需 Bearer Token，推荐设置 WIREFIN_MCP_TOKEN
        #[arg(long)]
        token: Option<String>,
        /// 显式授权实时抓包工具（默认只读）
        #[arg(long)]
        allow_capture: bool,
        /// 可选：启动时预加载的 .pcap / .pcapng 文件
        #[arg(long)]
        file: Option<PathBuf>,
        /// 禁用敏感字段自动脱敏（仅限本地排障）
        #[arg(long)]
        no_redact: bool,
    },
    /// 查看 Wirefin 本地结构化安全审计日志（NDJSON，自动轮转，0600 权限）。
    Audit {
        /// 返回最近 N 条审计记录（默认 30）
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// 输出结构化 JSON 数组
        #[arg(long)]
        json: bool,
        /// 仅打印日志目录与审计文件路径
        #[arg(long)]
        path: bool,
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
        /// HTTP 模式必需 Bearer Token，默认读取 WIREFIN_MCP_TOKEN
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
        /// HTTP 模式必需 Bearer Token，默认读取 WIREFIN_MCP_TOKEN
        #[arg(long)]
        token: Option<String>,
        /// 显式指定 wirefin 可执行文件路径
        #[arg(long)]
        binary: Option<String>,
    },
}

fn main() {
    init_default_logger("cli");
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
        Commands::Trace {
            path,
            trace_id,
            format,
            errors,
            limit,
            json,
            no_redact,
        } => run_trace(
            &path,
            trace_id.as_deref(),
            format.as_deref(),
            errors,
            limit,
            json,
            no_redact,
        ),
        Commands::Topology {
            path,
            granularity,
            only_anomalies,
            include_dns,
            trace,
            format,
            max_nodes,
            no_redact,
        } => run_topology(
            &path,
            &granularity,
            only_anomalies,
            include_dns,
            trace.as_deref(),
            &format,
            max_nodes,
            no_redact,
        ),
        Commands::Follow {
            path,
            flow_id,
            format,
            max_chars,
            no_redact,
        } => run_follow(&path, flow_id, &format, max_chars, no_redact),
        Commands::GenFixture { output, topology } => run_gen_fixture(&output, topology),
        Commands::Interfaces {
            ssh,
            ssh_port,
            ssh_key,
            ssh_jump,
            no_ssh_config,
        } => run_interfaces(
            ssh.as_deref(),
            ssh_port,
            ssh_key.as_deref(),
            ssh_jump.as_deref(),
            !no_ssh_config,
        ),
        Commands::Capture {
            iface,
            duration,
            filter,
            out,
            ssh,
            ssh_port,
            ssh_key,
            ssh_jump,
            no_ssh_config,
            sudo,
            snaplen,
            max_packets,
            no_exclude_ssh,
            ebpf_tls,
            ebpf_target,
            ebpf_stack,
            ebpf_timeout,
            ebpf_probe,
            ebpf_no_inject,
            embed_keylog,
        } => {
            if let Some(ssh_spec) = ssh.as_deref() {
                let ebpf_cfg = RemoteEbpfConfig {
                    enabled: ebpf_tls,
                    target_proc: ebpf_target.unwrap_or_default(),
                    stack: EbpfTlsStack::from_str_lossy(&ebpf_stack),
                    timeout_secs: ebpf_timeout,
                    auto_inject: !ebpf_no_inject,
                    local_probe_override: ebpf_probe,
                    cached_capability: None,
                };
                run_remote_ssh_capture(
                    ssh_spec,
                    ssh_port,
                    ssh_key.as_deref(),
                    ssh_jump.as_deref(),
                    !no_ssh_config,
                    iface.as_deref().unwrap_or("any"),
                    duration,
                    filter.as_deref().unwrap_or(""),
                    snaplen.unwrap_or(2048),
                    max_packets,
                    if sudo {
                        RemotePrivilegeMode::Sudo
                    } else {
                        RemotePrivilegeMode::Auto
                    },
                    !no_exclude_ssh,
                    ebpf_cfg,
                    embed_keylog,
                    out.as_ref(),
                )
            } else {
                run_capture(
                    iface.as_deref().unwrap_or("en0"),
                    duration,
                    filter.as_deref().unwrap_or("not port 5353"),
                    snaplen.unwrap_or(65_535),
                    out.as_ref(),
                )
            }
        }
        Commands::Mcp {
            action,
            stdio,
            http,
            token,
            allow_capture,
            file,
            no_redact,
        } => match action {
            Some(act) => run_mcp_action(act),
            None => run_mcp(
                stdio,
                http.as_deref(),
                token,
                file.as_ref(),
                no_redact,
                allow_capture,
            ),
        },
        Commands::Audit { limit, json, path } => run_audit(limit, json, path),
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
                    || (pl == "tns" && fl == "oracle")
                    || (pl == "isis" && fl == "is-is")
                    || ((pl == "esp" || pl == "ah") && fl == "ipsec")
                    || (pl == "rstp" && fl == "stp");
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

#[allow(clippy::too_many_arguments)]
fn run_topology(
    path: &PathBuf,
    granularity: &str,
    only_anomalies: bool,
    include_dns: bool,
    trace_id: Option<&str>,
    format: &str,
    max_nodes: usize,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let gran = TopologyGranularity::from_str_opt(granularity).ok_or_else(|| {
        format!("invalid --granularity '{granularity}' (expected service|host|hybrid)")
    })?;
    let fmt = format.trim().to_ascii_lowercase();
    if !matches!(fmt.as_str(), "text" | "json" | "mermaid") {
        return Err(format!("invalid --format '{format}' (expected text|json|mermaid)").into());
    }

    let mut server = load_server(path, no_redact)?;
    if fmt == "text" {
        let clock_offsets = estimate_dual_vantage_clock_offsets(&server.flows);
        let options = TopologyOptions {
            granularity: gran,
            include_dns_and_control: include_dns,
            only_anomalies,
            trace_id: trace_id.map(str::to_string),
            max_nodes,
            node_clock_offsets: (!clock_offsets.is_empty()).then_some(clock_offsets),
            container_catalogs: None,
        };
        let graph =
            build_service_topology(&server.flows, &std::collections::HashMap::new(), &options);
        let text = graph.to_text_report();
        print!("{}", server.redactor.redact_text(&text));
        return Ok(());
    }

    let mut args = json!({
        "granularity": gran.as_str(),
        "include_dns": include_dns,
        "only_anomalies": only_anomalies,
        "format": fmt,
        "max_nodes": max_nodes,
    });
    if let Some(tid) = trace_id {
        args["trace_id"] = Value::String(tid.to_string());
    }
    let out = server.call_tool_direct("get_service_topology", &args.to_string())?;
    println!("{out}");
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

fn format_trace_waterfall_text(val: &Value, fallback_tid: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let total_flows = val.get("total_flows").and_then(Value::as_u64).unwrap_or(0);
    let total_spans = val.get("total_spans").and_then(Value::as_u64).unwrap_or(0);
    let error_spans = val.get("error_spans").and_then(Value::as_u64).unwrap_or(0);
    let total_ms = val
        .get("total_duration_ms")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let inferred_root = val
        .get("inferred_root")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let avg_conf = val
        .get("avg_confidence")
        .and_then(Value::as_u64)
        .unwrap_or(100);
    let auto_hdr = if inferred_root {
        format!(" [Auto ~{avg_conf}%]")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Trace {}{auto_hdr} ({total_flows} flows, {total_spans} spans, {error_spans} errors, {total_ms:.1}ms):",
        val.get("trace_id")
            .and_then(Value::as_str)
            .unwrap_or(fallback_tid)
    );
    if let Some(spans) = val.get("spans").and_then(Value::as_array) {
        for sp in spans {
            if let Some(gap) = sp.get("gap_before_ms").and_then(Value::as_f64) {
                let _ = writeln!(out, "    ⋯ idle gap +{gap:.1}ms");
            }
            let depth = sp.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize;
            let indent = "  ".repeat(depth);
            let corr = sp
                .get("correlation")
                .and_then(Value::as_str)
                .unwrap_or("explicit");
            let conf = sp.get("confidence").and_then(Value::as_u64);
            let reason = sp.get("correlation_reason").and_then(Value::as_str);
            let is_causal_root = inferred_root && depth == 0;
            let is_inferred_child =
                matches!(corr, "inferred_key" | "inferred_window") && !is_causal_root;
            let branch = if depth == 0 {
                "●"
            } else if is_inferred_child {
                "~└"
            } else {
                "└─"
            };
            let fid = sp.get("flow_id").and_then(Value::as_u64).unwrap_or(0);
            let proto = sp.get("protocol").and_then(Value::as_str).unwrap_or("-");
            let op = sp.get("operation").and_then(Value::as_str).unwrap_or("-");
            let target = sp.get("target").and_then(Value::as_str).unwrap_or("-");
            let status = sp.get("status").and_then(Value::as_str).unwrap_or("-");
            let off_ms = sp.get("offset_ms").and_then(Value::as_f64).unwrap_or(0.0);
            let dur_ms = sp.get("duration_ms").and_then(Value::as_f64).unwrap_or(0.0);
            let corr_tag = match corr {
                "nat_bridge" => match reason {
                    Some(r) => format!(" [NAT: {r}]"),
                    None => " [NAT bridge]".to_string(),
                },
                "dual_vantage" => " [dual-vantage]".to_string(),
                _ if is_causal_root => " [Auto root]".to_string(),
                "inferred_key" => match (conf, reason) {
                    (Some(c), Some(r)) => format!(" [~key {c}%: {r}]"),
                    (Some(c), None) => format!(" [~key {c}%]"),
                    _ => " [~key]".to_string(),
                },
                "inferred_window" => {
                    if inferred_root {
                        match (conf, reason) {
                            (Some(c), Some(r)) => format!(" [~win {c}%: {r}]"),
                            (Some(c), None) => format!(" [~win {c}%]"),
                            _ => " [~win]".to_string(),
                        }
                    } else {
                        " [~inferred]".to_string()
                    }
                }
                _ => String::new(),
            };
            let hint = sp
                .get("network_hint")
                .and_then(Value::as_str)
                .map(|h| format!("  [NET: {h}]"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {indent}{branch} +{off_ms:>6.1}ms ({dur_ms:>6.1}ms) Flow #{fid:<3} [{proto}]{corr_tag} {op} {target} ({status}){hint}"
            );
        }
    }
    out
}

fn format_trace_list_text(val: &Value) -> Option<String> {
    use std::fmt::Write as _;

    let traces = val.get("traces").and_then(Value::as_array)?;
    if traces.is_empty() {
        return Some("No distributed traces found.\n".to_string());
    }
    let mut out = String::new();
    let _ = writeln!(out, "Discovered {} distributed trace(s):", traces.len());
    for t in traces {
        let tid = t.get("trace_id").and_then(Value::as_str).unwrap_or("-");
        let spans = t.get("span_count").and_then(Value::as_u64).unwrap_or(0);
        let errs = t.get("error_spans").and_then(Value::as_u64).unwrap_or(0);
        let dur = t
            .get("total_duration_ms")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let retrans = t
            .get("total_retransmissions")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let root_op = t
            .get("root_operation")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let root_target = t.get("root_target").and_then(Value::as_str).unwrap_or("-");
        let is_inferred = t.get("inferred").and_then(Value::as_bool).unwrap_or(false);
        let fmts = if is_inferred {
            let conf = t.get("avg_confidence").and_then(Value::as_u64).unwrap_or(0);
            format!("auto ~{conf}%")
        } else {
            t.get("formats")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default()
        };
        let path_note = t
            .get("path_services")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" → ")
            })
            .filter(|s| !s.is_empty())
            .map(|p| format!("  [{p}]"))
            .unwrap_or_default();
        let net_note = if retrans > 0 {
            format!("  ↻{retrans}")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  {tid:<34} [{fmts:<10}] {spans:>2} spans ({errs} err) {dur:>7.1}ms{net_note}  {root_op} {root_target}{path_note}"
        );
    }
    Some(out)
}

fn run_trace(
    path: &PathBuf,
    trace_id: Option<&str>,
    format: Option<&str>,
    only_errors: bool,
    limit: usize,
    as_json: bool,
    no_redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = load_server(path, no_redact)?;
    if let Some(tid) = trace_id {
        let args = json!({ "trace_id": tid });
        let out = server.call_tool_direct("get_trace_waterfall", &args.to_string())?;
        if as_json {
            println!("{out}");
            return Ok(());
        }
        let val: Value = serde_json::from_str(&out)?;
        print!("{}", format_trace_waterfall_text(&val, tid));
        return Ok(());
    }

    let mut args = json!({
        "only_errors": only_errors,
        "limit": limit,
    });
    if let Some(fmt) = format {
        args["format"] = Value::String(fmt.to_string());
    }
    let out = server.call_tool_direct("list_traces", &args.to_string())?;
    if as_json {
        println!("{out}");
        return Ok(());
    }
    let val: Value = serde_json::from_str(&out)?;
    if let Some(rendered) = format_trace_list_text(&val) {
        print!("{rendered}");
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

fn run_gen_fixture(output: &PathBuf, topology: bool) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let packets = if topology {
        build_demo_topology_packets()
    } else {
        build_demo_packets()
    };
    let bytes = write_pcapng(&packets);
    fs::write(output, bytes)?;
    println!("Wrote deterministic fixture to {}", output.display());
    Ok(())
}

fn build_cli_ssh_target(
    spec: &str,
    port: Option<u16>,
    key: Option<&str>,
    jump: Option<&str>,
    use_ssh_config: bool,
) -> SshTargetConfig {
    let mut target = SshTargetConfig::parse_target_spec(spec);
    if let Some(p) = port {
        target.port = Some(p);
    }
    if let Some(k) = key.map(str::trim).filter(|s| !s.is_empty()) {
        target.identity_file = Some(k.to_string());
    }
    if let Some(j) = jump.map(str::trim).filter(|s| !s.is_empty()) {
        target.proxy_jump = Some(j.to_string());
    }
    target.use_ssh_config = use_ssh_config;
    target
}

fn cli_ssh_auth_from_env() -> SshRuntimeAuth {
    SshRuntimeAuth {
        ssh_password: std::env::var("WIREFIN_SSH_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty()),
        sudo_password: std::env::var("WIREFIN_SUDO_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty()),
        jump_password: std::env::var("WIREFIN_SSH_JUMP_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty()),
    }
}

fn run_interfaces(
    ssh: Option<&str>,
    ssh_port: Option<u16>,
    ssh_key: Option<&str>,
    ssh_jump: Option<&str>,
    use_ssh_config: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ifaces = if let Some(spec) = ssh {
        let target = build_cli_ssh_target(spec, ssh_port, ssh_key, ssh_jump, use_ssh_config);
        let auth = cli_ssh_auth_from_env();
        let transport = OpenSshCliTransport::new();
        let probe = probe_remote_host(&transport, &target, &auth)?;
        let priv_note = if probe.is_root {
            "root"
        } else if probe.can_sudo_nopasswd {
            "sudo -n ready"
        } else {
            "non-root (needs CAP_NET_RAW or sudo)"
        };
        let local_ebpf_ready = discover_local_ebpf_probe(&probe.ebpf.arch, None).is_some();
        eprintln!(
            "Remote host: {} ({}) | tool={} | privilege={} | ebpf={}",
            probe.hostname,
            probe.os_hint,
            probe.capture_tool.as_deref().unwrap_or("missing tcpdump"),
            priv_note,
            probe.ebpf.readiness_summary(local_ebpf_ready),
        );
        probe.interfaces
    } else {
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            wirefin_capture::list_live_interfaces()?
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            wirefin_capture::default_interfaces()
        }
    };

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

#[allow(clippy::too_many_arguments)]
fn run_remote_ssh_capture(
    ssh_spec: &str,
    ssh_port: Option<u16>,
    ssh_key: Option<&str>,
    ssh_jump: Option<&str>,
    use_ssh_config: bool,
    iface: &str,
    duration_secs: u64,
    filter: &str,
    snaplen: u32,
    max_packets: Option<u64>,
    privilege_mode: RemotePrivilegeMode,
    exclude_ssh_session: bool,
    ebpf_tls: RemoteEbpfConfig,
    embed_keylog: bool,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = build_cli_ssh_target(ssh_spec, ssh_port, ssh_key, ssh_jump, use_ssh_config);
    let label = target.effective_label();
    let ebpf_enabled = ebpf_tls.enabled;
    let ebpf_stack_str = ebpf_tls.stack.as_str().to_string();
    let ebpf_target_str = ebpf_tls.target_proc.clone();
    let ebpf_timeout_str = ebpf_tls.effective_timeout_secs().to_string();
    let cfg = RemoteCaptureConfig {
        target,
        iface: iface.to_string(),
        bpf_filter: filter.to_string(),
        snaplen,
        max_packets,
        privilege_mode,
        exclude_ssh_session,
        ebpf_tls,
    };
    let auth = cli_ssh_auth_from_env();
    let transport = Arc::new(OpenSshCliTransport::new());
    audit_event(
        "capture.ssh.start",
        LogLevel::Info,
        &format!("CLI remote SSH capture started on {label} ({iface})"),
        &[
            ("host", &label),
            ("iface", iface),
            ("snaplen", &snaplen.to_string()),
            ("has_bpf", if filter.is_empty() { "false" } else { "true" }),
            (
                "has_jump",
                if ssh_jump.is_some() { "true" } else { "false" },
            ),
            ("ebpf_tls", if ebpf_enabled { "true" } else { "false" }),
        ],
    );
    if ebpf_enabled {
        audit_event(
            "capture.ssh.ebpf.start",
            LogLevel::Info,
            &format!("CLI enabled eBPF TLS decryption on {label} ({iface})"),
            &[
                ("host", &label),
                ("stack", &ebpf_stack_str),
                ("target_proc", &ebpf_target_str),
                ("timeout_secs", &ebpf_timeout_str),
            ],
        );
    }
    let mut source = RemotePacketSource::new(transport, cfg, auth);
    source.start()?;
    let engine_note = source
        .active_ebpf_engine()
        .map(|e| format!(", ebpf={}", e.label()))
        .unwrap_or_default();
    eprintln!(
        "Capturing remotely over SSH on {label} ({iface}) for {}s (snaplen={snaplen}B, exclude_ssh={exclude_ssh_session}{engine_note})...",
        duration_secs.max(1)
    );

    let deadline = Instant::now() + Duration::from_secs(duration_secs.max(1));
    let mut packets = Vec::new();
    let mut keylog_lines = Vec::new();
    let mut capture_error: Option<String> = None;
    while Instant::now() < deadline {
        let batch = source.poll_batch(256);
        let new_keys = source.poll_keylog_lines();
        if !new_keys.is_empty() {
            keylog_lines.extend(new_keys);
        }
        let was_empty = batch.is_empty();
        if !was_empty {
            packets.extend(batch);
        }
        if let Some(limit) = max_packets
            && (packets.len() as u64) >= limit
        {
            break;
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
    keylog_lines.extend(source.poll_keylog_lines());
    source.stop();

    if let Some(err) = capture_error {
        audit_event(
            "capture.ssh.error",
            LogLevel::Error,
            &format!("CLI remote SSH capture error on {label} ({iface}): {err}"),
            &[("host", &label), ("iface", iface)],
        );
        if packets.is_empty() {
            return Err(format!("Remote SSH capture aborted on '{label}:{iface}': {err}").into());
        }
        eprintln!("Warning: remote capture stopped early on '{label}:{iface}': {err}");
    }

    if ebpf_enabled {
        audit_event(
            "capture.ssh.ebpf.stop",
            LogLevel::Info,
            &format!("CLI stopped eBPF TLS decryption on {label} ({iface})"),
            &[
                ("host", &label),
                ("keys_extracted", &keylog_lines.len().to_string()),
            ],
        );
    }
    audit_event(
        "capture.ssh.stop",
        LogLevel::Info,
        &format!("CLI remote SSH capture stopped on {label} ({iface})"),
        &[
            ("host", &label),
            ("iface", iface),
            ("packets", &packets.len().to_string()),
            ("ebpf_keys", &keylog_lines.len().to_string()),
        ],
    );
    if ebpf_enabled {
        eprintln!(
            "Captured {} remote packets from {label}:{iface} (eBPF extracted {} TLS keylog entries).",
            packets.len(),
            keylog_lines.len()
        );
    } else {
        eprintln!(
            "Captured {} remote packets from {label}:{iface}.",
            packets.len()
        );
    }
    if let Some(path) = out {
        let embedded = embed_keylog && !keylog_lines.is_empty();
        let bytes = if embedded {
            let joined = keylog_lines.join("\n");
            write_pcapng_with_dsb(&packets, Some(&joined))
        } else {
            write_pcapng(&packets)
        };
        fs::write(path, bytes)?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("capture.pcapng");
        audit_event(
            "capture.file.export",
            if embedded {
                LogLevel::Warn
            } else {
                LogLevel::Info
            },
            &format!("CLI exported remote capture to {fname}"),
            &[
                ("file", fname),
                ("packets", &packets.len().to_string()),
                ("dsb_embedded", if embedded { "true" } else { "false" }),
            ],
        );
        eprintln!(
            "Saved capture to {}{}",
            path.display(),
            if embedded {
                " (with embedded TLS keylog DSB)"
            } else {
                ""
            }
        );
    }
    let flows = analyze_packets(&packets);
    print!("{}", format_flow_report(&flows));
    Ok(())
}

fn run_capture(
    iface: &str,
    duration_secs: u64,
    filter: &str,
    snaplen: u32,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (iface, duration_secs, filter, snaplen, out);
        return Err("native live capture is not supported on this platform".into());
    }
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let cfg = CaptureConfig {
            iface: iface.to_string(),
            bpf_filter: filter.to_string(),
            snaplen,
            promisc: false,
        };
        let mut source = wirefin_capture::LibpcapSource::new(cfg);
        source.start()?;
        audit_event(
            "capture.local.start",
            LogLevel::Info,
            &format!("CLI local capture started on {iface}"),
            &[
                ("iface", iface),
                ("snaplen", &snaplen.to_string()),
                ("has_bpf", if filter.is_empty() { "false" } else { "true" }),
            ],
        );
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

        audit_event(
            "capture.local.stop",
            LogLevel::Info,
            &format!("CLI local capture stopped on {iface}"),
            &[("iface", iface), ("packets", &packets.len().to_string())],
        );
        eprintln!("Captured {} raw packets.", packets.len());
        if let Some(path) = out {
            let bytes = write_pcapng(&packets);
            fs::write(path, bytes)?;
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("capture.pcapng");
            audit_event(
                "capture.file.export",
                LogLevel::Info,
                &format!("CLI exported local capture to {fname}"),
                &[
                    ("file", fname),
                    ("packets", &packets.len().to_string()),
                    ("dsb_embedded", "false"),
                ],
            );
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
    allow_capture: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let local_cfg = load_mcp_settings();
    let mut server = McpServer::new().with_live_capture(allow_capture);
    let token = token.or_else(|| std::env::var("WIREFIN_MCP_TOKEN").ok());
    server.redactor.enabled = !no_redact && local_cfg.redact_secrets;
    if let Some(path) = file {
        let bytes = fs::read(path)?;
        let cap = read_capture_with_secrets(&bytes)?;
        server.load_packets(path.display().to_string(), &cap.packets);
    }

    let redact_flag = if server.redactor.enabled { "on" } else { "off" };
    if let Some(addr) = http {
        if stdio {
            return Err("cannot specify both --stdio and --http at the same time".into());
        }
        let (host, port) = parse_loopback_addr(addr)?;
        audit_event(
            "mcp.cli.start",
            LogLevel::Info,
            &format!("CLI HTTP MCP server starting on {host}:{port}"),
            &[
                ("transport", "http"),
                ("redaction", redact_flag),
                (
                    "auth_enabled",
                    if token.as_deref().is_some_and(|t| !t.trim().is_empty()) {
                        "true"
                    } else {
                        "false"
                    },
                ),
            ],
        );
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
    server.set_allow_live_capture(allow_capture || local_cfg.stdio_allow_capture);
    audit_event(
        "mcp.cli.start",
        LogLevel::Info,
        "CLI stdio MCP server started",
        &[
            ("transport", "stdio"),
            ("redaction", redact_flag),
            (
                "allow_capture",
                if server.allow_live_capture {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );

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
            let token = if matches!(mode, McpTransportMode::Stdio) {
                None
            } else {
                Some(
                    token
                        .or_else(|| std::env::var("WIREFIN_MCP_TOKEN").ok())
                        .filter(|t| !t.trim().is_empty())
                        .ok_or("HTTP MCP requires --token or WIREFIN_MCP_TOKEN")?,
                )
            };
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
            let token = if matches!(mode, McpTransportMode::Stdio) {
                None
            } else {
                Some(
                    token
                        .or_else(|| std::env::var("WIREFIN_MCP_TOKEN").ok())
                        .filter(|t| !t.trim().is_empty())
                        .ok_or("HTTP MCP requires --token or WIREFIN_MCP_TOKEN")?,
                )
            };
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

fn run_audit(
    limit: usize,
    json_out: bool,
    only_path: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = log_dir_path();
    let audit_file = audit_log_path();
    if only_path {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "log_dir": dir.display().to_string(),
                    "audit_log": audit_file.display().to_string(),
                }))?
            );
        } else {
            println!("Log Dir   : {}", dir.display());
            println!("Audit Log : {}", audit_file.display());
        }
        return Ok(());
    }

    let records = read_recent_audit_events(limit.clamp(1, 500));
    if json_out {
        let items: Vec<Value> = records
            .iter()
            .map(|r| {
                let fields: serde_json::Map<String, Value> = r
                    .fields
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect();
                json!({
                    "ts": r.ts,
                    "ts_ms": r.ts_ms,
                    "level": r.level,
                    "category": r.category,
                    "event": r.event,
                    "component": r.component,
                    "actor": r.actor,
                    "summary": r.summary,
                    "fields": fields,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }

    println!(
        "Audit Log: {} ({} entries)",
        audit_file.display(),
        records.len()
    );
    if records.is_empty() {
        println!("(no audit entries recorded yet)");
        return Ok(());
    }
    for r in records {
        let meta = if r.fields.is_empty() {
            String::new()
        } else {
            let joined: Vec<String> = r.fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!(" [{}]", joined.join(" "))
        };
        println!(
            "{} [{:<5}] {:<24} ({}/{}) {}{}",
            r.ts,
            r.level.to_ascii_uppercase(),
            r.event,
            r.component,
            r.actor,
            r.summary,
            meta
        );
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

    #[test]
    fn cli_parses_topology_subcommand_flags() {
        let cli = Cli::try_parse_from([
            "wirefin",
            "topology",
            "sample.pcapng",
            "--granularity",
            "hybrid",
            "--only-anomalies",
            "--include-dns",
            "--trace",
            "abc123",
            "--format",
            "mermaid",
            "--max-nodes",
            "16",
        ])
        .expect("parse topology command");

        match cli.command {
            Commands::Topology {
                path,
                granularity,
                only_anomalies,
                include_dns,
                trace,
                format,
                max_nodes,
                no_redact,
            } => {
                assert_eq!(path, PathBuf::from("sample.pcapng"));
                assert_eq!(granularity, "hybrid");
                assert!(only_anomalies);
                assert!(include_dns);
                assert_eq!(trace.as_deref(), Some("abc123"));
                assert_eq!(format, "mermaid");
                assert_eq!(max_nodes, 16);
                assert!(!no_redact);
            }
            _ => panic!("expected Commands::Topology"),
        }
    }

    #[test]
    fn topology_text_json_and_mermaid_format_on_demo() {
        let pkts = build_demo_packets();
        let flows = analyze_packets(&pkts);
        let graph = build_service_topology(
            &flows,
            &std::collections::HashMap::new(),
            &TopologyOptions::default(),
        );
        assert!(
            graph
                .to_text_report()
                .contains("Service Topology (service)")
        );
        assert!(graph.to_mermaid().starts_with("flowchart LR\n"));

        let mut srv = McpServer::new();
        srv.load_flows("demo", flows);
        let json_out = srv
            .call_tool_direct("get_service_topology", r#"{"format":"json"}"#)
            .unwrap();
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["granularity"], "service");
    }

    #[test]
    fn cli_parses_inferred_trace_flag_and_formats_causal_waterfall() {
        let cli = Cli::try_parse_from([
            "wirefin",
            "trace",
            "sample.pcapng",
            "--format",
            "inferred",
            "--errors",
        ])
        .expect("parse trace --format inferred");
        match cli.command {
            Commands::Trace {
                format,
                errors,
                trace_id,
                ..
            } => {
                assert_eq!(format.as_deref(), Some("inferred"));
                assert!(errors);
                assert!(trace_id.is_none());
            }
            _ => panic!("expected Commands::Trace"),
        }

        let list_val = json!({
            "traces": [{
                "trace_id": "auto-f1-t0",
                "formats": ["inferred"],
                "inferred": true,
                "avg_confidence": 92,
                "span_count": 3,
                "error_spans": 0,
                "total_duration_ms": 120.5,
                "total_retransmissions": 0,
                "root_operation": "POST",
                "root_target": "/api/orders"
            }]
        });
        let list_txt = format_trace_list_text(&list_val).expect("list text");
        assert!(list_txt.contains("auto-f1-t0"));
        assert!(list_txt.contains("[auto ~92% ]"));

        let wf_val = json!({
            "trace_id": "auto-f1-t0",
            "inferred_root": true,
            "avg_confidence": 92,
            "total_flows": 3,
            "total_spans": 3,
            "error_spans": 0,
            "total_duration_ms": 120.5,
            "spans": [
                {
                    "depth": 0,
                    "correlation": "inferred_window",
                    "confidence": 100,
                    "correlation_reason": "causal root",
                    "flow_id": 1,
                    "protocol": "HTTP",
                    "operation": "POST",
                    "target": "/api/orders",
                    "status": "200",
                    "offset_ms": 0.0,
                    "duration_ms": 120.5
                },
                {
                    "depth": 1,
                    "correlation": "inferred_key",
                    "confidence": 94,
                    "correlation_reason": "key:order_id=ORD-889911",
                    "flow_id": 2,
                    "protocol": "HTTP",
                    "operation": "POST",
                    "target": "/internal/pay",
                    "status": "200",
                    "offset_ms": 15.0,
                    "duration_ms": 80.0
                },
                {
                    "depth": 2,
                    "correlation": "inferred_window",
                    "confidence": 84,
                    "correlation_reason": "host+pid window (84%)",
                    "flow_id": 3,
                    "protocol": "MySQL",
                    "operation": "SELECT",
                    "target": "orders",
                    "status": "OK",
                    "offset_ms": 20.0,
                    "duration_ms": 12.0
                }
            ]
        });
        let wf_txt = format_trace_waterfall_text(&wf_val, "auto-f1-t0");
        assert!(wf_txt.contains("Trace auto-f1-t0 [Auto ~92%]"));
        assert!(wf_txt.contains("● +   0.0ms"));
        assert!(wf_txt.contains("[Auto root]"));
        assert!(wf_txt.contains("[~key 94%: key:order_id=ORD-889911]"));
        assert!(wf_txt.contains("[~win 84%: host+pid window (84%)]"));
    }
}
