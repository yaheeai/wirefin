use std::fs;
use std::io;
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use wirefin_analyzer::{
    analyze_packets, build_demo_packets, format_flow_report, read_capture, write_pcapng,
};
use wirefin_capture::{CaptureConfig, PacketSource};
use wirefin_mcp::McpServer;

/// Wirefin — 会话链优先的网络抓包与排障工具。
#[derive(Debug, Parser)]
#[command(name = "wirefin", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 读取并分析 .pcap / .pcapng 文件，输出分层会话时序与中断断口。
    Inspect {
        /// 输入的 .pcap 或 .pcapng 文件路径
        path: PathBuf,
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
    /// 启动 headless MCP Server（stdio JSON-RPC 2.0）。
    Mcp {
        /// 使用标准输入输出运行 MCP 协议
        #[arg(long, default_value_t = true)]
        stdio: bool,
        /// 可选：启动时预加载的 .pcap / .pcapng 文件
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Inspect { path } => run_inspect(&path),
        Commands::GenFixture { output } => run_gen_fixture(&output),
        Commands::Interfaces => run_interfaces(),
        Commands::Capture {
            iface,
            duration,
            filter,
            out,
        } => run_capture(&iface, duration, &filter, out.as_ref()),
        Commands::Mcp { stdio, file } => run_mcp(stdio, file.as_ref()),
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn run_inspect(path: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    let packets = read_capture(&bytes)?;
    let flows = analyze_packets(&packets);
    print!("{}", format_flow_report(&flows));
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
    #[cfg(target_os = "macos")]
    let ifaces = wirefin_capture::list_live_interfaces()?;
    #[cfg(not(target_os = "macos"))]
    let ifaces = wirefin_capture::default_interfaces();

    for iface in ifaces {
        let kind = if iface.is_loopback { "loopback" } else { "net" };
        println!("{:<12} [{}] {}", iface.name, kind, iface.label);
    }
    Ok(())
}

fn run_capture(
    iface: &str,
    duration_secs: u64,
    filter: &str,
    out: Option<&PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (iface, duration_secs, filter, out);
        return Err("native live capture is currently implemented on macOS only".into());
    }
    #[cfg(target_os = "macos")]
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
        while Instant::now() < deadline {
            let batch = source.poll_batch(256);
            if batch.is_empty() {
                thread::sleep(Duration::from_millis(20));
            } else {
                packets.extend(batch);
            }
        }
        source.stop();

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

fn run_mcp(stdio: bool, file: Option<&PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    if !stdio {
        return Err("currently only --stdio transport is supported".into());
    }
    let mut server = McpServer::new();
    if let Some(path) = file {
        let bytes = fs::read(path)?;
        let packets = read_capture(&bytes)?;
        server.load_packets(path.display().to_string(), &packets);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    server.run_stdio(stdin.lock(), stdout.lock())?;
    Ok(())
}
