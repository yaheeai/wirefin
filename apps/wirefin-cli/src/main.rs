use std::fs;
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use wirefin_analyzer::{
    analyze_packets, build_demo_packets, format_flow_report, read_capture, write_pcapng,
};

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
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Inspect { path } => run_inspect(&path),
        Commands::GenFixture { output } => run_gen_fixture(&output),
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
