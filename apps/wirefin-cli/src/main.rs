use clap::Parser;

/// Wirefin — 会话链优先的网络抓包与排障工具。
#[derive(Debug, Parser)]
#[command(name = "wirefin", version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    println!(
        "Wirefin {} 命令行骨架已就绪；抓包与解析命令将在后续里程碑接入。",
        env!("CARGO_PKG_VERSION")
    );
}
