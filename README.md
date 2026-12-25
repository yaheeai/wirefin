<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wirefin-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/wirefin-lockup-light.svg">
    <img alt="Wirefin" src="assets/brand/wirefin-lockup-light.svg" height="60">
  </picture>
</p>

<p align="center">
  <strong>Flow-First Network Packet Analyzer, Deep Protocol Dissector &amp; AI/MCP Troubleshooting Workbench</strong>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-007AFF.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B%20(Edition%202024)-orange.svg">
  <img alt="Safe Rust" src="https://img.shields.io/badge/unsafe__code-forbid-28A745.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-555555.svg">
  <img alt="MCP Tools" src="https://img.shields.io/badge/MCP-16%20Tools%20(stdio%20%2B%20HTTP)-7C3AED.svg">
</p>

---

**Wirefin** is a native desktop and CLI network analyzer built from scratch in **Rust + GPUI**, enforcing `#![forbid(unsafe_code)]` across all protocol parsers, TCP stream reassembly, TLS/TLCP decryption, MCP/AI engines, and desktop UI (with targeted FFI isolated strictly inside `wirefin-capture` for OS `libpcap`/`wpcap` bindings).

Instead of dumping thousands of flat packets into an overwhelming table, Wirefin reconstructs traffic into **correlated flow chains** — tracing **DNS → TCP → TLS/TLCP → L7 transactions** along a bidirectional timeline with transaction bracket rails, latency hotspots, retransmissions, protocol errors, and connection break points — while exposing the exact same deep forensic engine to **AI coding agents via MCP** and an autonomous built-in AI assistant.

<p align="center">
  <img alt="Wirefin Desktop Workbench" src="assets/screenshots/workbench-dark.jpg" width="100%">
</p>

## Key Capabilities

- **Flow-Chain-First Dual-View Workbench**
  - **Left Pane**: Group flows flat, by service, or by process, with automatic upstream DNS correlation, pinning, and display-filter autocomplete (`ip.addr ==`, `tcp.port ==`, protocol & error filters).
  - **Center Pane**: Switch between **Packet Timeline** and **L7 Transaction** views with lightweight bracket rails grouping request/response pairs, directional arrows, latency color coding (`<100ms` / `100–500ms` / `≥500ms`), and one-click *Hide Pure ACK*.
  - **Right Pane**: L7→L1 protocol tree, structured JSON/SQL/Headers/Protobuf payload viewer, and synchronized Hex+ASCII across raw frames, reassembled TCP streams, and decrypted plaintext.
  - **Flexible Workspace**: Drag-and-drop split panes, pop-out floating AI window, full light/dark themes, and bilingual UI (English / Simplified Chinese).
- **9 Enterprise L7 Deep Dissectors**
  - Full TCP stream reassembly feeding structured transaction parsers (see protocol matrix below).
- **TLS 1.2/1.3 & GM TLCP Decryption + Secondary Dissection**
  - Supports `SSLKEYLOGFILE`, embedded PCAPNG Decryption Secrets Blocks (DSB), and Chinese GM **TLCP** (`SM2` static key / `SM4-CBC` / `SM4-GCM`). Decrypted plaintext automatically flows back into all 9 L7 dissectors.
- **Dual-Mode MCP Server (16 Forensic & Live-Capture Tools)**
  - **Zero-Port `stdio` Mode**: Spawned on demand by your AI client without opening the desktop app; supports both offline `.pcap/.pcapng` analysis and **headless live packet capture** (`list_interfaces`, `capture_live`, `start_capture`, `stop_capture`).
  - **Loopback-Only `Streamable HTTP` Mode**: Strictly bound to `127.0.0.1` / `::1` (rejects `0.0.0.0`), with `Host`/`Origin` DNS-rebinding defense and optional Bearer Token; shares live desktop captures and decrypted TLS/TLCP plaintext in real time.
  - **One-Click Client Onboarding**: Built-in detection, config preview, and install/uninstall for **DeepSeek Harness (DSH)**, **Claude Code**, **Cursor**, **Codex**, **Gemini CLI**, **Antigravity**, and **Claude Desktop**, plus [scripts/install-mcp.sh](scripts/install-mcp.sh).
- **Autonomous Built-In AI Assistant**
  - Supports **OpenAI**, **Anthropic**, **Gemini**, and **OpenAI Responses** APIs alongside locally installed CLI agents.
  - Streams reasoning/thought chains, strips secrets before upload, lets you drag flows/requests or reference `#flow_id`, and autonomously invokes local read-only forensic tools to pinpoint root causes.

## Supported Protocols & Decryption

| Layer / Protocol | Deep Dissection & Analysis Features |
| :--- | :--- |
| **HTTP/1.1** | Full TCP reassembly, `chunked` decoding, `gzip`/`deflate` decompression, JSON / Form / Multipart body viewer, request–response pairing & RTT |
| **HTTP/2** | Complete RFC 7541 HPACK header decompression, stream multiplexing, frame decoding & transaction correlation |
| **gRPC / Protobuf** | Length-prefixed framing, gRPC status & message extraction, schema-less heuristic Protobuf field decoding |
| **WebSocket** | Frame opcode decoding, masking/unmasking, fragmented message reassembly & UTF-8 / JSON preview |
| **SIP / SDP** | Port-agnostic RFC 3261 & RFC 4566 (+ GB/T 28181) over UDP/TCP/TLS, `Call-ID` + `CSeq` pairing, SDP media/codec tree, cross-flow dialog correlation & error/retransmit diagnostics |
| **RTP / RTCP / PS** | SDP-correlated UDP & RFC 4571 `TCP/RTP/AVP` media stream detection (incl. GB/T 28181 MPEG-PS / H.264), SSRC attribution, packet loss & jitter stats |
| **Routing & Control Plane** | **OSPFv2/v3**, **BGP-4** (OPEN/UPDATE/NOTIFICATION/AS_PATH/NLRI), **IS-IS** (IEEE 802.3 LLC + TLVs), **BFD**, **VRRP**, **EIGRP**, **GRE**, **IPsec ESP/AH**, **PIM**, **LLDP**, **STP/RSTP**, **ICMP/ICMPv6**, **IGMP**, **ARP** |
| **L1–L4 & DNS / TLS Forensics** | Frame protocol stack, MAC OUI vendors, VLAN PCP/DEI, ARP, IPv4 DF/MF/Fragment/DSCP·ECN/checksum, TCP Relative Seq/Ack/Options (MSS/WScale/SACK/TS)/iRTT/Bytes-in-Flight, ICMP MTU, DNS `SRV`/`NAPTR`/`CNAME`, TLS `JA3` & X.509 certificate summary |
| **Redis** | RESP2 & RESP3 command/response pairing, pipelining correlation, error detection & latency tracking |
| **MySQL** | Client/server packet reassembly, SQL queries, prepared statements, result-set metadata & `ERR_Packet` diagnostics |
| **PostgreSQL** | Simple Query & Extended Query (`Parse` / `Bind` / `Execute` / `Sync`) reconstruction, SQL extraction & `ErrorResponse` fields |
| **Kafka** | Wire protocol v0–v12 request/response framing, CorrelationId pairing, ApiKey & Topic/Partition decoding |
| **Oracle TNS** | TNS Connect/Data/Redirect packets, nested descriptors, SQL extraction & `ORA-xxxxx` error diagnostics |
| **TLS 1.2 / 1.3 & TLCP** | Handshake/SNI/ALPN/Cipher analysis, `SSLKEYLOGFILE` & PCAPNG DSB decryption, GM TLCP (`SM2` / `SM4-CBC` / `SM4-GCM`) decryption + secondary L7 parsing |

## Installation

### Option 1: Download Prebuilt Releases

Download the latest archive for your platform from **[GitHub Releases](https://github.com/yaheeai/wirefin/releases)**:

- **macOS (Apple Silicon `arm64` & Intel `x86_64`)**: Download `Wirefin-v*-macos-<arch>.dmg` and drag `Wirefin.app` into `/Applications` (subsequent in-app updates automatically replace `Wirefin.app` in place and relaunch with no manual dragging). Portable `.tar.gz` archives with standalone `wirefin` CLI are also provided.
  > **macOS First-Launch Note (Unsigned Open-Source Build)**
  > Prebuilt open-source releases are currently ad-hoc signed without Apple notarization. If macOS Gatekeeper reports *"Wirefin is damaged and can't be opened"* or blocks launch, remove the quarantine attribute once:
  > ```bash
  > xattr -cr /Applications/Wirefin.app
  > ```
  > For live capture without `sudo` on macOS, install BPF permissions (`ChmodBPF` or `wirefin` in-app setup guide).
- **Windows (`x86_64`)**: Run `Wirefin-v*-windows-x86_64-setup.exe` for one-click installation (Start Menu, desktop shortcut, automatic `PATH` for `wirefin` CLI, and `.pcap`/`.pcapng` file association), or extract the portable `wirefin-v*-x86_64-pc-windows-msvc.zip`.
  > **Windows SmartScreen & Live Capture Requirement (Npcap)**
  > - **Unsigned Installer Notice**: Prebuilt open-source Windows binaries are currently unsigned. If Windows Defender SmartScreen shows *"Windows protected your PC"*, verify the file hash against `SHA256SUMS.txt` (`certutil -hashfile Wirefin-*-setup.exe SHA256`) and choose **More info → Run anyway**.
  > - **Npcap Driver**: Offline `.pcap` / `.pcapng` inspection requires **no driver**. For live packet capture, install **[Npcap](https://npcap.com/#download)** once (skip if Wireshark or Nmap is already installed). Wirefin loads native `<System32>\Npcap\wpcap.dll` directly—default installation works out of the box without WinPcap API-compatible mode; leave *"Restrict Npcap driver's access to Administrators only"* unchecked if you want non-admin live capture.
- **Linux (`amd64` & `arm64`)**: Install `wirefin-v*-linux-<arch>.deb` (`sudo apt install ./wirefin-*.deb`) on Debian/Ubuntu/Kylin/UOS, or extract the portable `wirefin-v*-<arch>-unknown-linux-gnu.tar.gz`.
  > **Linux Non-Root Live Capture (`setcap`)**
  > Offline `.pcap` / `.pcapng` inspection works out of the box. For live capture without `sudo`, ensure `libpcap` is installed (handled automatically by the `.deb` package) and grant `CAP_NET_RAW` + `CAP_NET_ADMIN` once:
  > ```bash
  > sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/wirefin-desktop /usr/bin/wirefin
  > ```
  > *(Replace the paths with your extracted binary locations when using the portable `.tar.gz`.)*

### Option 2: Build from Source

Requires **Rust `1.100+`** (Edition 2024). If you have both Homebrew Rust and `rustup` installed on macOS, make sure to invoke the `rustup` stable toolchain:

```bash
git clone https://github.com/yaheeai/wirefin.git
cd wirefin

export RUSTC="$(rustup which --toolchain stable rustc)"
export CARGO="$(rustup which --toolchain stable cargo)"
export RUSTDOC="$(rustup which --toolchain stable rustdoc)"

# Run the full workspace test suite
"$CARGO" test --workspace

# Build release Desktop app & CLI
"$CARGO" build --release -p wirefin-desktop -p wirefin-cli

# Launch Desktop directly
./target/release/wirefin-desktop
```

To package a native macOS application bundle (`target/release/Wirefin.app`) with app icon and `Info.plist`:

```bash
./scripts/package-macos-app.sh
open target/release/Wirefin.app
```

## MCP Server & AI Agent Integration

Wirefin exposes **16 MCP tools** covering capture inspection (`open_capture`, `get_capture_summary`, `list_flows`, `get_flow_timeline`, `get_flow_transactions`, `search_payloads`, `get_expert_findings`, `get_packet_layers`, `get_packet_hex`, `follow_stream`, `get_dns_correlations`, `compare_flows`) and **headless live capture** (`list_interfaces`, `capture_live`, `start_capture`, `stop_capture`).

### One-Click Installation Script

```bash
# Link the wirefin CLI and register stdio MCP across detected AI clients
./scripts/install-mcp.sh

# Or register both zero-port stdio ("wirefin") and live loopback HTTP ("wirefin-live")
./scripts/install-mcp.sh --both

# Check registration status across installed clients
wirefin mcp status
```

Supported clients for automatic detection & config generation (also available in **Settings → MCP Server**):
- **DeepSeek Harness (DSH)** (`~/.dsh/profiles/desktop/cordis.patch.yml`)
- **Claude Code** / **Cursor** / **Codex** / **Gemini CLI** / **Antigravity** / **Claude Desktop**

### Running MCP Manually

```bash
# Mode 1: Zero-port stdio (on-demand subprocess, works without opening Desktop)
wirefin mcp --stdio
wirefin mcp --stdio --file fixtures/demo.pcapng

# Mode 2: Loopback-only Streamable HTTP (strictly 127.0.0.1 / ::1)
wirefin mcp --http 127.0.0.1:17890
wirefin mcp --http 127.0.0.1:17890 --token "<your-secret-token>"
```

## CLI Quickstart

```bash
# Inspect flows, protocol breakdown, or emit machine-readable JSON
wirefin inspect fixtures/demo.pcapng [--protocol http] [--errors] [--json]

# Extract decoded L7 transactions (JSON / SQL / Protobuf / errors / latency)
wirefin txs fixtures/demo.pcapng --flow 2 [--json]

# Deep search across URLs, SQL, Redis keys, Kafka topics, ORA errors & JSON bodies
wirefin search fixtures/demo.pcapng "orders" [--json]

# Ranked network & L7 expert diagnostics
wirefin expert fixtures/demo.pcapng [--severity error] [--json]

# Follow reassembled stream (json / text / hex)
wirefin follow fixtures/demo.pcapng 2 --format json

# List network interfaces & capture live traffic
wirefin interfaces
wirefin capture --iface en0 --duration 10 --out live.pcapng
```

## Desktop Keyboard Shortcuts

| Category | macOS | Windows / Linux | Action |
| :--- | :--- | :--- | :--- |
| File & Capture | `⌘O` | `Ctrl+O` | Open capture file (`.pcap` / `.pcapng`) |
| File & Capture | `⌘R` | `Ctrl+R` | Start / stop live capture |
| File & Capture | `⌘I` | `Ctrl+I` | Choose interface & BPF filter |
| File & Capture | `⌘⇧E` / `⌘⌥E` | `Ctrl+Shift+E` / `Ctrl+Alt+E` | Export selected flow / filtered flows |
| File & Capture | `⌘⇧W` | `Ctrl+Shift+W` | Clear current capture |
| View & Navigation | `⌘F` / `/` | `Ctrl+F` / `/` | Focus filter & display-filter bar |
| View & Navigation | `P` | `P` | Pin / unpin selected flow |
| View & Navigation | `⌘⇧S` / `⌘⇧D` | `Ctrl+Shift+S` / `Ctrl+Shift+D` | Collapse/expand phases / toggle timeline format |
| View & Navigation | `⌘⇧T` / `T` | `Ctrl+Shift+T` / `T` | Toggle light / dark theme |
| View & Navigation | `⌘⇧0` | `Ctrl+Shift+0` | Reset workspace layout |
| Deep Analysis | `⌘⇧F` / `⌘⇧X` | `Ctrl+Shift+F` / `Ctrl+Shift+X` | Follow Stream / Expert Findings |
| Deep Analysis | `⌘⇧G` / `⌘⇧L` | `Ctrl+Shift+G` / `Ctrl+Shift+L` | Protocol & Endpoint Stats / TCP Trends |
| Deep Analysis | `⌘⇧K` / `⌘⇧M` | `Ctrl+Shift+K` / `Ctrl+Shift+M` | Import Decryption Keys (TLS/TLCP) / MCP Settings |
| AI & System | `⌘⇧A` / `A` | `Ctrl+Shift+A` / `A` | Show / hide AI Assistant |
| AI & System | `⌘⌥A` | `Ctrl+Alt+A` | Toggle floating / docked AI window |
| AI & System | `Enter` / `⇧Enter` | `Enter` / `Shift+Enter` | Send AI prompt / insert newline |
| AI & System | `⌘,` / `⌘/` | `Ctrl+,` / `Ctrl+/` | Open Settings / Keyboard Shortcuts |
| AI & System | `Esc` | `Esc` | Dismiss menus/popovers/modals, unlock Hex, or close inspector |

Single-key shortcuts (`/`, `P`, `T`, `A`) automatically pause while an input field is focused; `Esc` and `⌘`/`Ctrl` shortcuts work globally.

## Architecture

```text
crates/
  wirefin-core       Domain models, display-filter & selection state machine
  wirefin-protocol   Zero-copy L1–L7 parsers, TCP reassembly, HPACK/HTTP2, 9 L7 dissectors, TLS/TLCP crypto
  wirefin-analyzer   .pcap / .pcapng (with DSB secrets) I/O, flow-chain aggregation, phase splitting & diagnostics
  wirefin-capture    Cross-platform packet capture & replay abstraction
  wirefin-ai         Secret redaction, multi-turn streaming HTTP/CLI runners, tool-calling loop & session store
  wirefin-mcp        Dual-mode MCP Server (stdio + loopback-only Streamable HTTP, 16 tools) & client installer
apps/
  wirefin-desktop    Native GPUI desktop workbench (resizable panes, floating AI assistant, settings)
  wirefin-cli        CLI binary (inspect / txs / search / expert / follow / interfaces / capture / mcp)
scripts/
  install-mcp.sh     One-click wirefin CLI linker & multi-client MCP installer
  package-macos-app.sh  Native macOS Wirefin.app bundle packager
docs/                UI design spec & implementation plan
fixtures/            Deterministic sample capture (demo.pcapng)
```

## Documentation

- [Desktop UI Design & Engineering Spec](docs/UI_DESIGN_SPEC.md)
- [Architecture & Phased Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Protocol Dissector Contribution Guide](CONTRIBUTING_PROTOCOLS.md)

## Contributing

Contributions are welcome — especially new L7 protocol dissectors, Windows/Linux capture backends, and real-world anonymized `.pcapng` regression fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CONTRIBUTING_PROTOCOLS.md](CONTRIBUTING_PROTOCOLS.md) to get started.

## Privacy, Network Activity & Local Data

- **Zero Telemetry**: Wirefin collects **no** analytics, telemetry, crash reports, or user identifiers.
- **Automatic Update Checks (Only Default Outbound Request)**: By default, the desktop app checks `https://api.github.com/repos/yaheeai/wirefin/releases/latest` 2 seconds after launch and every 4 hours thereafter (the update host can see your IP address and request headers). You can disable automatic checks or point to a private internal update feed under **Settings → About**.
- **AI Assistant Data Boundary**: When you invoke the built-in AI assistant, redacted flow summaries, protocol fields, and payload excerpts are sent to the LLM API endpoint or local CLI agent you configured. Built-in heuristic redaction strips common `Authorization` headers, cookies, JWTs, API tokens, and database credentials, but **cannot guarantee 100% coverage of custom application secrets**—for strictly confidential production captures, keep AI disabled or route exclusively to a local/self-hosted model (e.g., Ollama or an internal gateway).
- **Local Config & Credentials**: Settings and provider profiles are stored locally as JSON under your OS config directory (`~/Library/Application Support/wirefin/` on macOS, `%APPDATA%\wirefin\` on Windows, `~/.config/wirefin/` on Linux). To avoid storing API keys in plaintext on disk, reference environment variables (e.g., `$OPENAI_API_KEY`) instead of pasting raw keys.

## Security

To report a security vulnerability (such as a parser crash or capture privilege issue), please see [SECURITY.md](SECURITY.md).

## Authorized Use Notice

Wirefin provides raw packet capture and TLS/TLCP decryption capabilities intended **strictly for authorized network troubleshooting, software development, education, and security research on networks you own or have explicit permission to inspect**. Users are solely responsible for complying with all applicable laws and organizational policies.

## License & Third-Party Notices

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE) (copyright and trademark terms), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (open-source dependency licenses including GPUI, Lucide Icons, and MPL-2.0 disclosures).
