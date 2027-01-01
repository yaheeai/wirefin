<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wirefin-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/wirefin-lockup-light.svg">
    <img alt="Wirefin" src="assets/brand/wirefin-lockup-light.svg" height="60">
  </picture>
</p>

<p align="center">
  <strong>Flow-First Network Packet Analyzer, Service Call Topology, Deep Dissector &amp; AI/MCP Workbench</strong>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-007AFF.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B%20(Edition%202024)-orange.svg">
  <img alt="Safe Rust" src="https://img.shields.io/badge/unsafe__code-forbid-28A745.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-555555.svg">
  <img alt="MCP Tools" src="https://img.shields.io/badge/MCP-19%20Tools%20(stdio%20%2B%20HTTP)-7C3AED.svg">
</p>

---

**Wirefin** is a native desktop and CLI network analyzer built from scratch in **Rust + GPUI**, enforcing `#![forbid(unsafe_code)]` across all protocol parsers, TCP stream reassembly, TLS/TLCP decryption, service topology & distributed trace engines, MCP/AI engines, and desktop UI (with targeted low-level FFI isolated strictly inside `wirefin-capture` for OS `libpcap`/`wpcap` bindings and `wirefin-ebpf` for Linux `bpf()` syscalls).

Instead of dumping thousands of flat packets into an overwhelming table, Wirefin reconstructs traffic into **correlated flow chains, cross-flow distributed traces, and orthogonal service/node call topologies** — tracing **DNS → TCP → TLS/TLCP → L7 transactions → APM waterfalls → multi-host topology graphs** across both local and multi-node remote SSH captures — while exposing the exact same deep forensic engine to **AI coding agents via MCP** and an autonomous built-in AI assistant.

<p align="center">
  <img alt="Wirefin Desktop Workbench" src="assets/screenshots/workbench-dark.jpg" width="100%">
</p>
<p align="center">
  <img alt="Wirefin Multi-Node Hybrid Service Call Topology" src="assets/screenshots/topology-dark.jpg" width="100%">
  <br>
  <sub>Multi-node flow workbench with AI root-cause analysis &amp; hybrid service topology captured in <a href="fixtures/demo-topology.pcapng"><code>fixtures/demo-topology.pcapng</code></a></sub>
</p>

## Key Capabilities

- **Flow-Chain-First Dual-View Workbench**
  - **Left Pane**: Group flows flat, by service, or by process, with automatic upstream DNS/SIP/RTP correlation, pinning, and a hybrid **Tab-Chip Display Filter** bar (full Wireshark syntax with parentheses, `and`/`or`/`not`, `in { ... }`, live capture autocomplete, and one-click troubleshooting templates).
  - **Center Pane**: Switch between **Packet Timeline** and **L7 Transaction** views with draggable resizable columns (double-click to reset), lightweight bracket rails grouping request/response pairs, role-based Request/Response direction arrows, latency color coding (`<100ms` / `100–500ms` / `≥500ms`), and one-click *Hide Pure ACK*.
  - **Right Pane**: Progressive L7→L1 protocol tree (core & anomaly fields upfront, one-click expand/collapse secondary fields), bounded scrollable JSON/SQL/Headers/Protobuf payload viewer, and synchronized Hex+ASCII across raw frames, reassembled TCP streams, and decrypted plaintext.
  - **Flexible Workspace**: Drag-and-drop split panes, append extra `.pcap`/`.pcapng` files as additional capture nodes, inline compact *Reset Filter* pill, pop-out floating AI window, live status-bar throughput / SSH return bandwidth indicator, refined light/dark themes (high-contrast selection, de-duplicated borders, dual-encoded status indicators per [docs/UI_DESIGN_SPEC.md](docs/UI_DESIGN_SPEC.md)), and bilingual UI (English / Simplified Chinese).
- **Unified Service/Node Call Topology & Distributed Trace Workbench (`⌘⇧N` / `Ctrl+Shift+N`)**
  - **Orthogonal Multi-Node Topology Engine**: Automatically aggregates captured traffic into **Service**, **Host**, or **Hybrid** (multi-node swimlane) views with rounded-corner Manhattan channel routing, distributed port anchors, inter-lane horizontal gutters + outer right vertical bus (zero overlap across headers), dynamic column spacing, ALAP horizontal balancing, and compact full-IPv4 health cards.
  - **Unified `Topology | Trace` Modal**: Resizable from all 8 edges and maximizable in one window (opened from the TitleBar **Topology** button next to **AI** or **Tools → Topology & Trace…**). Jump in place from edge drawers straight into associated Trace waterfalls, or back to a Trace-scoped topology.
  - **Passive Discovery, Non-Destructive DNS & Root-Cause Drawers**: Extracts **W3C `traceparent`/`tracestate` & `baggage`**, **Zipkin `X-B3-*`/`b3`**, **SkyWalking `sw8`** (`caller → target`), **Jaeger**, **AWS X-Ray**, **`X-Request-Id`**, **Kafka RecordBatch v2 headers**, **SQL `sqlcommenter`**, **SIP `Call-ID`**, and passive **OTLP `service.name`** + span-chain service inference. Includes inline idle-gap attribution (`≥2ms`), same-host time-window correlation for headless **MySQL / PostgreSQL / Oracle / Redis / DNS / Kafka** calls, a strictly DNS-only **Include DNS** overlay (preserving top-N business slots + 8 DNS bonus slots with frozen core column depth), clickable root-cause anomaly drawers, folded low-frequency node groups (`Other Nodes`) with progressive expansion, multi-select capture-node scope dropdown, native macOS trackpad `PinchEvent` + cursor-anchored `Ctrl/Cmd+Wheel` zoom, dual-vantage clock-skew sync, and one-click **Mermaid** export.
- **Mixed Multi-Channel Capture (Local + Multi-SSH), Multi-NIC & Encrypted Vault**
  - **Zero-Deployment Multi-Host Sessions**: Combine **Local + multiple remote Linux/Unix SSH hosts** in one `820×580` master-detail capture modal without installing any remote agent or opening an interactive shell. Supports **multi-interface checkboxes** on both local and remote hosts (`dumpcap` multi-`-i`, or sibling `tcpdump` threads sharing a node label with delta byte accounting), `~/.ssh/config`, `ssh-agent`, identity keys, and full **Jump Host (ProxyJump)** credentials.
  - **Dedup, Concurrent Auto Re-Probe & `AES-256-GCM` Vault**: Validates `(user, host, port)` duplicates, stores up to **32 saved hosts** with persisted `verified` state and local `ssh_vault.enc` credential encryption (`HKDF-SHA256 + AES-256-GCM`, `0600` permissions, cleaned automatically on host removal), silently re-probes saved hosts in the background on modal open (max 3 concurrent workers, `30s` cooldown), and provides one-click **Test All** and **Test & Save** actions alongside dual-encoded status dots (`Pending` / `Testing` / `Ready` / `Error`).
  - **High-Traffic Hardening, Low-Bandwidth Tuning & Single-Node Fault Isolation**: `4096`-batch drain loop + off-thread adaptive `analyze_packets` throttling (`450ms / 1100ms / 2000ms`) prevent main-thread frame drops under load. Remote SSH streams automatically enable transport compression (`-o Compression=yes`), `nice -n 10`, anti-echo BPF exclusions (with `not (tcp and port {ssh_port})` fallback when `$SSH_CONNECTION` is absent), `128B` / `256B` / `2KB` / `64KB` snaplen presets, and a workspace-style focus-popover BPF autocomplete & template picker (shared with local capture). If one host drops, siblings keep capturing seamlessly with a dismissible disconnect banner and one-click **Reconnect**.
- **Swarm Mode (`wirefin-probe`) — Opt-In KB/s Edge Dissection & Fleet Management (`⌘⇧P` / `Ctrl+Shift+P`)**
  - **Edge Dissection with KB/s Bandwidth**: Disabled by default (`Swarm Mode (Probe)` inside Remote SSH Capture; normal local/SSH/eBPF capture works without it). Runs a pure-safe-Rust (`#![forbid(unsafe_code)]`) static Linux probe (`wirefin-probe`) as the current SSH user to dissect L7 / Trace / Topology right on the server and stream `gzip`-compressed flow deltas over a duplex `WFP1` SSH channel—cutting multi-host return traffic down to **KB/s** without losing analytical fidelity.
  - **Bounded Memory & On-Demand Raw Packet Fetch**: Automatically adapts to host free RAM (`/proc/meminfo`) across `Auto` / `Anomaly` / `Full` / `Events` ring modes with hard memory caps (`15–50 MB` packet ring, `8192` LRU flows), `oom_score_adj=+1000`, and `nice -n 10`. Click **Fetch Raw** on any flow to pull its full packets & Hex+ASCII from the remote ring buffer on demand.
  - **Rootless Install & Dedicated Fleet Manager**: Open **Tools → Swarm Mode…** (`⌘⇧P` / `Ctrl+Shift+P`, or **Settings → Swarm Mode**) to inspect bundled `x86_64` / `aarch64` probe binaries and check, install, upgrade, or uninstall `wirefin-probe` across saved SSH hosts (automatically falling back to `$HOME/.local/bin/wirefin-probe` when non-root without `sudo`, or running ephemerally in `/dev/shm` with auto-cleanup on stop).
- **Opt-In Keyless HTTPS Decryption via Linux eBPF uprobe**
  - Disabled by default inside Remote SSH Capture (`HTTPS Decrypt (eBPF)`). Dynamically extracts TLS 1.2/1.3 session keys from **OpenSSL `1.1.1–3.5.x` / BoringSSL** (auto-detecting exact minor versions with per-version BPF config maps and Docker overlayfs `/proc/<pid>/root` penetration) and **Go TLS** (including `x86_64` ABI-accurate stripped binaries via `.gopclntab`) over the same SSH channel, feeding plaintext straight back into all L7 dissectors.
  - **Fast RAM-Only `/dev/shm` Injection (~0.5s)**: Reuses remote probes when present, or streams Wirefin's self-contained static `musl` CO-RE probe (`wirefin-ebpf`, bundled for `x86_64` and `aarch64` inside every desktop installer) over a single compressed SSH stdin pipe into `/dev/shm` RAM with zero disk writes—showing live hook/key counters in the status bar and automatically detaching and deleting on stop, disconnect, or safety timeout (`2m` / `5m` / `10m`).
- **11 Enterprise L7 Dissectors + Routing/Control Plane + TLS/TLCP Decryption**
  - Full TCP/UDP stream reassembly feeding structured transaction parsers alongside 13+ routing & control-plane dissectors (see protocol matrix below).
  - Supports `SSLKEYLOGFILE`, embedded PCAPNG Decryption Secrets Blocks (DSB), Linux eBPF live key extraction, and Chinese GM **TLCP** (`SM2` static key / `SM4-CBC` / `SM4-GCM`) with automatic secondary L7 dissection.
- **Dual-Mode MCP Server (19 Forensic, Trace, Topology & Live-Capture Tools)**
  - **Zero-Port `stdio` Mode**: Spawned on demand by your AI client without opening the desktop app; supports offline `.pcap/.pcapng` analysis, cross-flow trace waterfalls (`list_traces`, `get_trace_waterfall`), **service/node call topology** (`get_service_topology`), and **headless live packet capture** (`list_interfaces`, `capture_live`, `start_capture`, `stop_capture`).
  - **Loopback-Only `Streamable HTTP` Mode**: Strictly bound to `127.0.0.1` / `::1` (rejects `0.0.0.0`), with `Host`/`Origin` DNS-rebinding defense and optional Bearer Token; shares live desktop captures and decrypted TLS/TLCP plaintext in real time.
  - **One-Click Client Onboarding**: Built-in detection, config preview, and install/uninstall for **DeepSeek Harness (DSH)**, **Claude Code**, **Cursor**, **Codex**, **Gemini CLI**, **Antigravity**, and **Claude Desktop**, plus [scripts/install-mcp.sh](scripts/install-mcp.sh).
- **Autonomous Built-In AI Assistant, Enterprise Redaction & Local Audit Trail**
  - Supports **OpenAI**, **Anthropic**, **Gemini**, and **OpenAI Responses** APIs alongside locally installed CLI agents, with auto-collapsing thought/tool traces, flow dragging / `#flow_id` references, and autonomous local read-only tool calls.
  - Built-in `SecretRedactor` strips tokens, PEM private keys, cloud API keys, DB/Redis credentials, and validated PII across both AI prompts and MCP tool/hex responses, backed by local `0600`-permission auto-rotated NDJSON audit logs (`audit.jsonl` & `wirefin.log.jsonl`).

## Live capture and optional local history

On macOS the route recommendation is read-only. Select a tunnel, a physical interface or both. A packet may appear on both sides of the tunnel. The live preview retains up to 8192 recent frames and 2048 per flow. Preview skips are counted separately from kernel and queue drops.

Disk history is **off by default**. With capture stopped, enable it in Settings to retain local and SSH frames in an **unencrypted** rolling file (100 MB by default, 1–2048 MB). Use the status bar to browse, filter or export retained frames. Shrinking the limit evicts the oldest frames. Disabling stops writes and keeps the file. Clear history before disabling to remove its contents.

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
| **Kafka** | Wire protocol v0–v12 request/response framing, CorrelationId pairing, ApiKey, Topic/Partition & RecordBatch v2 trace header decoding |
| **Oracle TNS** | TNS Connect/Data/Redirect packets, nested descriptors, SQL extraction & `ORA-xxxxx` error diagnostics |
| **Distributed Tracing (APM)** | W3C `traceparent`/`tracestate`/`baggage`, Zipkin `X-B3-*`/`b3`, SkyWalking `sw8` (`caller → target`), Jaeger, AWS X-Ray, `X-Request-Id`, Kafka headers, SQL `sqlcommenter`, passive OTLP `service.name` & SIP `Call-ID` cross-flow waterfalls |
| **Service / Node Call Topology** | Orthogonal `Service` / `Host` / `Hybrid` multi-node swimlanes, health/latency/traffic coloring, non-destructive DNS overlay, dual-vantage clock-skew sync, root-cause anomaly drawers, folded low-freq nodes & Mermaid export |
| **TLS 1.2 / 1.3 & TLCP** | Handshake/SNI/ALPN/Cipher analysis, `SSLKEYLOGFILE`, PCAPNG DSB, Linux eBPF uprobe live decryption (OpenSSL `1.1.1–3.5.x` / Go TLS / Docker overlayfs), GM TLCP (`SM2` / `SM4-CBC` / `SM4-GCM`) + secondary L7 parsing |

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
- **Bundled Linux Probes (`wirefin-ebpf` & `wirefin-probe` for `x86_64` / `aarch64`)**: Every macOS, Windows, and Linux installer already bundles both static Linux eBPF TLS probes and optional Swarm Mode (`wirefin-probe`) binaries for zero-config `/dev/shm` injection or one-click installation via **Settings → Swarm Mode** (to `/usr/local/bin` with root/sudo or `$HOME/.local/bin` as a regular user). Standalone probe binaries are also attached to GitHub Releases for manual offline deployment.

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

Wirefin exposes **19 MCP tools** covering capture, trace & topology forensics (`open_capture`, `get_capture_summary`, `list_flows`, `get_flow_timeline`, `get_flow_transactions`, `search_payloads`, `get_expert_findings`, `get_packet_layers`, `get_packet_hex`, `follow_stream`, `get_dns_correlations`, `compare_flows`, `list_traces`, `get_trace_waterfall`, `get_service_topology`) and **headless live capture** (`list_interfaces`, `capture_live`, `start_capture`, `stop_capture`).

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

# List distributed Trace IDs or render a cross-flow call waterfall with network overlay
wirefin trace fixtures/demo.pcapng [--format sw8] [--errors] [--json]
wirefin trace fixtures/demo.pcapng "<trace-id>" [--json]

# Build service/host/hybrid call topology (text / json / mermaid)
wirefin topology fixtures/demo.pcapng [--granularity service|host|hybrid] [--only-anomalies] [--include-dns] [--trace "<trace-id>"] [--max-nodes 24] [--format text|json|mermaid]

# Follow reassembled stream (json / text / hex)
wirefin follow fixtures/demo.pcapng 2 --format json

# List local or remote SSH interfaces & capture live traffic (optionally with Linux eBPF TLS decryption)
wirefin interfaces [--ssh root@10.0.0.10 --ssh-jump bastion]
wirefin capture --iface en0 --duration 10 --out live.pcapng
wirefin capture --ssh root@10.0.0.10 --iface any --snaplen 2048 --duration 15 --out remote.pcapng
wirefin capture --ssh root@10.0.0.10 --ebpf-tls --ebpf-target nginx --duration 15 --out decrypted.pcapng

# Inspect local structured security audit logs (NDJSON, 0600 permissions)
wirefin audit [--limit 30] [--json] [--path]
```

## Desktop Keyboard Shortcuts

| Category | macOS | Windows / Linux | Action |
| :--- | :--- | :--- | :--- |
| File & Capture | `⌘O` | `Ctrl+O` | Open capture file (`.pcap` / `.pcapng`) |
| File & Capture | `⌘R` | `Ctrl+R` | Start / stop live capture |
| File & Capture | `⌘I` / `⌘⇧R` | `Ctrl+I` / `Ctrl+Shift+R` | Local interface & BPF picker / Remote SSH capture |
| File & Capture | `⌘⇧E` / `⌘⌥E` | `Ctrl+Shift+E` / `Ctrl+Alt+E` | Export selected flow / filtered flows |
| File & Capture | `⌘⇧W` | `Ctrl+Shift+W` | Clear current capture |
| View & Navigation | `⌘F` / `/` | `Ctrl+F` / `/` | Focus filter & display-filter bar |
| View & Navigation | `P` | `P` | Pin / unpin selected flow |
| View & Navigation | `⌘⇧S` / `⌘⇧D` | `Ctrl+Shift+S` / `Ctrl+Shift+D` | Collapse/expand phases / toggle timeline format |
| View & Navigation | `⌘⇧T` / `T` | `Ctrl+Shift+T` / `T` | Toggle light / dark theme |
| View & Navigation | `⌘⇧0` | `Ctrl+Shift+0` | Reset workspace layout |
| Deep Analysis | `⌘⇧N` | `Ctrl+Shift+N` | Unified Service/Node Call Topology & Trace Workbench |
| Deep Analysis | `⌘⇧F` / `⌘⇧Y` | `Ctrl+Shift+F` / `Ctrl+Shift+Y` | Follow Stream / Distributed Trace List & Waterfall |
| Deep Analysis | `⌘⇧X` / `⌘⇧G` / `⌘⇧L` | `Ctrl+Shift+X` / `Ctrl+Shift+G` / `Ctrl+Shift+L` | Expert Findings / Protocol & Endpoint Stats / TCP Trends |
| Deep Analysis | `⌘⇧K` / `⌘⇧M` / `⌘⇧P` | `Ctrl+Shift+K` / `Ctrl+Shift+M` / `Ctrl+Shift+P` | Decryption Keys (TLS/TLCP) / MCP Settings / Swarm Mode Management |
| AI & System | `⌘⇧A` / `A` | `Ctrl+Shift+A` / `A` | Show / hide AI Assistant |
| AI & System | `⌘⌥A` | `Ctrl+Alt+A` | Toggle floating / docked AI window |
| AI & System | `Enter` / `⇧Enter` | `Enter` / `Shift+Enter` | Send AI prompt / insert newline |
| AI & System | `⌘,` / `⌘/` | `Ctrl+,` / `Ctrl+/` | Open Settings / Keyboard Shortcuts |
| AI & System | `Esc` | `Esc` | Dismiss menus/popovers/modals, unlock Hex, or close inspector |

Single-key shortcuts (`/`, `P`, `T`, `A`) automatically pause while an input field is focused; `Esc` and `⌘`/`Ctrl` shortcuts work globally.

## Architecture

```text
crates/
  wirefin-core       Domain models, display-filter, selection state & local NDJSON audit/app logger
  wirefin-protocol   Zero-copy L1–L7 parsers, TCP reassembly, HPACK/HTTP2, 11 L7 + routing dissectors, trace headers & TLS/TLCP crypto
  wirefin-analyzer   .pcap / .pcapng (with DSB secrets) I/O, flow-chain aggregation, trace_graph.rs, topology.rs & diagnostics
  wirefin-capture    Cross-platform local capture (feature-gated), zero-deployment SSH streaming, /dev/shm eBPF & WFP1 probe orchestration
  wirefin-probe      Optional pure-safe-Rust static Linux edge-dissection probe (WFP1 duplex gzip deltas, bounded ring buffer, on-demand raw fetch)
  wirefin-ebpf       Self-contained static Linux CO-RE eBPF uprobe TLS key-extraction probe (OpenSSL 1.1.1–3.5.x / Go TLS / overlayfs)
  wirefin-ai         Secret & PII redaction, multi-turn streaming HTTP/CLI runners, tool-calling loop & session store
  wirefin-mcp        Dual-mode MCP Server (stdio + loopback-only Streamable HTTP, 19 tools) & client installer
apps/
  wirefin-desktop    Native GPUI desktop workbench (topology_view.rs, ssh_vault.rs, trace waterfalls, multi-SSH/eBPF capture, floating AI)
  wirefin-cli        CLI binary (inspect / txs / search / expert / trace / topology / follow / interfaces / capture / mcp / audit)
scripts/
  build-ebpf.sh         Cross-arch static Linux CO-RE eBPF probe builder
  build-probe.sh        Cross-arch static Linux musl wirefin-probe builder
  install-mcp.sh        One-click wirefin CLI linker & multi-client MCP installer
  package-macos-app.sh  Native macOS Wirefin.app & DMG packager
  package-linux-deb.sh  Debian/Ubuntu/Kylin/UOS .deb package builder
docs/                UI design spec & implementation plan
fixtures/            Deterministic sample captures (demo.pcapng & demo-topology.pcapng)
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
- **AI & MCP Data Boundary**: When you invoke the built-in AI assistant or MCP tools, `SecretRedactor` strips common `Authorization` headers, cookies, JWTs, PEM keys, cloud API keys, database/Redis credentials, hex-level secret matches, and validated PII before output. However, heuristic redaction **cannot guarantee 100% coverage of custom application secrets**—for strictly confidential production captures (especially with TLS/eBPF decryption enabled), keep cloud AI disabled or route exclusively to a local/self-hosted model (e.g., Ollama or an internal gateway).
- **Local Config, Encrypted SSH Vault & Audit Logs**: Settings, provider profiles, saved multi-host SSH entries (up to 32 hosts), and auto-rotated `0600`-permission NDJSON logs (`audit.jsonl`, `wirefin.log.jsonl`) are stored strictly locally under your OS config directory (`~/Library/Application Support/wirefin/` on macOS, `%APPDATA%\wirefin\` on Windows, `~/.config/wirefin/` on Linux). In the desktop app, saved SSH/sudo/jump-host passwords are encrypted at rest in `ssh_vault.enc` using `HKDF-SHA256 + AES-256-GCM` with per-entry random 96-bit nonces, label-bound AAD, and a local 256-bit master key (`ssh_vault.key`, both written atomically with `0600` permissions on Unix) and are deleted automatically when the host is removed. For AI API keys, prefer environment variable references (e.g., `$OPENAI_API_KEY`).

## Security

To report a security vulnerability (such as a parser crash or capture privilege issue), please see [SECURITY.md](SECURITY.md).

## Authorized Use Notice

Wirefin provides raw packet capture, remote SSH capture, Linux eBPF uprobe TLS key extraction, and TLS/TLCP decryption capabilities intended **strictly for authorized network troubleshooting, software development, education, and security research on hosts and networks you own or have explicit permission to inspect**. Users are solely responsible for complying with all applicable laws and organizational policies.

## License & Third-Party Notices

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE) (copyright and trademark terms), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (open-source dependency licenses including GPUI, Lucide Icons, and MPL-2.0 disclosures).
