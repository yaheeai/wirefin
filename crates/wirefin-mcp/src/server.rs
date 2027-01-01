//! Headless MCP stdio/HTTP server exposing 15 forensic tools + 4 optional live capture tools.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use wirefin_ai::{SecretRedactor, build_flow_digest};
use wirefin_analyzer::{
    TopologyGranularity, TopologyOptions, analyze_packets, build_service_topology,
    build_trace_waterfall_with_clock_offsets, estimate_dual_vantage_clock_offsets,
    is_auto_inferred_trace_id, list_all_traces_with_clock_offsets, read_capture_with_secrets,
    write_pcapng,
};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use wirefin_capture::{
    CaptureConfig, CaptureStatus, LibpcapSource, PacketSource, list_live_interfaces,
};
use wirefin_capture::{PermissionState, check_capture_permission, default_interfaces};
use wirefin_core::{
    AppProto, DecodedPacket, Direction, FlowChain, FlowId, LayerLevel, PacketId, RawPacket,
    Severity,
};
use wirefin_protocol::{
    DecodedPayload, ProtocolMessageSide, ProtocolTransaction, ReassembledStream,
    StreamDissectOutput, TxSeverity, dissect_protocol_streams, reassemble_flow_streams,
    truncate_preview,
};

use crate::json::{JsonValue, json_quote, parse_json};

/// Read-only forensic MCP tool names (always exposed, including GUI-embedded servers).
pub const READONLY_TOOL_NAMES: [&str; 15] = [
    "open_capture",
    "get_capture_summary",
    "list_flows",
    "get_flow_timeline",
    "get_flow_transactions",
    "search_payloads",
    "get_expert_findings",
    "get_packet_layers",
    "get_packet_hex",
    "follow_stream",
    "get_dns_correlations",
    "compare_flows",
    "list_traces",
    "get_trace_waterfall",
    "get_service_topology",
];

/// Headless live capture MCP tool names (disabled when server is read-only / GUI-managed).
pub const LIVE_CAPTURE_TOOL_NAMES: [&str; 4] = [
    "list_interfaces",
    "capture_live",
    "start_capture",
    "stop_capture",
];

/// All 19 canonical MCP tool names exposed when live capture is enabled.
pub const TOOL_NAMES: [&str; 19] = [
    "open_capture",
    "get_capture_summary",
    "list_flows",
    "get_flow_timeline",
    "get_flow_transactions",
    "search_payloads",
    "get_expert_findings",
    "get_packet_layers",
    "get_packet_hex",
    "follow_stream",
    "get_dns_correlations",
    "compare_flows",
    "list_traces",
    "get_trace_waterfall",
    "get_service_topology",
    "list_interfaces",
    "capture_live",
    "start_capture",
    "stop_capture",
];

const DEFAULT_BPF_FILTER: &str = "not port 5353";
const CAPTURE_POLL_BATCH: usize = 256;
const CAPTURE_POLL_SLEEP: Duration = Duration::from_millis(25);

/// Default/max bounds for tool outputs to keep MCP & LLM contexts bounded.
const DEFAULT_FLOW_LIMIT: usize = 50;
const MAX_FLOW_LIMIT: usize = 200;
const DEFAULT_TIMELINE_PACKETS: usize = 120;
const DEFAULT_TX_LIMIT: usize = 20;
const MAX_TX_LIMIT: usize = 100;
const DEFAULT_SEARCH_LIMIT: usize = 20;
const MAX_SEARCH_LIMIT: usize = 50;
const DEFAULT_FINDINGS_LIMIT: usize = 40;
const MAX_FINDINGS_LIMIT: usize = 100;
const DEFAULT_HEX_BYTES: usize = 2048;
const MAX_HEX_BYTES: usize = 8192;
const DEFAULT_STREAM_CHARS: usize = 16000;
const MAX_STREAM_CHARS: usize = 32000;
const MAX_PAYLOAD_SIDE_CHARS: usize = 4000;

#[derive(Debug)]
struct ActiveCaptureHandle {
    thread: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    packets: Arc<Mutex<Vec<RawPacket>>>,
    error: Arc<Mutex<Option<String>>>,
    iface: String,
    bpf_filter: String,
    started_at: Instant,
    save_path: Option<String>,
}

impl ActiveCaptureHandle {
    fn packet_count(&self) -> usize {
        self.packets.lock().map(|p| p.len()).unwrap_or(0)
    }

    fn elapsed_ms(&self) -> f64 {
        round_ms(self.started_at.elapsed().as_secs_f64() * 1000.0)
    }

    fn stop_and_take_packets(
        mut self,
    ) -> (
        String,
        String,
        f64,
        Option<String>,
        Vec<RawPacket>,
        Option<String>,
    ) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let elapsed_ms = self.elapsed_ms();
        let packets = self
            .packets
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        let capture_error = self.error.lock().ok().and_then(|mut g| g.take());
        (
            std::mem::take(&mut self.iface),
            std::mem::take(&mut self.bpf_filter),
            elapsed_ms,
            self.save_path.take(),
            packets,
            capture_error,
        )
    }
}

impl Drop for ActiveCaptureHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Stateful headless MCP server operating over an in-memory analyzed capture.
#[derive(Debug)]
pub struct McpServer {
    pub source_label: Option<String>,
    pub flows: Vec<FlowChain>,
    pub redactor: SecretRedactor,
    /// Optional pre-decrypted outbound/inbound plaintext streams + cipher name injected by Desktop GUI.
    pub decrypted_streams: HashMap<FlowId, (ReassembledStream, ReassembledStream, Option<String>)>,
    /// Whether headless live capture tools (`list_interfaces`, `capture_live`, `start_capture`, `stop_capture`) are enabled.
    pub allow_live_capture: bool,
    active_capture: Option<ActiveCaptureHandle>,
}

impl Default for McpServer {
    fn default() -> Self {
        Self {
            source_label: None,
            flows: Vec::new(),
            redactor: SecretRedactor::default(),
            decrypted_streams: HashMap::new(),
            allow_live_capture: false,
            active_capture: None,
        }
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder to enable or disable headless live capture tools on this server.
    pub fn with_live_capture(mut self, allow: bool) -> Self {
        self.allow_live_capture = allow;
        self
    }

    /// Enables or disables headless live capture tools on this server.
    pub fn set_allow_live_capture(&mut self, allow: bool) {
        self.allow_live_capture = allow;
    }

    /// Loads raw packets directly into memory (used by tests and GUI bridge).
    pub fn load_packets(&mut self, label: impl Into<String>, packets: &[RawPacket]) {
        self.source_label = Some(label.into());
        self.flows = analyze_packets(packets);
        self.decrypted_streams.clear();
    }

    /// Directly loads already-analyzed flows without reparsing raw packets.
    pub fn load_flows(&mut self, label: impl Into<String>, flows: Vec<FlowChain>) {
        self.source_label = Some(label.into());
        self.flows = flows;
        self.decrypted_streams.clear();
    }

    /// Injects pre-decrypted TLS/TLCP bidirectional plaintext streams for a flow.
    pub fn set_decrypted_stream(
        &mut self,
        flow_id: FlowId,
        outbound: ReassembledStream,
        inbound: ReassembledStream,
        cipher: Option<String>,
    ) {
        self.decrypted_streams
            .insert(flow_id, (outbound, inbound, cipher));
    }

    /// Parses `args_json` (empty/whitespace treated as `{}`) and dispatches directly to a tool.
    pub fn call_tool_direct(&mut self, name: &str, args_json: &str) -> Result<String, String> {
        let trimmed = args_json.trim();
        let parsed = if trimmed.is_empty() {
            parse_json("{}")?
        } else {
            parse_json(trimmed)?
        };
        self.dispatch_tool(name, Some(&parsed))
    }

    /// Performs deep L7 protocol stream/datagram dissection for a flow (using decrypted streams if available).
    pub fn deep_dissect_flow(&self, flow: &FlowChain) -> StreamDissectOutput {
        if let Some((out, inp, _cipher)) = self.decrypted_streams.get(&flow.id) {
            let alpn_h2 = flow_hints_h2(flow);
            dissect_protocol_streams(out, inp, "https", alpn_h2)
        } else {
            let streams = reassemble_flow_streams(flow);
            dissect_protocol_streams(&streams.outbound, &streams.inbound, "http", false)
        }
    }

    /// Runs the blocking line-delimited JSON-RPC 2.0 loop on `input` / `output`.
    pub fn run_stdio(&mut self, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
        for line in input.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            if let Some(reply) = self.handle_line(&line) {
                writeln!(output, "{reply}")?;
                output.flush()?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 request line (or batch array). Returns `None` for notifications.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let req = match parse_json(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(json_rpc_error(
                    "null",
                    -32700,
                    &format!("parse error: {err}"),
                ));
            }
        };
        match req {
            JsonValue::Array(items) => {
                if items.is_empty() {
                    return Some(json_rpc_error(
                        "null",
                        -32600,
                        "invalid request: empty batch",
                    ));
                }
                let mut replies = Vec::new();
                for item in items {
                    if let Some(reply) = self.handle_json_value(&item) {
                        replies.push(reply);
                    }
                }
                if replies.is_empty() {
                    None
                } else {
                    Some(format!("[{}]", replies.join(",")))
                }
            }
            JsonValue::Object(_) => self.handle_json_value(&req),
            _ => Some(json_rpc_error(
                "null",
                -32600,
                "invalid request: expected JSON object",
            )),
        }
    }

    fn handle_json_value(&mut self, req: &JsonValue) -> Option<String> {
        if req.as_object().is_none() {
            return Some(json_rpc_error(
                "null",
                -32600,
                "invalid request: expected JSON object",
            ));
        }
        let id = req.get("id").map(JsonValue::to_json);
        let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let params = req.get("params");

        // Notifications omit `id` and expect no response.
        let id_str = id?;

        match method {
            "initialize" => Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"wirefin-mcp\",\"version\":\"0.1.0\"}}}}}}"
            )),
            "ping" => Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{}}}}"
            )),
            "tools/list" => Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"tools\":{}}}}}",
                tools_list_json(self.allow_live_capture)
            )),
            "tools/call" => Some(self.handle_tool_call(&id_str, params)),
            other => Some(json_rpc_error(
                &id_str,
                -32601,
                &format!("method not found: {other}"),
            )),
        }
    }

    fn handle_tool_call(&mut self, id_str: &str, params: Option<&JsonValue>) -> String {
        let Some(name) = params
            .and_then(|p| p.get("name"))
            .and_then(JsonValue::as_str)
        else {
            return json_rpc_error(id_str, -32602, "missing tool name");
        };
        let args = params.and_then(|p| p.get("arguments"));
        let started = Instant::now();
        let redaction = if self.redactor.enabled { "on" } else { "off" };

        match self.dispatch_tool(name, args) {
            Ok(text) => {
                let elapsed_ms = format!("{:.1}", started.elapsed().as_secs_f64() * 1000.0);
                wirefin_core::audit::audit_event(
                    "mcp.tool.call",
                    wirefin_core::LogLevel::Info,
                    &format!("MCP tool '{name}' succeeded"),
                    &[
                        ("tool", name),
                        ("status", "ok"),
                        ("redaction", redaction),
                        ("elapsed_ms", &elapsed_ms),
                    ],
                );
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":false}}}}",
                    json_quote(&text)
                )
            }
            Err(msg) => {
                let elapsed_ms = format!("{:.1}", started.elapsed().as_secs_f64() * 1000.0);
                wirefin_core::audit::audit_event(
                    "mcp.tool.call",
                    wirefin_core::LogLevel::Warn,
                    &format!("MCP tool '{name}' failed"),
                    &[
                        ("tool", name),
                        ("status", "error"),
                        ("redaction", redaction),
                        ("elapsed_ms", &elapsed_ms),
                    ],
                );
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}}}",
                    json_quote(&msg)
                )
            }
        }
    }

    fn dispatch_tool(&mut self, name: &str, args: Option<&JsonValue>) -> Result<String, String> {
        if LIVE_CAPTURE_TOOL_NAMES.contains(&name) && !self.allow_live_capture {
            return Err(
                "Live capture tools are disabled on this read-only server. Enable headless capture explicitly with --allow-capture."
                    .to_string(),
            );
        }
        match name {
            "open_capture" => self.tool_open_capture(args),
            "get_capture_summary" => self.tool_get_capture_summary(),
            "list_flows" => self.tool_list_flows(args),
            "get_flow_timeline" => self.tool_get_flow_timeline(args),
            "get_flow_transactions" => self.tool_get_flow_transactions(args),
            "search_payloads" => self.tool_search_payloads(args),
            "get_expert_findings" => self.tool_get_expert_findings(args),
            "get_packet_layers" => self.tool_get_packet_layers(args),
            "get_packet_hex" => self.tool_get_packet_hex(args),
            "follow_stream" => self.tool_follow_stream(args),
            "get_dns_correlations" => self.tool_get_dns_correlations(args),
            "compare_flows" => self.tool_compare_flows(args),
            "list_traces" => self.tool_list_traces(args),
            "get_trace_waterfall" => self.tool_get_trace_waterfall(args),
            "get_service_topology" => self.tool_get_service_topology(args),
            "list_interfaces" => self.tool_list_interfaces(),
            "capture_live" => self.tool_capture_live(args),
            "start_capture" => self.tool_start_capture(args),
            "stop_capture" => self.tool_stop_capture(args),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    // -------------------------------------------------------------------------
    // Tool 1: open_capture
    // -------------------------------------------------------------------------
    fn tool_open_capture(&mut self, args: Option<&JsonValue>) -> Result<String, String> {
        let path = args
            .and_then(|a| a.get("path"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing required argument: path".to_string())?;
        let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
        let data = read_capture_with_secrets(&bytes)
            .map_err(|e| format!("failed to parse capture '{path}': {e}"))?;
        let packet_count = data.packets.len();
        let secret_count = data.tls_keylog_secrets.len();
        self.load_packets(path.to_string(), &data.packets);
        let file_name = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        let flow_count_str = self.flows.len().to_string();
        let pkt_count_str = packet_count.to_string();
        wirefin_core::audit::audit_event(
            "mcp.capture.open",
            wirefin_core::LogLevel::Info,
            &format!("Opened capture '{file_name}'"),
            &[
                ("file", file_name),
                ("flows", &flow_count_str),
                ("packets", &pkt_count_str),
            ],
        );

        let mut proto_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut error_count = 0usize;
        for flow in &self.flows {
            *proto_counts.entry(flow.app_proto.label()).or_insert(0) += 1;
            if flow.severity == Severity::Error {
                error_count += 1;
            }
        }
        let breakdown = if proto_counts.is_empty() {
            "none".to_string()
        } else {
            proto_counts
                .iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut msg = format!(
            "Loaded {path}: {packet_count} packets reconstructed into {} flows (protocols: {breakdown}; errors: {error_count}).",
            self.flows.len()
        );
        if secret_count > 0 {
            let _ = write!(
                msg,
                " Extracted {secret_count} embedded TLS keylog secret(s) from PCAPNG DSB."
            );
        }
        Ok(self.redactor.redact_text(&msg))
    }

    // -------------------------------------------------------------------------
    // Tool 2: get_capture_summary
    // -------------------------------------------------------------------------
    fn tool_get_capture_summary(&self) -> Result<String, String> {
        let mut proto_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_packets = 0usize;
        let mut error_flows = 0usize;
        let mut warn_flows = 0usize;

        for flow in &self.flows {
            total_packets += flow.packet_count();
            *proto_counts
                .entry(flow.app_proto.label().to_string())
                .or_insert(0) += 1;
            match flow.severity {
                Severity::Error => error_flows += 1,
                Severity::Warn => warn_flows += 1,
                Severity::Ok => {}
            }
        }

        let mut by_dur: Vec<&FlowChain> = self.flows.iter().collect();
        by_dur.sort_by(|a, b| {
            b.duration_ms()
                .partial_cmp(&a.duration_ms())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let top_slowest_flows: Vec<Value> = by_dur
            .into_iter()
            .take(5)
            .map(|f| {
                json!({
                    "id": f.id.0,
                    "proto": f.app_proto.label(),
                    "capture_node": f.capture_node.as_deref().map(|s| self.redactor.redact_text(s)),
                    "service": self.redactor.redact_text(&f.service_name),
                    "title": self.redactor.redact_text(&f.title),
                    "duration_ms": round_ms(f.duration_ms()),
                    "packets": f.packet_count(),
                })
            })
            .collect();

        let error_flow_list: Vec<Value> = self
            .flows
            .iter()
            .filter(|f| {
                matches!(f.severity, Severity::Error | Severity::Warn) || f.flag_text.is_some()
            })
            .take(15)
            .map(|f| {
                json!({
                    "id": f.id.0,
                    "proto": f.app_proto.label(),
                    "severity": severity_label(f.severity),
                    "capture_node": f.capture_node.as_deref().map(|s| self.redactor.redact_text(s)),
                    "service": self.redactor.redact_text(&f.service_name),
                    "title": self.redactor.redact_text(&f.title),
                    "flag": f.flag_text.as_deref().map(|s| self.redactor.redact_text(s)),
                    "duration_ms": round_ms(f.duration_ms()),
                })
            })
            .collect();

        let mut summary = json!({
            "source": self.redactor.redact_text(self.source_label.as_deref().unwrap_or("none")),
            "total_flows": self.flows.len(),
            "total_packets": total_packets,
            "error_flows": error_flows,
            "warn_flows": warn_flows,
            "protocol_counts": proto_counts,
            "top_slowest_flows": top_slowest_flows,
            "error_flow_list": error_flow_list,
        });
        if let Some(ref cap) = self.active_capture
            && let Some(obj) = summary.as_object_mut()
        {
            obj.insert(
                "active_capture".to_string(),
                json!({
                    "iface": self.redactor.redact_text(&cap.iface),
                    "bpf_filter": cap.bpf_filter,
                    "packets_captured": cap.packet_count(),
                    "elapsed_sec": round_ms(cap.started_at.elapsed().as_secs_f64()),
                    "save_path": cap.save_path,
                }),
            );
        }
        serde_json::to_string_pretty(&summary).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 3: list_flows
    // -------------------------------------------------------------------------
    fn tool_list_flows(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let only_errors = args
            .and_then(|a| a.get("only_errors"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let protocol_filter = args
            .and_then(|a| a.get("protocol"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let filter = args
            .and_then(|a| a.get("query"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let trace_id_filter = args
            .and_then(|a| a.get("trace_id"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let node_filter = args
            .and_then(|a| a.get("node"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let sort_by = args
            .and_then(|a| a.get("sort_by"))
            .and_then(JsonValue::as_str)
            .unwrap_or("time")
            .to_ascii_lowercase();
        let limit = parse_bounded_limit(args, "limit", DEFAULT_FLOW_LIMIT, MAX_FLOW_LIMIT);

        let text_filter = if filter.is_empty() {
            None
        } else {
            Some(wirefin_core::FlowFilter {
                search_text: filter.clone(),
                ..Default::default()
            })
        };

        let auto_trace_flow_ids: Option<HashSet<FlowId>> =
            trace_id_filter.as_deref().and_then(|tid| {
                if is_auto_inferred_trace_id(tid) {
                    let extra_txs = self.collect_decrypted_txs();
                    let clock_offsets = estimate_dual_vantage_clock_offsets(&self.flows);
                    let ids = build_trace_waterfall_with_clock_offsets(
                        &self.flows,
                        tid,
                        &extra_txs,
                        true,
                        (!clock_offsets.is_empty()).then_some(&clock_offsets),
                    )
                    .map(|wf| {
                        wf.flow_ids
                            .into_iter()
                            .chain(wf.spans.into_iter().map(|s| s.flow_id))
                            .collect()
                    })
                    .unwrap_or_default();
                    Some(ids)
                } else {
                    None
                }
            });

        let mut matched: Vec<&FlowChain> = self
            .flows
            .iter()
            .filter(|flow| {
                if only_errors && flow.severity != Severity::Error {
                    return false;
                }
                if let Some(ref proto) = protocol_filter
                    && !flow_matches_protocol(flow, proto)
                {
                    return false;
                }
                if let Some(ref tid) = trace_id_filter {
                    let trace_matched = match auto_trace_flow_ids {
                        Some(ref ids) => ids.contains(&flow.id),
                        None => flow.has_trace_id(tid),
                    };
                    if !trace_matched {
                        return false;
                    }
                }
                if node_filter.is_some() || text_filter.is_some() {
                    // Match source labels exactly as exposed to the client.
                    let node = self
                        .redactor
                        .redact_text(flow.capture_node.as_deref().unwrap_or_default());
                    if let Some(ref nf) = node_filter
                        && !node.to_ascii_lowercase().contains(nf)
                    {
                        return false;
                    }
                    if let Some(ref tf) = text_filter {
                        if !tf.matches_with_node(flow, &node) {
                            return false;
                        }
                    }
                }
                true
            })
            .collect();

        match sort_by.as_str() {
            "duration" => matched.sort_by(|a, b| {
                b.duration_ms()
                    .partial_cmp(&a.duration_ms())
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            "packets" => matched.sort_by_key(|f| std::cmp::Reverse(f.packet_count())),
            "errors" => matched.sort_by_key(|f| (severity_rank(f.severity), f.start_ns)),
            _ => matched.sort_by_key(|f| (f.start_ns, f.id.0)),
        }

        if matched.is_empty() {
            return Ok("No flows match the current filter.".to_string());
        }

        let total_matched = matched.len();
        let mut out = String::new();
        for flow in matched.into_iter().take(limit) {
            let flag = flow.flag_text.as_deref().unwrap_or("-");
            let proc_str = flow
                .process
                .as_ref()
                .map(|p| format!(" | proc={}", p.name))
                .unwrap_or_default();
            let trace_str = flow
                .primary_trace()
                .map(|t| format!(" | trace={}:{}", t.format.code(), t.short_id()))
                .unwrap_or_default();
            let node_str = flow
                .capture_node
                .as_deref()
                .map(|n| format!(" | node={}", self.redactor.redact_text(n)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "#{} [{}] {} {} | {} | {:.1}ms | {} pkts | flag={}{}{}{node_str}",
                flow.id.0,
                flow.app_proto.label(),
                self.redactor.redact_text(&flow.service_name),
                self.redactor.redact_text(&flow.title),
                flow.key.server,
                flow.duration_ms(),
                flow.packet_count(),
                self.redactor.redact_text(flag),
                self.redactor.redact_text(&proc_str),
                self.redactor.redact_text(&trace_str),
            );
        }
        if total_matched > limit {
            let _ = writeln!(
                out,
                "... ({} more flows omitted; limit={limit})",
                total_matched - limit
            );
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Tool 4: get_flow_timeline
    // -------------------------------------------------------------------------
    fn tool_get_flow_timeline(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let flow = self.find_flow(args, "flow_id")?;
        let hide_pure_ack = args
            .and_then(|a| a.get("hide_pure_ack"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let max_packets = parse_bounded_limit_with_alias(
            args,
            "max_packets",
            "limit",
            DEFAULT_TIMELINE_PACKETS,
            1000,
        );

        let mut out = build_flow_digest(flow, &self.redactor);

        if flow.app_proto != AppProto::Dns
            && let Some(dns_corr) = self.find_dns_for_client_flow(flow).into_iter().next()
        {
            let _ = writeln!(
                out,
                "DNS Correlation: Flow #{} query='{}' -> [{}] (dns_latency={:.1}ms)",
                dns_corr.dns_flow_id,
                self.redactor.redact_text(&dns_corr.query),
                dns_corr.resolved_ips.join(", "),
                dns_corr.latency_ms
            );
        }

        let dissect = self.deep_dissect_flow(flow);
        if let Some(proto) = dissect.detected_protocol {
            let decrypted_tag = if self.decrypted_streams.contains_key(&flow.id) {
                " (decrypted)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "Decoded L7 Protocol: {}{decrypted_tag} | {} transaction(s)",
                proto.label(),
                dissect.transactions.len()
            );
        }

        let mut emitted = 0usize;
        let mut omitted = 0usize;
        let mut skipped_acks = 0usize;
        for stage in &flow.stages {
            for pkt in &stage.packets {
                if hide_pure_ack && is_pure_tcp_ack(pkt) {
                    skipped_acks += 1;
                    continue;
                }
                if emitted >= max_packets {
                    omitted += 1;
                    continue;
                }
                emitted += 1;
                let pair = pkt
                    .pair_id
                    .map(|p| format!(" pair={p}"))
                    .unwrap_or_default();
                let delta_ms = pkt.delta_prev_ns as f64 / 1_000_000.0;
                let lat_tag = if delta_ms >= 500.0 {
                    format!(" [SEVERE Δ{delta_ms:.1}ms]")
                } else if delta_ms >= 100.0 {
                    format!(" [SLOW Δ{delta_ms:.1}ms]")
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "  #{} +{:>6.1}ms {} {} ({}B){}{}",
                    pkt.frame_no,
                    pkt.rel_ns as f64 / 1_000_000.0,
                    pkt.direction.glyph(),
                    self.redactor.redact_text(&pkt.summary),
                    pkt.wire_len,
                    pair,
                    lat_tag
                );
            }
        }
        if skipped_acks > 0 {
            let _ = writeln!(out, "  (skipped {skipped_acks} pure TCP ACK packets)");
        }
        if omitted > 0 {
            let _ = writeln!(
                out,
                "  ... ({omitted} more packets omitted; max_packets={max_packets})"
            );
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Tool 5: get_flow_transactions
    // -------------------------------------------------------------------------
    fn tool_get_flow_transactions(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let flow = self.find_flow(args, "flow_id")?;
        let only_errors = args
            .and_then(|a| a.get("only_errors"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let query = args
            .and_then(|a| a.get("query"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let include_payloads = args
            .and_then(|a| a.get("include_payloads"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        let limit = parse_bounded_limit(args, "limit", DEFAULT_TX_LIMIT, MAX_TX_LIMIT);

        let dissect = self.deep_dissect_flow(flow);
        let decrypted = self.decrypted_streams.contains_key(&flow.id);
        let protocol_label = dissect
            .detected_protocol
            .map(|p| p.label().to_string())
            .unwrap_or_else(|| flow.app_proto.label().to_string());

        let mut txs_json = Vec::new();
        let mut total_matched = 0usize;
        for tx in &dissect.transactions {
            if only_errors && tx.severity == TxSeverity::Ok {
                continue;
            }
            if let Some(ref q) = query
                && !tx_matches_query(tx, q, &self.redactor)
            {
                continue;
            }
            total_matched += 1;
            if txs_json.len() < limit {
                txs_json.push(redacted_tx_json(tx, include_payloads, &self.redactor));
            }
        }

        let result = json!({
            "flow_id": flow.id.0,
            "protocol": protocol_label,
            "decrypted": decrypted,
            "total_transactions": dissect.transactions.len(),
            "matched_transactions": total_matched,
            "transactions": txs_json,
        });
        serde_json::to_string_pretty(&result).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 6: search_payloads
    // -------------------------------------------------------------------------
    fn tool_search_payloads(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let raw_query = args
            .and_then(|a| a.get("query"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing required argument: query".to_string())?;
        let query = raw_query.trim().to_ascii_lowercase();
        if query.is_empty() {
            return Err("query must not be empty".to_string());
        }
        let protocol_filter = args
            .and_then(|a| a.get("protocol"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let flow_id_filter = args
            .and_then(|a| a.get("flow_id"))
            .and_then(JsonValue::as_u64);
        let only_errors = args
            .and_then(|a| a.get("only_errors"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let limit = parse_bounded_limit(args, "limit", DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT);

        let mut matches = Vec::new();

        'outer: for flow in &self.flows {
            if let Some(target_fid) = flow_id_filter
                && flow.id.0 != target_fid
            {
                continue;
            }
            if let Some(ref proto) = protocol_filter
                && !flow_matches_protocol(flow, proto)
            {
                continue;
            }
            let dissect = self.deep_dissect_flow(flow);
            let mut matched_in_flow_tx = false;

            for tx in &dissect.transactions {
                if only_errors && tx.severity == TxSeverity::Ok {
                    continue;
                }
                if let Some(snippet) = find_tx_snippet(tx, &query, &self.redactor) {
                    matched_in_flow_tx = true;
                    let mut packet_ids = Vec::new();
                    if let Some(ref r) = tx.request {
                        packet_ids.extend(r.packet_ids.iter().map(|p| p.0));
                    }
                    if let Some(ref r) = tx.response {
                        for pid in &r.packet_ids {
                            if !packet_ids.contains(&pid.0) {
                                packet_ids.push(pid.0);
                            }
                        }
                    }
                    matches.push(json!({
                        "flow_id": flow.id.0,
                        "service": self.redactor.redact_text(&flow.service_name),
                        "protocol": tx.kind.label(),
                        "tx_tag": tx.tag,
                        "operation": tx.operation,
                        "target": self.redactor.redact_text(&tx.target),
                        "status": tx.status_text,
                        "severity": tx_severity_label(tx.severity),
                        "duration_ms": tx.duration_ns.map(|d| round_ms(d as f64 / 1_000_000.0)),
                        "match_snippet": self.redactor.redact_text(&truncate_preview(&snippet, 280)),
                        "packet_ids": packet_ids,
                    }));
                    if matches.len() >= limit {
                        break 'outer;
                    }
                }
            }

            // Fallback: search packet summaries and L7 fields when no transaction matched.
            if !matched_in_flow_tx {
                for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
                    if only_errors && pkt.direction != Direction::Error {
                        continue;
                    }
                    if let Some(snippet) = find_packet_snippet(pkt, &query, &self.redactor) {
                        matches.push(json!({
                            "flow_id": flow.id.0,
                            "service": self.redactor.redact_text(&flow.service_name),
                            "protocol": flow.app_proto.label(),
                            "tx_tag": format!("pkt#{}", pkt.frame_no),
                            "operation": pkt.direction.glyph(),
                            "target": self.redactor.redact_text(&flow.title),
                            "status": if pkt.direction == Direction::Error { "ERROR" } else { "OK" },
                            "severity": if pkt.direction == Direction::Error { "error" } else { "ok" },
                            "duration_ms": round_ms(pkt.rel_ns as f64 / 1_000_000.0),
                            "match_snippet": self.redactor.redact_text(&truncate_preview(&snippet, 280)),
                            "packet_ids": [pkt.id.0],
                        }));
                        if matches.len() >= limit {
                            break 'outer;
                        }
                    }
                }
            }
        }

        serde_json::to_string_pretty(&matches).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 7: get_expert_findings
    // -------------------------------------------------------------------------
    fn tool_get_expert_findings(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let severity_filter = args
            .and_then(|a| a.get("severity"))
            .and_then(JsonValue::as_str)
            .unwrap_or("all")
            .to_ascii_lowercase();
        let protocol_filter = args
            .and_then(|a| a.get("protocol"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let limit = parse_bounded_limit(args, "limit", DEFAULT_FINDINGS_LIMIT, MAX_FINDINGS_LIMIT);

        let mut findings: Vec<(u8, Value)> = Vec::new();

        for flow in &self.flows {
            if let Some(ref proto) = protocol_filter
                && !flow_matches_protocol(flow, proto)
            {
                continue;
            }
            let svc = self.redactor.redact_text(&flow.service_name);

            // Stage break events (TCP RST, Rejected, Timeout, TLS Fatal Alert).
            for stage in &flow.stages {
                if let Some(ref brk) = stage.break_event {
                    findings.push((
                        0,
                        json!({
                            "severity": "error",
                            "category": "break_event",
                            "flow_id": flow.id.0,
                            "protocol": flow.app_proto.label(),
                            "service": svc,
                            "stage": stage.title,
                            "summary": self.redactor.redact_text(&brk.summary),
                            "rel_ms": round_ms(brk.rel_ns as f64 / 1_000_000.0),
                        }),
                    ));
                }

                for pkt in &stage.packets {
                    // Packet Error / Retransmission markers.
                    match pkt.direction {
                        Direction::Error => {
                            findings.push((
                                0,
                                json!({
                                    "severity": "error",
                                    "category": "packet_error",
                                    "flow_id": flow.id.0,
                                    "packet_id": pkt.id.0,
                                    "protocol": flow.app_proto.label(),
                                    "service": svc,
                                    "summary": self.redactor.redact_text(&pkt.summary),
                                    "rel_ms": round_ms(pkt.rel_ns as f64 / 1_000_000.0),
                                }),
                            ));
                        }
                        Direction::Retransmission => {
                            findings.push((
                                1,
                                json!({
                                    "severity": "warn",
                                    "category": "retransmission",
                                    "flow_id": flow.id.0,
                                    "packet_id": pkt.id.0,
                                    "protocol": flow.app_proto.label(),
                                    "service": svc,
                                    "summary": self.redactor.redact_text(&pkt.summary),
                                    "rel_ms": round_ms(pkt.rel_ns as f64 / 1_000_000.0),
                                }),
                            ));
                        }
                        _ => {}
                    }

                    // High inter-packet latency.
                    let delta_ms = pkt.delta_prev_ns as f64 / 1_000_000.0;
                    if delta_ms >= 500.0 {
                        findings.push((
                            0,
                            json!({
                                "severity": "error",
                                "category": "high_latency",
                                "flow_id": flow.id.0,
                                "packet_id": pkt.id.0,
                                "protocol": flow.app_proto.label(),
                                "service": svc,
                                "summary": format!("Severe latency spike +{delta_ms:.1}ms at #{}", pkt.frame_no),
                                "delta_ms": round_ms(delta_ms),
                            }),
                        ));
                    } else if delta_ms >= 100.0 {
                        findings.push((
                            1,
                            json!({
                                "severity": "warn",
                                "category": "high_latency",
                                "flow_id": flow.id.0,
                                "packet_id": pkt.id.0,
                                "protocol": flow.app_proto.label(),
                                "service": svc,
                                "summary": format!("Latency warning +{delta_ms:.1}ms at #{}", pkt.frame_no),
                                "delta_ms": round_ms(delta_ms),
                            }),
                        ));
                    }

                    // DNS NXDOMAIN / SERVFAIL / REFUSED.
                    if flow.app_proto == AppProto::Dns {
                        let up = pkt.summary.to_ascii_uppercase();
                        if up.contains("NXDOMAIN")
                            || up.contains("SERVFAIL")
                            || up.contains("REFUSED")
                        {
                            findings.push((
                                0,
                                json!({
                                    "severity": "error",
                                    "category": "dns_error",
                                    "flow_id": flow.id.0,
                                    "packet_id": pkt.id.0,
                                    "protocol": "DNS",
                                    "service": svc,
                                    "summary": self.redactor.redact_text(&pkt.summary),
                                }),
                            ));
                        }
                    }

                    // Derived L3/L4/L7 & routing control-plane field diagnostics.
                    for layer in pkt.layers.iter() {
                        for field in &layer.fields {
                            if layer.title.starts_with("IPv4")
                                && field.name == "Header Checksum"
                                && field.value.contains("Incorrect")
                            {
                                findings.push((
                                    0,
                                    json!({
                                        "severity": "error",
                                        "category": "ipv4_checksum",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": flow.app_proto.label(),
                                        "service": svc,
                                        "summary": format!("Bad IPv4 Header Checksum: {}", field.value),
                                    }),
                                ));
                            } else if layer.title.starts_with("IPv4")
                                && field.name == "Fragment Offset"
                                && field.value.contains("Fragmented")
                            {
                                findings.push((
                                    1,
                                    json!({
                                        "severity": "warn",
                                        "category": "ipv4_fragmentation",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": flow.app_proto.label(),
                                        "service": svc,
                                        "summary": format!("IPv4 Fragmented Packet: {}", field.value),
                                    }),
                                ));
                            } else if field.name == "Certificate Validity"
                                && field.value.contains("(Expired)")
                            {
                                findings.push((
                                    0,
                                    json!({
                                        "severity": "error",
                                        "category": "tls_cert_expired",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": flow.app_proto.label(),
                                        "service": svc,
                                        "summary": format!("Expired TLS Certificate: {}", field.value),
                                    }),
                                ));
                            } else if field.name == "RTP Stream Stats"
                                && !field.value.contains("· 0 lost")
                                && field.value.contains("lost")
                            {
                                findings.push((
                                    1,
                                    json!({
                                        "severity": "warn",
                                        "category": "rtp_loss",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": flow.app_proto.label(),
                                        "service": svc,
                                        "summary": format!("RTP Media Packet Loss: {}", field.value),
                                    }),
                                ));
                            } else if layer.title.starts_with("IS-IS")
                                && ((field.name == "Flags" && field.value.contains("OL"))
                                    || (field.name == "Remaining Lifetime"
                                        && field.value.contains("Purge"))
                                    || (field.name == "P2P Three-Way Adjacency"
                                        && field.value.contains("Down")))
                            {
                                findings.push((
                                    1,
                                    json!({
                                        "severity": "warn",
                                        "category": "routing_warning",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": "IS-IS",
                                        "service": svc,
                                        "summary": format!("IS-IS Routing Warning ({}: {})", field.name, field.value),
                                    }),
                                ));
                            } else if layer.title.starts_with("VRRP")
                                && field.name == "Priority"
                                && field.value.contains("Step-Down")
                            {
                                findings.push((
                                    1,
                                    json!({
                                        "severity": "warn",
                                        "category": "routing_warning",
                                        "flow_id": flow.id.0,
                                        "packet_id": pkt.id.0,
                                        "protocol": "VRRP",
                                        "service": svc,
                                        "summary": format!("VRRP Master Step-Down ({}: {})", field.name, field.value),
                                    }),
                                ));
                            }
                        }
                    }
                }
            }

            // Deep L7 protocol anomalies across all 9 dissected protocols.
            let dissect = self.deep_dissect_flow(flow);
            for tx in &dissect.transactions {
                if tx.severity == TxSeverity::Ok {
                    continue;
                }
                let rank = if tx.severity == TxSeverity::Error {
                    0
                } else {
                    1
                };
                let sev = tx_severity_label(tx.severity);
                let detail = tx
                    .error_detail
                    .as_deref()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| tx.title());
                findings.push((
                    rank,
                    json!({
                        "severity": sev,
                        "category": "l7_protocol_error",
                        "flow_id": flow.id.0,
                        "packet_id": tx.first_packet().map(|p| p.0),
                        "protocol": tx.kind.label(),
                        "service": svc,
                        "tx_tag": tx.tag,
                        "status": tx.status_text,
                        "summary": self.redactor.redact_text(&detail),
                        "duration_ms": tx.duration_ns.map(|d| round_ms(d as f64 / 1_000_000.0)),
                    }),
                ));
            }
        }

        findings.retain(|(rank, _)| match severity_filter.as_str() {
            "error" => *rank == 0,
            "warn" => *rank == 1,
            _ => true,
        });
        findings.sort_by_key(|(rank, _)| *rank);

        let total = findings.len();
        let items: Vec<Value> = findings.into_iter().take(limit).map(|(_, v)| v).collect();
        let out = json!({
            "total_findings": total,
            "returned": items.len(),
            "findings": items,
        });
        serde_json::to_string_pretty(&out).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 8: get_packet_layers
    // -------------------------------------------------------------------------
    fn tool_get_packet_layers(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let (flow, pkt) = self.find_flow_and_packet(args)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Packet #{} ({} bytes) — {}",
            pkt.frame_no,
            pkt.wire_len,
            self.redactor.redact_text(&pkt.summary)
        );
        for layer in pkt.layers.iter() {
            let _ = writeln!(
                out,
                "{} {} [{}..{}]",
                layer.level, layer.title, layer.byte_range.start, layer.byte_range.end
            );
            for field in &layer.fields {
                let value = self.redactor.redact_header(&field.name, &field.value);
                let _ = writeln!(
                    out,
                    "  - {}: {} [{}..{}]",
                    field.name, value, field.byte_range.start, field.byte_range.end
                );
            }
        }

        let dissect = self.deep_dissect_flow(flow);
        if let Some(tx) = dissect
            .transactions
            .iter()
            .find(|t| t.contains_packet(pkt.id))
        {
            let _ = writeln!(
                out,
                "\nDecoded L7 Transaction ({} {}): {}",
                tx.kind.label(),
                tx.tag,
                self.redactor.redact_text(&tx.title())
            );
            if let Some(ref err) = tx.error_detail {
                let _ = writeln!(out, "  Error: {}", self.redactor.redact_text(err));
            }
            if let Some(ref req) = tx.request
                && req.packet_ids.contains(&pkt.id)
            {
                let preview = format_side_payload_preview(req, &self.redactor, 600);
                if !preview.is_empty() {
                    let _ = writeln!(out, "  Request Payload: {preview}");
                }
            }
            if let Some(ref resp) = tx.response
                && resp.packet_ids.contains(&pkt.id)
            {
                let preview = format_side_payload_preview(resp, &self.redactor, 600);
                if !preview.is_empty() {
                    let _ = writeln!(out, "  Response Payload: {preview}");
                }
            }
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Tool 9: get_packet_hex
    // -------------------------------------------------------------------------
    fn tool_get_packet_hex(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let (flow, pkt) = self.find_flow_and_packet(args)?;
        let source = args
            .and_then(|a| a.get("source"))
            .and_then(JsonValue::as_str)
            .unwrap_or("frame")
            .to_ascii_lowercase();
        let max_bytes = parse_bounded_limit(args, "max_bytes", DEFAULT_HEX_BYTES, MAX_HEX_BYTES);

        if source == "reassembled" {
            let (out_stream, in_stream) = self.flow_streams(flow);
            let dissect = self.deep_dissect_flow(flow);
            let mut label = format!("Packet #{} Reassembled Stream Hex", pkt.frame_no);
            let slice: &[u8] = if let Some(tx) = dissect
                .transactions
                .iter()
                .find(|t| t.contains_packet(pkt.id))
            {
                if let Some(ref req) = tx.request
                    && req.packet_ids.contains(&pkt.id)
                {
                    label = format!(
                        "Packet #{} Reassembled Request Hex ({} {} [{}..{}])",
                        pkt.frame_no,
                        tx.kind.label(),
                        tx.tag,
                        req.stream_range.0,
                        req.stream_range.1
                    );
                    safe_slice(&out_stream.bytes, req.stream_range.0, req.stream_range.1)
                } else if let Some(ref resp) = tx.response
                    && resp.packet_ids.contains(&pkt.id)
                {
                    label = format!(
                        "Packet #{} Reassembled Response Hex ({} {} [{}..{}])",
                        pkt.frame_no,
                        tx.kind.label(),
                        tx.tag,
                        resp.stream_range.0,
                        resp.stream_range.1
                    );
                    safe_slice(&in_stream.bytes, resp.stream_range.0, resp.stream_range.1)
                } else {
                    &pkt.raw_bytes
                }
            } else if pkt.direction == Direction::Inbound && !in_stream.bytes.is_empty() {
                &in_stream.bytes
            } else if !out_stream.bytes.is_empty() {
                &out_stream.bytes
            } else {
                &pkt.raw_bytes
            };

            let clipped = &slice[..slice.len().min(max_bytes)];
            let redacted_tag = if self.redactor.enabled {
                " [redacted]"
            } else {
                ""
            };
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{label}{redacted_tag} ({} of {} bytes):",
                clipped.len(),
                slice.len()
            );
            if self.redactor.enabled {
                let masked = self.redactor.redact_bytes(clipped);
                write_hex_dump(&mut out, &masked);
            } else {
                write_hex_dump(&mut out, clipped);
            }
            if slice.len() > max_bytes {
                let _ = writeln!(
                    out,
                    "... ({} more bytes truncated; max_bytes={max_bytes})",
                    slice.len() - max_bytes
                );
            }
            return Ok(out);
        }

        let clipped = &pkt.raw_bytes[..pkt.raw_bytes.len().min(max_bytes)];
        let redacted_tag = if self.redactor.enabled {
            " [redacted]"
        } else {
            ""
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Packet #{} Hex{redacted_tag} ({} bytes):",
            pkt.frame_no,
            pkt.raw_bytes.len()
        );
        if self.redactor.enabled {
            let masked = self.redactor.redact_bytes(clipped);
            write_hex_dump(&mut out, &masked);
        } else {
            write_hex_dump(&mut out, clipped);
        }
        if pkt.raw_bytes.len() > max_bytes {
            let _ = writeln!(
                out,
                "... ({} more bytes truncated; max_bytes={max_bytes})",
                pkt.raw_bytes.len() - max_bytes
            );
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Tool 10: follow_stream
    // -------------------------------------------------------------------------
    fn tool_follow_stream(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let flow = self.find_flow(args, "flow_id")?;
        let format = args
            .and_then(|a| a.get("format"))
            .and_then(JsonValue::as_str)
            .unwrap_or("text")
            .to_ascii_lowercase();
        let max_chars = parse_bounded_limit_with_alias(
            args,
            "max_chars",
            "max_bytes",
            DEFAULT_STREAM_CHARS,
            MAX_STREAM_CHARS,
        );

        let result = match format.as_str() {
            "json" => {
                let dissect = self.deep_dissect_flow(flow);
                let items: Vec<Value> = dissect
                    .transactions
                    .iter()
                    .map(|tx| redacted_tx_json(tx, true, &self.redactor))
                    .collect();
                let payload = json!({
                    "flow_id": flow.id.0,
                    "protocol": dissect.detected_protocol.map(|p| p.label()).unwrap_or(flow.app_proto.label()),
                    "decrypted": self.decrypted_streams.contains_key(&flow.id),
                    "transactions": items,
                });
                serde_json::to_string_pretty(&payload)
                    .map_err(|e| format!("json serialize error: {e}"))?
            }
            "hex" => {
                let (out_stream, in_stream) = self.flow_streams(flow);
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "=== Flow #{} Client → Server ({} bytes) ===",
                    flow.id.0,
                    out_stream.bytes.len()
                );
                let cap_bytes = (max_chars / 10).clamp(256, MAX_HEX_BYTES);
                write_hex_dump(
                    &mut out,
                    &out_stream.bytes[..out_stream.bytes.len().min(cap_bytes)],
                );
                let _ = writeln!(
                    out,
                    "=== Flow #{} Server → Client ({} bytes) ===",
                    flow.id.0,
                    in_stream.bytes.len()
                );
                write_hex_dump(
                    &mut out,
                    &in_stream.bytes[..in_stream.bytes.len().min(cap_bytes)],
                );
                out
            }
            _ => {
                let (out_stream, in_stream) = self.flow_streams(flow);
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "=== Flow #{} Stream [{}] {} ===",
                    flow.id.0,
                    flow.app_proto.label(),
                    self.redactor.redact_text(&flow.title)
                );
                if !out_stream.bytes.is_empty() {
                    let text = String::from_utf8_lossy(&out_stream.bytes);
                    let _ = writeln!(
                        out,
                        "\n--- Client → Server ({} bytes) ---\n{}",
                        out_stream.bytes.len(),
                        self.redactor.redact_text(&text)
                    );
                }
                if !in_stream.bytes.is_empty() {
                    let text = String::from_utf8_lossy(&in_stream.bytes);
                    let _ = writeln!(
                        out,
                        "\n--- Server → Client ({} bytes) ---\n{}",
                        in_stream.bytes.len(),
                        self.redactor.redact_text(&text)
                    );
                }
                if out_stream.bytes.is_empty() && in_stream.bytes.is_empty() {
                    let _ = writeln!(out, "(no reassembled TCP/decrypted stream bytes available)");
                }
                out
            }
        };

        Ok(truncate_preview(&result, max_chars))
    }

    // -------------------------------------------------------------------------
    // Tool 11: get_dns_correlations
    // -------------------------------------------------------------------------
    fn tool_get_dns_correlations(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let flow = self.find_flow(args, "flow_id")?;

        if flow.app_proto == AppProto::Dns {
            let info = extract_dns_info(flow);
            let downstream: Vec<Value> = self
                .flows
                .iter()
                .filter(|other| other.id != flow.id && other.app_proto != AppProto::Dns)
                .filter(|other| {
                    let ip_match = info
                        .resolved_ips
                        .iter()
                        .any(|ip| ip.parse::<IpAddr>().ok() == Some(other.key.server.ip));
                    let domain_match = !info.query.is_empty()
                        && (other.service_name.eq_ignore_ascii_case(&info.query)
                            || other
                                .service_name
                                .to_ascii_lowercase()
                                .contains(&info.query.to_ascii_lowercase()));
                    ip_match || domain_match
                })
                .map(|other| {
                    json!({
                        "flow_id": other.id.0,
                        "protocol": other.app_proto.label(),
                        "service": self.redactor.redact_text(&other.service_name),
                        "title": self.redactor.redact_text(&other.title),
                        "server": other.key.server.to_string(),
                        "duration_ms": round_ms(other.duration_ms()),
                        "severity": severity_label(other.severity),
                    })
                })
                .collect();

            let out = json!({
                "flow_id": flow.id.0,
                "role": "dns_flow",
                "query": self.redactor.redact_text(&info.query),
                "resolved_ips": info.resolved_ips,
                "latency_ms": round_ms(info.latency_ms),
                "downstream_flows": downstream,
            });
            return serde_json::to_string_pretty(&out)
                .map_err(|e| format!("json serialize error: {e}"));
        }

        let correlations: Vec<Value> = self
            .find_dns_for_client_flow(flow)
            .into_iter()
            .map(|c| {
                json!({
                    "dns_flow_id": c.dns_flow_id,
                    "query": self.redactor.redact_text(&c.query),
                    "resolved_ips": c.resolved_ips,
                    "dns_latency_ms": round_ms(c.latency_ms),
                    "time_before_flow_ms": round_ms(c.time_before_flow_ms),
                })
            })
            .collect();

        let mut out = json!({
            "flow_id": flow.id.0,
            "role": "client_flow",
            "service": self.redactor.redact_text(&flow.service_name),
            "server_ip": flow.key.server.ip.to_string(),
            "correlations": correlations,
        });
        if flow.app_proto == AppProto::Sip {
            let call_ids = extract_sip_call_ids(flow);
            let sibling_flows: Vec<Value> = self
                .flows
                .iter()
                .filter(|other| other.id != flow.id && other.app_proto == AppProto::Sip)
                .filter(|other| {
                    let other_cids = extract_sip_call_ids(other);
                    other_cids.iter().any(|c| call_ids.iter().any(|t| t == c))
                })
                .map(|other| {
                    json!({
                        "flow_id": other.id.0,
                        "transport": other.key.proto.to_string(),
                        "client": other.key.client.to_string(),
                        "server": other.key.server.to_string(),
                        "title": self.redactor.redact_text(&other.title),
                        "duration_ms": round_ms(other.duration_ms()),
                        "severity": severity_label(other.severity),
                    })
                })
                .collect();
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "sip_call_ids".to_string(),
                    Value::Array(call_ids.iter().cloned().map(Value::String).collect()),
                );
                obj.insert(
                    "correlated_sip_flows".to_string(),
                    Value::Array(sibling_flows),
                );
                let rtp_flows: Vec<Value> = self
                    .flows
                    .iter()
                    .filter(|other| other.id != flow.id && other.app_proto == AppProto::Rtp)
                    .filter(|other| {
                        let (linked_fid, rtp_cids) = extract_rtp_sip_links(other);
                        linked_fid == Some(flow.id)
                            || rtp_cids.iter().any(|c| call_ids.iter().any(|t| t == c))
                    })
                    .map(|other| {
                        json!({
                            "flow_id": other.id.0,
                            "transport": other.key.proto.to_string(),
                            "client": other.key.client.to_string(),
                            "server": other.key.server.to_string(),
                            "title": self.redactor.redact_text(&other.title),
                            "duration_ms": round_ms(other.duration_ms()),
                            "severity": severity_label(other.severity),
                        })
                    })
                    .collect();
                obj.insert("correlated_rtp_flows".to_string(), Value::Array(rtp_flows));
            }
        } else if flow.app_proto == AppProto::Rtp {
            let (linked_fid, rtp_cids) = extract_rtp_sip_links(flow);
            let sip_flow = linked_fid
                .and_then(|fid| self.flows.iter().find(|f| f.id == fid))
                .or_else(|| {
                    self.flows.iter().find(|other| {
                        other.app_proto == AppProto::Sip
                            && extract_sip_call_ids(other)
                                .iter()
                                .any(|c| rtp_cids.iter().any(|rc| rc == c))
                    })
                });
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "sip_call_ids".to_string(),
                    Value::Array(rtp_cids.into_iter().map(Value::String).collect()),
                );
                if let Some(sf) = sip_flow {
                    obj.insert(
                        "sip_signaling_flow".to_string(),
                        json!({
                            "flow_id": sf.id.0,
                            "transport": sf.key.proto.to_string(),
                            "title": self.redactor.redact_text(&sf.title),
                            "duration_ms": round_ms(sf.duration_ms()),
                            "severity": severity_label(sf.severity),
                        }),
                    );
                }
            }
        }
        serde_json::to_string_pretty(&out).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 12: compare_flows
    // -------------------------------------------------------------------------
    fn tool_compare_flows(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let a = self.find_flow(args, "flow_a")?;
        let b = self.find_flow(args, "flow_b")?;
        let stats_a = self.flow_compare_stats(a);
        let stats_b = self.flow_compare_stats(b);

        let mut out = String::new();
        let _ = writeln!(
            out,
            "Compare Flow #{} ({}) vs Flow #{} ({})",
            a.id.0,
            self.redactor.redact_text(&a.title),
            b.id.0,
            self.redactor.redact_text(&b.title)
        );
        let _ = writeln!(
            out,
            "- Protocol: {} vs {}",
            a.app_proto.label(),
            b.app_proto.label()
        );
        let _ = writeln!(
            out,
            "- Endpoints: {} -> {} vs {} -> {}",
            a.key.client, a.key.server, b.key.client, b.key.server
        );
        let _ = writeln!(
            out,
            "- Duration: {:.1}ms vs {:.1}ms",
            a.duration_ms(),
            b.duration_ms()
        );
        let _ = writeln!(
            out,
            "- Packets: {} vs {}",
            a.packet_count(),
            b.packet_count()
        );
        let _ = writeln!(
            out,
            "- Retransmissions: {} vs {}",
            stats_a.retransmissions, stats_b.retransmissions
        );
        let _ = writeln!(
            out,
            "- Flag: {} vs {}",
            a.flag_text.as_deref().unwrap_or("OK"),
            b.flag_text.as_deref().unwrap_or("OK")
        );
        let _ = writeln!(
            out,
            "- L7 Transactions: {} vs {}",
            stats_a.tx_count, stats_b.tx_count
        );
        let _ = writeln!(
            out,
            "- L7 Error Transactions: {} vs {}",
            stats_a.tx_errors, stats_b.tx_errors
        );
        let _ = writeln!(
            out,
            "- Avg L7 Tx Latency: {} vs {}",
            stats_a
                .avg_tx_latency_ms
                .map(|m| format!("{m:.2}ms"))
                .unwrap_or_else(|| "n/a".to_string()),
            stats_b
                .avg_tx_latency_ms
                .map(|m| format!("{m:.2}ms"))
                .unwrap_or_else(|| "n/a".to_string())
        );
        Ok(out)
    }

    fn collect_decrypted_txs(&self) -> HashMap<FlowId, Vec<ProtocolTransaction>> {
        let mut extra_txs = HashMap::new();
        for flow in &self.flows {
            if let Some((out, inp, _cipher)) = self.decrypted_streams.get(&flow.id) {
                let alpn_h2 = flow_hints_h2(flow);
                let dissected = dissect_protocol_streams(out, inp, "https", alpn_h2);
                if !dissected.transactions.is_empty() {
                    extra_txs.insert(flow.id, dissected.transactions);
                }
            }
        }
        extra_txs
    }

    // -------------------------------------------------------------------------
    // Tool 13: list_traces
    // -------------------------------------------------------------------------
    fn tool_list_traces(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let limit = parse_bounded_limit(args, "limit", DEFAULT_FLOW_LIMIT, MAX_FLOW_LIMIT);
        let format_filter = args
            .and_then(|a| a.get("format"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let only_errors = args
            .and_then(|a| a.get("only_errors"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let extra_txs = self.collect_decrypted_txs();
        let clock_offsets = estimate_dual_vantage_clock_offsets(&self.flows);
        let all = list_all_traces_with_clock_offsets(
            &self.flows,
            &extra_txs,
            (!clock_offsets.is_empty()).then_some(&clock_offsets),
        );
        let filtered: Vec<_> = all
            .into_iter()
            .filter(|t| {
                if only_errors && t.error_spans == 0 {
                    return false;
                }
                if let Some(ref fmt) = format_filter
                    && !t
                        .formats
                        .iter()
                        .any(|f| f.code() == fmt || f.label().eq_ignore_ascii_case(fmt))
                {
                    return false;
                }
                true
            })
            .collect();

        let total = filtered.len();
        let items: Vec<Value> = filtered
            .into_iter()
            .take(limit)
            .map(|t| {
                json!({
                    "trace_id": t.trace_id,
                    "formats": t.formats.iter().map(|f| f.code()).collect::<Vec<_>>(),
                    "inferred": t.inferred,
                    "avg_confidence": t.avg_confidence,
                    "has_nat_bridge": t.has_nat_bridge,
                    "path_services": t.path_services.iter().map(|s| self.redactor.redact_text(s)).collect::<Vec<_>>(),
                    "flow_ids": t.flow_ids.iter().map(|f| f.0).collect::<Vec<_>>(),
                    "span_count": t.span_count,
                    "error_spans": t.error_spans,
                    "protocols": t.protocols,
                    "root_operation": t.root_operation,
                    "root_target": self.redactor.redact_text(&t.root_target),
                    "total_duration_ms": round_ms(t.total_duration_ms),
                    "total_retransmissions": t.total_retransmissions,
                })
            })
            .collect();

        let payload = json!({
            "total_traces": total,
            "returned": items.len(),
            "traces": items,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 14: get_trace_waterfall
    // -------------------------------------------------------------------------
    fn tool_get_trace_waterfall(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let trace_id = args
            .and_then(|a| a.get("trace_id"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required argument: trace_id".to_string())?;

        let include_inferred = args
            .and_then(|a| a.get("include_inferred"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);

        let extra_txs = self.collect_decrypted_txs();
        let clock_offsets = estimate_dual_vantage_clock_offsets(&self.flows);
        let Some(wf) = build_trace_waterfall_with_clock_offsets(
            &self.flows,
            trace_id,
            &extra_txs,
            include_inferred,
            (!clock_offsets.is_empty()).then_some(&clock_offsets),
        ) else {
            return Err(format!("trace not found: {trace_id}"));
        };

        let spans: Vec<Value> = wf
            .spans
            .iter()
            .map(|s| {
                json!({
                    "depth": s.depth,
                    "correlation": s.correlation.as_str(),
                    "confidence": s.confidence,
                    "correlation_reason": s.correlation_reason,
                    "flow_id": s.flow_id.0,
                    "tx_index": s.tx_index,
                    "protocol": s.protocol,
                    "service": self.redactor.redact_text(&s.service_name),
                    "caller_service": s.caller_service.as_deref().map(|v| self.redactor.redact_text(v)),
                    "target_service": s.target_service.as_deref().map(|v| self.redactor.redact_text(v)),
                    "endpoint": s.endpoint,
                    "process": s.process_name,
                    "operation": s.operation,
                    "target": self.redactor.redact_text(&s.target),
                    "status": s.status,
                    "severity": severity_label(s.severity),
                    "format": s.trace.format.code(),
                    "span_id": s.trace.span_id,
                    "parent_span_id": s.trace.parent_span_id,
                    "parent_service": s.trace.parent_service.as_deref().map(|v| self.redactor.redact_text(v)),
                    "parent_endpoint": s.trace.parent_endpoint.as_deref().map(|v| self.redactor.redact_text(v)),
                    "source_header": s.trace.source_header,
                    "offset_ms": round_ms(s.offset_ms),
                    "duration_ms": round_ms(s.duration_ms),
                    "gap_before_ms": s.gap_before_ms.map(round_ms),
                    "tcp_retransmissions": s.tcp_retransmissions,
                    "tcp_resets": s.tcp_resets,
                    "tls_handshake_ms": s.tls_handshake_ms.map(round_ms),
                    "network_hint": s.network_hint,
                })
            })
            .collect();

        let payload = json!({
            "trace_id": wf.trace_id,
            "formats": wf.formats.iter().map(|f| f.code()).collect::<Vec<_>>(),
            "inferred_root": wf.inferred_root,
            "avg_confidence": wf.avg_confidence,
            "total_flows": wf.total_flows,
            "total_spans": wf.total_spans,
            "explicit_spans": wf.explicit_spans,
            "inferred_spans": wf.inferred_spans,
            "inferred_available": wf.inferred_available,
            "error_spans": wf.error_spans,
            "total_duration_ms": round_ms(wf.total_duration_ms),
            "total_gap_ms": round_ms(wf.total_gap_ms),
            "spans": spans,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 15: get_service_topology
    // -------------------------------------------------------------------------
    fn tool_get_service_topology(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let granularity = args
            .and_then(|a| a.get("granularity"))
            .and_then(JsonValue::as_str)
            .map(|s| {
                TopologyGranularity::from_str_opt(s).ok_or_else(|| {
                    format!("invalid granularity: {s} (expected service|host|hybrid)")
                })
            })
            .transpose()?
            .unwrap_or(TopologyGranularity::Service);

        let include_dns_and_control = args
            .and_then(|a| a.get("include_dns"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let only_anomalies = args
            .and_then(|a| a.get("only_anomalies"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let trace_id = args
            .and_then(|a| a.get("trace_id"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let format = args
            .and_then(|a| a.get("format"))
            .and_then(JsonValue::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "json".to_string());

        let max_nodes = parse_bounded_limit(args, "max_nodes", 24, 120);

        let extra_txs = self.collect_decrypted_txs();
        let clock_offsets = estimate_dual_vantage_clock_offsets(&self.flows);
        let options = TopologyOptions {
            granularity,
            include_dns_and_control,
            only_anomalies,
            trace_id,
            max_nodes,
            node_clock_offsets: (!clock_offsets.is_empty()).then_some(clock_offsets),
            container_catalogs: None,
        };
        let graph = build_service_topology(&self.flows, &extra_txs, &options);

        if format == "mermaid" {
            return Ok(self.redactor.redact_text(&graph.to_mermaid()));
        }

        let nodes: Vec<Value> = graph
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id,
                    "label": n.label,
                    "subtitle": n.subtitle,
                    "kind": n.kind.as_str(),
                    "capture_node": n.capture_node,
                    "observed_on_nodes": n.observed_on_nodes,
                    "ips": n.ips,
                    "protocols": n.protocols,
                    "inbound_flows": n.inbound_flows,
                    "outbound_flows": n.outbound_flows,
                    "inbound_requests": n.inbound_requests,
                    "outbound_requests": n.outbound_requests,
                    "total_bytes": n.total_bytes,
                    "error_count": n.error_count,
                    "warn_count": n.warn_count,
                    "severity": severity_label(n.severity),
                    "p95_ms": n.p95_ms.map(round_ms),
                    "collapsed_member_count": n.collapsed_member_count,
                    "layer": n.layer,
                })
            })
            .collect();

        let edges: Vec<Value> = graph
            .edges
            .iter()
            .map(|e| {
                let top_endpoints: Vec<Value> = e
                    .top_endpoints
                    .iter()
                    .map(|ep| {
                        json!({
                            "method_or_op": ep.method_or_op,
                            "target": ep.target,
                            "protocol": ep.protocol,
                            "count": ep.count,
                            "error_count": ep.error_count,
                            "p95_ms": ep.p95_ms.map(round_ms),
                            "max_ms": ep.max_ms.map(round_ms),
                        })
                    })
                    .collect();
                json!({
                    "id": e.id,
                    "source": e.source,
                    "target": e.target,
                    "protocols": e.protocols,
                    "primary_protocol": e.primary_protocol,
                    "flow_ids": e.flow_ids.iter().map(|f| f.0).collect::<Vec<_>>(),
                    "flow_count": e.flow_count,
                    "request_count": e.request_count,
                    "packet_count": e.packet_count,
                    "total_bytes": e.total_bytes,
                    "error_count": e.error_count,
                    "warn_count": e.warn_count,
                    "error_rate_pct": round_ms(e.error_rate_pct),
                    "p50_ms": e.p50_ms.map(round_ms),
                    "p95_ms": e.p95_ms.map(round_ms),
                    "p99_ms": e.p99_ms.map(round_ms),
                    "avg_ms": e.avg_ms.map(round_ms),
                    "tcp_retransmissions": e.tcp_retransmissions,
                    "tcp_resets": e.tcp_resets,
                    "tls_handshake_avg_ms": e.tls_handshake_avg_ms.map(round_ms),
                    "trace_ids": e.trace_ids,
                    "observed_on_nodes": e.observed_on_nodes,
                    "net_transit_ms": e.net_transit_ms.map(round_ms),
                    "packet_drop_suspected": e.packet_drop_suspected,
                    "severity": severity_label(e.severity),
                    "bidirectional": e.bidirectional,
                    "top_endpoints": top_endpoints,
                })
            })
            .collect();

        let groups: Vec<Value> = graph
            .groups
            .iter()
            .map(|g| {
                json!({
                    "capture_node": g.capture_node,
                    "node_ids": g.node_ids,
                })
            })
            .collect();

        let mut payload = json!({
            "granularity": graph.granularity.as_str(),
            "total_flows_considered": graph.total_flows_considered,
            "filtered_noise_flows": graph.filtered_noise_flows,
            "collapsed_node_count": graph.collapsed_node_count,
            "distinct_capture_nodes": graph.distinct_capture_nodes,
            "nodes": nodes,
            "edges": edges,
            "groups": groups,
        });
        // Node names also appear in IDs, group membership and edge references.
        // Redact values before serializing so quotes and newlines remain valid JSON.
        fn redact_graph(value: &mut Value, redactor: &SecretRedactor) {
            match value {
                Value::String(s) => *s = redactor.redact_text(s),
                Value::Array(items) => {
                    for item in items {
                        redact_graph(item, redactor);
                    }
                }
                Value::Object(fields) => {
                    for item in fields.values_mut() {
                        redact_graph(item, redactor);
                    }
                }
                _ => {}
            }
        }
        if self.redactor.enabled {
            redact_graph(&mut payload, &self.redactor);
        }
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 16: list_interfaces
    // -------------------------------------------------------------------------
    fn tool_list_interfaces(&self) -> Result<String, String> {
        let perm = check_capture_permission();
        let detail = match &perm {
            PermissionState::Ready => "ready".to_string(),
            PermissionState::NeedsBpfAccess { device, .. } => {
                format!("needs_bpf_access ({device})")
            }
            PermissionState::NeedsCapNetRaw { .. } => "needs_cap_net_raw".to_string(),
            PermissionState::NeedsNpcap { .. } => "needs_npcap".to_string(),
        };
        let hint = perm.hint().map(str::to_string);

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        let interfaces = list_live_interfaces().unwrap_or_else(|_| default_interfaces());
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let interfaces = default_interfaces();

        let iface_json: Vec<Value> = interfaces
            .into_iter()
            .map(|i| {
                let active = i.is_active();
                json!({
                    "name": i.name,
                    "label": i.label,
                    "is_loopback": i.is_loopback,
                    "is_up": i.is_up,
                    "is_running": i.is_running,
                    "has_address": i.has_address,
                    "addresses": i.addresses,
                    "is_active": active,
                })
            })
            .collect();

        let active_capture = self.active_capture.as_ref().map(|cap| {
            json!({
                "iface": self.redactor.redact_text(&cap.iface),
                "bpf_filter": cap.bpf_filter,
                "packets_captured": cap.packet_count(),
                "elapsed_ms": cap.elapsed_ms(),
                "save_path": cap.save_path,
            })
        });

        let payload = json!({
            "permission": {
                "ready": perm.is_ready(),
                "detail": detail,
                "hint": hint,
            },
            "active_capture": active_capture,
            "interfaces": iface_json,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
    }

    // -------------------------------------------------------------------------
    // Tool 14: capture_live
    // -------------------------------------------------------------------------
    fn tool_capture_live(&mut self, args: Option<&JsonValue>) -> Result<String, String> {
        if self.active_capture.is_some() {
            return Err(
                "A live capture is already running. Call stop_capture before starting another capture."
                    .to_string(),
            );
        }
        let iface = args
            .and_then(|a| a.get("iface"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required argument: iface".to_string())?
            .to_string();
        let duration_sec = args
            .and_then(|a| a.get("duration_sec"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(5)
            .clamp(1, 60);
        let bpf_filter = args
            .and_then(|a| a.get("bpf_filter"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_BPF_FILTER)
            .to_string();
        let max_packets = args
            .and_then(|a| a.get("max_packets"))
            .and_then(JsonValue::as_u64)
            .map(|n| (n as usize).clamp(1, 50_000))
            .unwrap_or(5_000);
        let save_path = args
            .and_then(|a| a.get("save_path"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (&iface, duration_sec, &bpf_filter, max_packets, &save_path);
            return Err("Headless live capture is not supported on this platform.".to_string());
        }

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            let mut source = LibpcapSource::new(CaptureConfig {
                iface: iface.clone(),
                bpf_filter: bpf_filter.clone(),
                snaplen: 65_535,
                promisc: false,
            });
            source.start().map_err(|e| {
                let perm_hint = check_capture_permission()
                    .hint()
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                format!("failed to start live capture on '{iface}': {e}{perm_hint}")
            })?;

            let deadline = Instant::now() + Duration::from_secs(duration_sec);
            let mut packets = Vec::new();
            let mut capture_error: Option<String> = None;
            while Instant::now() < deadline && packets.len() < max_packets {
                let remaining = max_packets - packets.len();
                let batch = source.poll_batch(remaining.min(CAPTURE_POLL_BATCH));
                if !batch.is_empty() {
                    packets.extend(batch);
                }
                match source.status() {
                    CaptureStatus::Running | CaptureStatus::Paused => {
                        if packets.len() < max_packets {
                            std::thread::sleep(CAPTURE_POLL_SLEEP);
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

            if let Some(ref err) = capture_error
                && packets.is_empty()
            {
                return Err(format!("live capture aborted on '{iface}': {err}"));
            }

            let saved_path = save_packets_if_requested(&save_path, &packets)?;
            let packet_count = packets.len();
            self.load_packets(format!("live:{iface}"), &packets);
            let (protocols, error_flows) = self.protocol_and_error_summary();

            let payload = json!({
                "status": if capture_error.is_some() { "completed_with_error" } else { "completed" },
                "iface": iface,
                "bpf_filter": bpf_filter,
                "duration_sec": duration_sec,
                "packets_captured": packet_count,
                "flows_analyzed": self.flows.len(),
                "saved_path": saved_path,
                "protocols": protocols,
                "error_flows": error_flows,
                "capture_error": capture_error,
            });
            serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
        }
    }

    // -------------------------------------------------------------------------
    // Tool 15: start_capture
    // -------------------------------------------------------------------------
    fn tool_start_capture(&mut self, args: Option<&JsonValue>) -> Result<String, String> {
        if self.active_capture.is_some() {
            return Err(
                "A live capture is already running. Call stop_capture before starting another capture."
                    .to_string(),
            );
        }
        let iface = args
            .and_then(|a| a.get("iface"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required argument: iface".to_string())?
            .to_string();
        let bpf_filter = args
            .and_then(|a| a.get("bpf_filter"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_BPF_FILTER)
            .to_string();
        let max_packets = args
            .and_then(|a| a.get("max_packets"))
            .and_then(JsonValue::as_u64)
            .map(|n| (n as usize).clamp(1, 50_000))
            .unwrap_or(20_000);
        let max_duration_sec = args
            .and_then(|a| a.get("max_duration_sec"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(120)
            .clamp(5, 300);
        let save_path = args
            .and_then(|a| a.get("save_path"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = (
                &iface,
                &bpf_filter,
                max_packets,
                max_duration_sec,
                &save_path,
            );
            return Err("Headless live capture is not supported on this platform.".to_string());
        }

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            let stop = Arc::new(AtomicBool::new(false));
            let packets = Arc::new(Mutex::new(Vec::<RawPacket>::new()));
            let error = Arc::new(Mutex::new(None::<String>));
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

            let stop_bg = Arc::clone(&stop);
            let packets_bg = Arc::clone(&packets);
            let error_bg = Arc::clone(&error);
            let iface_bg = iface.clone();
            let bpf_bg = bpf_filter.clone();

            let thread = std::thread::Builder::new()
                .name("wirefin-mcp-capture".to_string())
                .spawn(move || {
                    let mut source = LibpcapSource::new(CaptureConfig {
                        iface: iface_bg.clone(),
                        bpf_filter: bpf_bg,
                        snaplen: 65_535,
                        promisc: false,
                    });
                    if let Err(err) = source.start() {
                        let perm_hint = check_capture_permission()
                            .hint()
                            .map(|h| format!(" ({h})"))
                            .unwrap_or_default();
                        let _ = ready_tx.send(Err(format!(
                            "failed to start live capture on '{iface_bg}': {err}{perm_hint}"
                        )));
                        return;
                    }
                    let _ = ready_tx.send(Ok(()));

                    let deadline = Instant::now() + Duration::from_secs(max_duration_sec);
                    while !stop_bg.load(Ordering::Acquire) && Instant::now() < deadline {
                        let current_len = packets_bg.lock().map(|g| g.len()).unwrap_or(max_packets);
                        if current_len >= max_packets {
                            break;
                        }
                        let remaining = max_packets - current_len;
                        let batch = source.poll_batch(remaining.min(CAPTURE_POLL_BATCH));
                        if !batch.is_empty()
                            && let Ok(mut guard) = packets_bg.lock()
                        {
                            guard.extend(batch);
                        }
                        match source.status() {
                            CaptureStatus::Running | CaptureStatus::Paused => {
                                std::thread::sleep(CAPTURE_POLL_SLEEP);
                            }
                            CaptureStatus::Error(msg) => {
                                if let Ok(mut slot) = error_bg.lock() {
                                    *slot = Some(msg.clone());
                                }
                                break;
                            }
                            CaptureStatus::PermissionRequired { hint } => {
                                if let Ok(mut slot) = error_bg.lock() {
                                    *slot = Some(hint.clone());
                                }
                                break;
                            }
                            CaptureStatus::Stopped | CaptureStatus::Idle => break,
                        }
                    }
                    source.stop();
                })
                .map_err(|e| format!("failed to spawn capture thread: {e}"))?;

            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(msg)) => {
                    let _ = thread.join();
                    return Err(msg);
                }
                Err(_) => {
                    let _ = thread.join();
                    return Err("capture thread exited unexpectedly before starting".to_string());
                }
            }

            self.active_capture = Some(ActiveCaptureHandle {
                thread: Some(thread),
                stop,
                packets,
                error,
                iface: iface.clone(),
                bpf_filter: bpf_filter.clone(),
                started_at: Instant::now(),
                save_path: save_path.clone(),
            });

            let payload = json!({
                "status": "capturing",
                "iface": iface,
                "bpf_filter": bpf_filter,
                "max_packets": max_packets,
                "max_duration_sec": max_duration_sec,
                "save_path": save_path,
            });
            serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
        }
    }

    // -------------------------------------------------------------------------
    // Tool 16: stop_capture
    // -------------------------------------------------------------------------
    fn tool_stop_capture(&mut self, args: Option<&JsonValue>) -> Result<String, String> {
        let Some(handle) = self.active_capture.take() else {
            return Err("No active live capture is currently running.".to_string());
        };
        let override_save_path = args
            .and_then(|a| a.get("save_path"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let (iface, _bpf, elapsed_ms, start_save_path, packets, capture_error) =
            handle.stop_and_take_packets();
        let target_save_path = override_save_path.or(start_save_path);
        let saved_path = save_packets_if_requested(&target_save_path, &packets)?;

        let packet_count = packets.len();
        self.load_packets(format!("live:{iface}"), &packets);
        let (protocols, error_flows) = self.protocol_and_error_summary();

        let payload = json!({
            "status": if capture_error.is_some() { "stopped_with_error" } else { "stopped" },
            "iface": iface,
            "elapsed_ms": elapsed_ms,
            "packets_captured": packet_count,
            "flows_analyzed": self.flows.len(),
            "saved_path": saved_path,
            "protocols": protocols,
            "error_flows": error_flows,
            "capture_error": capture_error,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| format!("json serialize error: {e}"))
    }

    fn protocol_and_error_summary(&self) -> (BTreeMap<String, usize>, usize) {
        let mut protocols = BTreeMap::new();
        let mut error_flows = 0usize;
        for flow in &self.flows {
            *protocols
                .entry(flow.app_proto.label().to_string())
                .or_insert(0) += 1;
            if flow.severity == Severity::Error {
                error_flows += 1;
            }
        }
        (protocols, error_flows)
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------
    fn flow_streams(&self, flow: &FlowChain) -> (ReassembledStream, ReassembledStream) {
        if let Some((out, inp, _)) = self.decrypted_streams.get(&flow.id) {
            (out.clone(), inp.clone())
        } else {
            let streams = reassemble_flow_streams(flow);
            (streams.outbound, streams.inbound)
        }
    }

    fn flow_compare_stats(&self, flow: &FlowChain) -> FlowCompareStats {
        let retransmissions = flow
            .stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .filter(|p| p.direction == Direction::Retransmission)
            .count();
        let dissect = self.deep_dissect_flow(flow);
        let tx_count = dissect.transactions.len();
        let tx_errors = dissect
            .transactions
            .iter()
            .filter(|t| t.severity != TxSeverity::Ok)
            .count();
        let mut lat_sum = 0.0f64;
        let mut lat_n = 0usize;
        for tx in &dissect.transactions {
            if let Some(d) = tx.duration_ns {
                lat_sum += d as f64 / 1_000_000.0;
                lat_n += 1;
            }
        }
        FlowCompareStats {
            retransmissions,
            tx_count,
            tx_errors,
            avg_tx_latency_ms: (lat_n > 0).then(|| lat_sum / lat_n as f64),
        }
    }

    fn find_dns_for_client_flow(&self, flow: &FlowChain) -> Vec<DnsCorrelation> {
        let server_ip = flow.key.server.ip;
        let svc_lower = flow.service_name.to_ascii_lowercase();
        let mut matches: Vec<(u64, DnsCorrelation)> = Vec::new();

        for other in &self.flows {
            if other.app_proto != AppProto::Dns || other.id == flow.id {
                continue;
            }
            let info = extract_dns_info(other);
            let ip_hit = info
                .resolved_ips
                .iter()
                .any(|ip| ip.parse::<IpAddr>().ok() == Some(server_ip));
            let name_hit = !info.query.is_empty()
                && !svc_lower.is_empty()
                && (info.query.eq_ignore_ascii_case(&flow.service_name)
                    || svc_lower.contains(&info.query.to_ascii_lowercase()));
            if !ip_hit && !name_hit {
                continue;
            }
            let preceding = other.start_ns <= flow.start_ns;
            let diff_ns = if preceding {
                flow.start_ns.saturating_sub(other.start_ns)
            } else {
                other.start_ns.saturating_sub(flow.start_ns)
            };
            let sort_key = if preceding {
                diff_ns
            } else {
                u64::MAX / 2 + diff_ns
            };
            matches.push((
                sort_key,
                DnsCorrelation {
                    dns_flow_id: other.id.0,
                    query: info.query,
                    resolved_ips: info.resolved_ips,
                    latency_ms: info.latency_ms,
                    time_before_flow_ms: if preceding {
                        diff_ns as f64 / 1_000_000.0
                    } else {
                        -(diff_ns as f64 / 1_000_000.0)
                    },
                },
            ));
        }

        matches.sort_by_key(|(k, _)| *k);
        matches.into_iter().map(|(_, c)| c).collect()
    }

    fn find_flow(&self, args: Option<&JsonValue>, field: &str) -> Result<&FlowChain, String> {
        let id = args
            .and_then(|a| a.get(field))
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| format!("missing required integer argument: {field}"))?;
        self.flows
            .iter()
            .find(|f| f.id == FlowId(id))
            .ok_or_else(|| format!("flow #{id} not found"))
    }

    fn find_flow_and_packet(
        &self,
        args: Option<&JsonValue>,
    ) -> Result<(&FlowChain, &DecodedPacket), String> {
        let pkt_id = args
            .and_then(|a| a.get("packet_id").or_else(|| a.get("frame")))
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "missing required integer argument: packet_id".to_string())?;
        for flow in &self.flows {
            if let Some(pkt) = flow.find_packet(PacketId(pkt_id)) {
                return Ok((flow, pkt));
            }
            if let Some(pkt) = flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .find(|p| p.frame_no == pkt_id)
            {
                return Ok((flow, pkt));
            }
        }
        Err(format!("packet #{pkt_id} not found"))
    }
}

struct FlowCompareStats {
    retransmissions: usize,
    tx_count: usize,
    tx_errors: usize,
    avg_tx_latency_ms: Option<f64>,
}

struct DnsFlowInfo {
    query: String,
    resolved_ips: Vec<String>,
    latency_ms: f64,
}

struct DnsCorrelation {
    dns_flow_id: u64,
    query: String,
    resolved_ips: Vec<String>,
    latency_ms: f64,
    time_before_flow_ms: f64,
}

fn extract_rtp_sip_links(flow: &FlowChain) -> (Option<FlowId>, Vec<String>) {
    let mut sip_flow_id = None;
    let mut call_ids = Vec::new();
    for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
        for layer in pkt.layers.iter().filter(|l| l.level == LayerLevel::L7) {
            for field in &layer.fields {
                if field.name == "SIP Signaling Flow"
                    && sip_flow_id.is_none()
                    && let Some(num) = field
                        .value
                        .trim()
                        .strip_prefix('#')
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    sip_flow_id = Some(FlowId(num));
                } else if field.name == "SIP Call-ID" {
                    let cid = field.value.trim();
                    if !cid.is_empty() && !call_ids.iter().any(|c| c == cid) {
                        call_ids.push(cid.to_string());
                    }
                }
            }
        }
    }
    (sip_flow_id, call_ids)
}

fn extract_sip_call_ids(flow: &FlowChain) -> Vec<String> {
    let mut call_ids = Vec::new();
    for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
        for layer in pkt
            .layers
            .iter()
            .filter(|l| l.level == LayerLevel::L7 && l.title.starts_with("SIP"))
        {
            for field in &layer.fields {
                if field.name.eq_ignore_ascii_case("Call-ID") {
                    let val = field.value.trim();
                    if !val.is_empty() && !call_ids.iter().any(|c| c == val) {
                        call_ids.push(val.to_string());
                    }
                }
            }
        }
    }
    call_ids
}

fn extract_dns_info(flow: &FlowChain) -> DnsFlowInfo {
    let mut query = String::new();
    let mut resolved_ips = Vec::new();
    for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
        for layer in pkt.layers.iter().filter(|l| l.level == LayerLevel::L7) {
            for field in &layer.fields {
                if query.is_empty() && field.name.eq_ignore_ascii_case("Query Name") {
                    query = field.value.trim().to_string();
                } else if field.name.starts_with("Answer (") || field.name == "Answer" {
                    for token in field
                        .value
                        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                    {
                        if let Ok(ip) = token.parse::<IpAddr>() {
                            let s = ip.to_string();
                            if !resolved_ips.contains(&s) {
                                resolved_ips.push(s);
                            }
                        }
                    }
                }
            }
        }
    }
    if query.is_empty() {
        query = flow.service_name.clone();
    }
    DnsFlowInfo {
        query,
        resolved_ips,
        latency_ms: flow.duration_ms(),
    }
}

fn flow_hints_h2(flow: &FlowChain) -> bool {
    if flow.app_proto == AppProto::Grpc {
        return true;
    }
    flow.stages.iter().flat_map(|s| &s.packets).any(|p| {
        p.summary.contains("ALPN=h2")
            || p.layers.iter().any(|l| {
                l.level == LayerLevel::L7
                    && l.fields.iter().any(|f| {
                        f.name.to_ascii_lowercase().contains("alpn") && f.value.contains("h2")
                    })
            })
    })
}

fn flow_matches_protocol(flow: &FlowChain, proto: &str) -> bool {
    match proto {
        "http" | "http1" | "http/1.1" | "http2" | "http/2" => {
            matches!(flow.app_proto, AppProto::Http1 | AppProto::Https)
        }
        "https" => flow.app_proto == AppProto::Https,
        "tls" | "ssl" | "tlcp" => matches!(flow.app_proto, AppProto::Tls | AppProto::Https),
        "dns" => flow.app_proto == AppProto::Dns,
        "sip" | "sips" => flow.app_proto == AppProto::Sip,
        "rtp" => flow.app_proto == AppProto::Rtp,
        "rtcp" => flow.stages.iter().flat_map(|s| &s.packets).any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.level == LayerLevel::L7 && l.title.starts_with("RTCP"))
        }),
        "sdp" => flow.stages.iter().flat_map(|s| &s.packets).any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.level == LayerLevel::L7 && l.title.starts_with("SDP"))
                || pkt.summary.contains("SDP:")
        }),
        "ws" | "websocket" => flow.app_proto == AppProto::WebSocket,
        "grpc" => flow.app_proto == AppProto::Grpc,
        "redis" => flow.app_proto == AppProto::Redis,
        "mysql" => flow.app_proto == AppProto::MySql,
        "pg" | "postgres" | "postgresql" => flow.app_proto == AppProto::Postgres,
        "kafka" => flow.app_proto == AppProto::Kafka,
        "oracle" | "tns" => flow.app_proto == AppProto::Oracle,
        "icmp" => {
            matches!(flow.app_proto, AppProto::Icmp | AppProto::Icmpv6)
                || flow.key.proto == wirefin_core::TransportProto::Icmp
        }
        "icmpv6" => flow.app_proto == AppProto::Icmpv6,
        "igmp" => {
            flow.app_proto == AppProto::Igmp
                || flow.key.proto == wirefin_core::TransportProto::Other(2)
        }
        "arp" => {
            flow.app_proto == AppProto::Arp || flow.key.proto == wirefin_core::TransportProto::Arp
        }
        "ospf" => {
            flow.app_proto == AppProto::Ospf
                || flow.key.proto == wirefin_core::TransportProto::Other(89)
        }
        "bgp" => flow.app_proto == AppProto::Bgp,
        "isis" | "is-is" => {
            flow.app_proto == AppProto::Isis || flow.key.proto == wirefin_core::TransportProto::Isis
        }
        "bfd" => flow.app_proto == AppProto::Bfd,
        "vrrp" => {
            flow.app_proto == AppProto::Vrrp
                || flow.key.proto == wirefin_core::TransportProto::Other(112)
        }
        "eigrp" => {
            flow.app_proto == AppProto::Eigrp
                || flow.key.proto == wirefin_core::TransportProto::Other(88)
        }
        "gre" => {
            flow.app_proto == AppProto::Gre
                || flow.key.proto == wirefin_core::TransportProto::Other(47)
        }
        "ipsec" | "esp" | "ah" => {
            flow.app_proto == AppProto::Ipsec
                || matches!(flow.key.proto, wirefin_core::TransportProto::Other(50 | 51))
        }
        "pim" => {
            flow.app_proto == AppProto::Pim
                || flow.key.proto == wirefin_core::TransportProto::Other(103)
        }
        "lldp" => {
            flow.app_proto == AppProto::Lldp
                || flow.key.proto == wirefin_core::TransportProto::L2(0x88CC)
        }
        "stp" | "rstp" => {
            flow.app_proto == AppProto::Stp
                || flow.key.proto == wirefin_core::TransportProto::L2(0x0042)
        }
        "tcp" => flow.key.proto == wirefin_core::TransportProto::Tcp,
        "udp" => flow.key.proto == wirefin_core::TransportProto::Udp,
        other => flow.app_proto.label().to_ascii_lowercase() == other,
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Ok => "ok",
    }
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Error => 0,
        Severity::Warn => 1,
        Severity::Ok => 2,
    }
}

fn tx_severity_label(s: TxSeverity) -> &'static str {
    match s {
        TxSeverity::Error => "error",
        TxSeverity::Warn => "warn",
        TxSeverity::Ok => "ok",
    }
}

fn parse_bounded_limit(args: Option<&JsonValue>, key: &str, default: usize, max: usize) -> usize {
    args.and_then(|a| a.get(key))
        .and_then(JsonValue::as_u64)
        .map(|n| (n as usize).clamp(1, max))
        .unwrap_or(default)
}

fn parse_bounded_limit_with_alias(
    args: Option<&JsonValue>,
    key: &str,
    alias: &str,
    default: usize,
    max: usize,
) -> usize {
    args.and_then(|a| a.get(key).or_else(|| a.get(alias)))
        .and_then(JsonValue::as_u64)
        .map(|n| (n as usize).clamp(1, max))
        .unwrap_or(default)
}

fn round_ms(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

fn is_pure_tcp_ack(pkt: &DecodedPacket) -> bool {
    if pkt.layers.iter().any(|l| l.level == LayerLevel::L7) {
        return false;
    }
    let has_tcp = pkt
        .layers
        .iter()
        .any(|l| l.level == LayerLevel::L4 && l.title.starts_with("TCP"));
    if !has_tcp {
        return false;
    }
    pkt.summary.contains("[ACK]")
}

fn safe_slice(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    let s = start.min(bytes.len());
    let e = end.min(bytes.len()).max(s);
    &bytes[s..e]
}

fn write_hex_dump(out: &mut String, bytes: &[u8]) {
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let offset = row_idx * 16;
        let _ = write!(out, "{offset:04x}  ");
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push(' ');
        for b in chunk {
            let ch = if (0x20..=0x7e).contains(b) {
                *b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('\n');
    }
}

fn redacted_side_json(
    side: &ProtocolMessageSide,
    include_payloads: bool,
    redactor: &SecretRedactor,
) -> Value {
    let mut obj = Map::new();
    obj.insert("label".to_string(), Value::String(side.label.clone()));
    obj.insert(
        "summary".to_string(),
        Value::String(redactor.redact_text(&side.summary)),
    );
    obj.insert("byte_len".to_string(), Value::from(side.byte_len));
    if !side.packet_ids.is_empty() {
        obj.insert(
            "packet_ids".to_string(),
            Value::Array(side.packet_ids.iter().map(|p| Value::from(p.0)).collect()),
        );
    }
    if !side.query_params.is_empty() {
        let mut qmap = Map::new();
        for (k, v) in &side.query_params {
            qmap.insert(k.clone(), Value::String(redactor.redact_header(k, v)));
        }
        obj.insert("query".to_string(), Value::Object(qmap));
    }
    if !side.metadata.is_empty() {
        let mut mmap = Map::new();
        for (k, v) in &side.metadata {
            mmap.insert(k.clone(), Value::String(redactor.redact_header(k, v)));
        }
        obj.insert("metadata".to_string(), Value::Object(mmap));
    }
    if include_payloads && side.payload != DecodedPayload::Empty {
        let payload_str = format_side_payload_preview(side, redactor, MAX_PAYLOAD_SIDE_CHARS);
        obj.insert("payload".to_string(), Value::String(payload_str));
    }
    if let Some(ref note) = side.note {
        obj.insert(
            "note".to_string(),
            Value::String(redactor.redact_text(note)),
        );
    }
    Value::Object(obj)
}

fn format_side_payload_preview(
    side: &ProtocolMessageSide,
    redactor: &SecretRedactor,
    max_chars: usize,
) -> String {
    let raw = match &side.payload {
        DecodedPayload::Empty => return String::new(),
        DecodedPayload::Json { pretty, .. } => pretty.clone(),
        DecodedPayload::FormUrlEncoded { as_json, .. } => as_json.clone(),
        DecodedPayload::Multipart { summary_json, .. } => summary_json.clone(),
        DecodedPayload::Text { text, .. } => text.clone(),
        DecodedPayload::Binary {
            mime,
            size,
            magic_hint,
        } => {
            if let Some(hint) = magic_hint {
                format!("[binary {mime}, {size}B, {hint}]")
            } else {
                format!("[binary {mime}, {size}B]")
            }
        }
    };
    truncate_preview(&redactor.redact_text(&raw), max_chars)
}

fn redacted_tx_json(
    tx: &ProtocolTransaction,
    include_payloads: bool,
    redactor: &SecretRedactor,
) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "protocol".to_string(),
        Value::String(tx.kind.label().to_string()),
    );
    obj.insert("tag".to_string(), Value::String(tx.tag.clone()));
    obj.insert("operation".to_string(), Value::String(tx.operation.clone()));
    obj.insert(
        "target".to_string(),
        Value::String(redactor.redact_text(&tx.target)),
    );
    obj.insert("status".to_string(), Value::String(tx.status_text.clone()));
    obj.insert(
        "severity".to_string(),
        Value::String(tx_severity_label(tx.severity).to_string()),
    );
    if let Some(ref err) = tx.error_detail {
        obj.insert(
            "error".to_string(),
            Value::String(redactor.redact_text(err)),
        );
    }
    if let Some(dur) = tx.duration_ns {
        obj.insert(
            "duration_ms".to_string(),
            Value::from(round_ms(dur as f64 / 1_000_000.0)),
        );
    }
    if !tx.badges.is_empty() {
        obj.insert(
            "badges".to_string(),
            Value::Array(tx.badges.iter().map(|b| Value::String(b.clone())).collect()),
        );
    }
    if !tx.traces.is_empty() {
        obj.insert(
            "traces".to_string(),
            Value::Array(
                tx.traces
                    .iter()
                    .map(|t| {
                        json!({
                            "trace_id": t.trace_id,
                            "span_id": t.span_id,
                            "parent_span_id": t.parent_span_id,
                            "format": t.format.code(),
                            "sampled": t.sampled,
                            "parent_service": t.parent_service.as_deref().map(|v| redactor.redact_text(v)),
                            "parent_endpoint": t.parent_endpoint.as_deref().map(|v| redactor.redact_text(v)),
                            "source_header": t.source_header,
                        })
                    })
                    .collect(),
            ),
        );
    }
    if let Some(ref req) = tx.request {
        obj.insert(
            "request".to_string(),
            redacted_side_json(req, include_payloads, redactor),
        );
    }
    if let Some(ref resp) = tx.response {
        obj.insert(
            "response".to_string(),
            redacted_side_json(resp, include_payloads, redactor),
        );
    }
    Value::Object(obj)
}

fn side_search_texts(side: &ProtocolMessageSide) -> Vec<String> {
    let mut texts = vec![side.summary.clone()];
    for (k, v) in &side.metadata {
        texts.push(format!("{k}: {v}"));
    }
    if let Some(ref rt) = side.raw_text {
        texts.push(rt.clone());
    }
    match &side.payload {
        DecodedPayload::Json { pretty, .. } => texts.push(pretty.clone()),
        DecodedPayload::FormUrlEncoded { as_json, .. } => texts.push(as_json.clone()),
        DecodedPayload::Multipart { summary_json, .. } => texts.push(summary_json.clone()),
        DecodedPayload::Text { text, .. } => texts.push(text.clone()),
        _ => {}
    }
    texts
}

fn tx_matches_query(
    tx: &ProtocolTransaction,
    query_lower: &str,
    redactor: &SecretRedactor,
) -> bool {
    find_tx_snippet(tx, query_lower, redactor).is_some()
}

fn find_tx_snippet(
    tx: &ProtocolTransaction,
    query_lower: &str,
    redactor: &SecretRedactor,
) -> Option<String> {
    for tr in &tx.traces {
        if tr.matches_query(query_lower) {
            return Some(format!(
                "trace({}) {}: {}",
                tr.format.label(),
                tr.source_header,
                tr.raw_value
            ));
        }
    }
    let header_candidates = [
        tx.operation.as_str(),
        tx.target.as_str(),
        tx.status_text.as_str(),
        tx.error_detail.as_deref().unwrap_or(""),
    ];
    for c in header_candidates {
        if c.is_empty() {
            continue;
        }
        let candidate = if redactor.enabled {
            redactor.redact_text(c)
        } else {
            c.to_string()
        };
        if candidate.to_ascii_lowercase().contains(query_lower) {
            return Some(candidate);
        }
    }
    for side in [tx.request.as_ref(), tx.response.as_ref()]
        .into_iter()
        .flatten()
    {
        for raw_text in side_search_texts(side) {
            let text = if redactor.enabled {
                redactor.redact_text(&raw_text)
            } else {
                raw_text
            };
            if let Some(idx) = text.to_ascii_lowercase().find(query_lower) {
                let start = text.floor_char_boundary(idx.saturating_sub(40));
                let end = text.ceil_char_boundary((idx + query_lower.len() + 120).min(text.len()));
                return Some(text[start..end].to_string());
            }
        }
    }
    None
}

fn find_packet_snippet(
    pkt: &DecodedPacket,
    query_lower: &str,
    redactor: &SecretRedactor,
) -> Option<String> {
    let summary = if redactor.enabled {
        redactor.redact_text(&pkt.summary)
    } else {
        pkt.summary.clone()
    };
    if summary.to_ascii_lowercase().contains(query_lower) {
        return Some(summary);
    }
    for layer in pkt
        .layers
        .iter()
        .filter(|l| matches!(l.level, LayerLevel::L7 | LayerLevel::L4 | LayerLevel::L3))
    {
        if layer.title.to_ascii_lowercase().contains(query_lower) {
            return Some(layer.title.clone());
        }
        for field in &layer.fields {
            let val = if redactor.enabled {
                redactor.redact_header(&field.name, &field.value)
            } else {
                field.value.clone()
            };
            if val.to_ascii_lowercase().contains(query_lower)
                || field.name.to_ascii_lowercase().contains(query_lower)
            {
                return Some(format!("{}: {}", field.name, val));
            }
        }
    }
    None
}

fn save_packets_if_requested(
    save_path: &Option<String>,
    packets: &[RawPacket],
) -> Result<Option<String>, String> {
    let Some(path_str) = save_path.as_deref() else {
        return Ok(None);
    };
    let path = Path::new(path_str);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    let bytes = write_pcapng(packets);
    fs::write(path, bytes).map_err(|e| format!("failed to save capture to '{path_str}': {e}"))?;
    Ok(Some(path_str.to_string()))
}

fn json_rpc_error(id_str: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json_quote(message)
    )
}

fn tools_list_json(include_live_capture: bool) -> String {
    let mut tools = match json!([
        {
            "name": "open_capture",
            "description": "Open and analyze a .pcap or .pcapng file (including embedded PCAPNG DSB TLS keylog secrets)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "get_capture_summary",
            "description": "Return overall capture statistics: flow/packet counts, protocol breakdown, top slowest flows, and error/warn flows",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "list_flows",
            "description": "List reconstructed flows with optional protocol (http/https/tls/dns/sip/sdp/rtp/ospf/bgp/isis/bfd/vrrp/eigrp/gre/ipsec/pim/lldp/stp/icmp/icmpv6/igmp/arp/redis/mysql/pg/kafka/oracle/ws/grpc/tcp/udp), trace_id, node, error, query (including interface name) filters, sort order, and limit",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "only_errors": { "type": "boolean" },
                    "protocol": { "type": "string" },
                    "trace_id": { "type": "string" },
                    "node": { "type": "string" },
                    "query": { "type": "string" },
                    "sort_by": { "type": "string", "enum": ["time", "duration", "packets", "errors"] },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "get_flow_timeline",
            "description": "Return redacted stage timeline, DNS correlation, decoded protocol info, latency markers, and break events for one flow",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_id": { "type": "integer" },
                    "hide_pure_ack": { "type": "boolean" },
                    "max_packets": { "type": "integer" }
                },
                "required": ["flow_id"]
            }
        },
        {
            "name": "get_flow_transactions",
            "description": "Deeply dissect and return redacted L7 transactions (HTTP/1.1, HTTP/2, gRPC/Protobuf, WebSocket, SIP/SDP, Redis, MySQL, PostgreSQL, Kafka, Oracle) for one flow",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_id": { "type": "integer" },
                    "only_errors": { "type": "boolean" },
                    "query": { "type": "string" },
                    "include_payloads": { "type": "boolean" },
                    "limit": { "type": "integer" }
                },
                "required": ["flow_id"]
            }
        },
        {
            "name": "search_payloads",
            "description": "Search across all flows' (or a specific flow's) decoded L7 transactions, headers, SQL/Redis/Protobuf/JSON payloads, routing/control-plane L3/L4/L7 fields (OSPF/BGP/IS-IS/BFD/VRRP/EIGRP/GRE/IPsec/PIM/LLDP/STP), and packet summaries",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "flow_id": { "type": "integer" },
                    "protocol": { "type": "string" },
                    "only_errors": { "type": "boolean" },
                    "limit": { "type": "integer" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "get_expert_findings",
            "description": "Scan all flows for transport break events, retransmissions, latency spikes, IPv4 checksum/fragmentation, TLS cert expiry, DNS/RTP errors, routing control-plane alerts (BGP NOTIFICATION, BFD Down, IS-IS Overload/Purge, VRRP Step-Down), and deep L7 protocol anomalies",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": { "type": "string", "enum": ["error", "warn", "all"] },
                    "protocol": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "get_packet_layers",
            "description": "Return top-down L7->L1 decoded layers (incl. OSPF/BGP/IS-IS/BFD/VRRP/EIGRP/GRE/IPsec/PIM/LLDP/STP, TCP options/derived metrics, TLS JA3/cert, SIP/SDP/RTP), byte spans, and owning L7 transaction payload preview for one packet",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "packet_id": { "type": "integer" }
                },
                "required": ["packet_id"]
            }
        },
        {
            "name": "get_packet_hex",
            "description": "Return 16-byte aligned Hex+ASCII dump for one packet frame or its reassembled transaction stream",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "packet_id": { "type": "integer" },
                    "source": { "type": "string", "enum": ["frame", "reassembled"] },
                    "max_bytes": { "type": "integer" }
                },
                "required": ["packet_id"]
            }
        },
        {
            "name": "follow_stream",
            "description": "Follow a flow's bidirectional reassembled or decrypted L7 stream in json, text, or hex format",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_id": { "type": "integer" },
                    "format": { "type": "string", "enum": ["json", "text", "hex"] },
                    "max_chars": { "type": "integer" }
                },
                "required": ["flow_id"]
            }
        },
        {
            "name": "get_dns_correlations",
            "description": "Correlate a client flow with its preceding DNS query/answer, or a DNS flow with its downstream connections",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_id": { "type": "integer" }
                },
                "required": ["flow_id"]
            }
        },
        {
            "name": "compare_flows",
            "description": "Compare protocol, endpoints, latency, packet/retransmission counts, break flags, and L7 transaction stats between two flows",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_a": { "type": "integer" },
                    "flow_b": { "type": "integer" }
                },
                "required": ["flow_a", "flow_b"]
            }
        },
        {
            "name": "list_traces",
            "description": "List all distributed traces across captured flows: explicit Trace IDs (W3C traceparent, Zipkin B3, SkyWalking sw8, Jaeger, AWS X-Ray, X-Request-Id, Kafka RecordBatch v2 headers, SQL sqlcommenter, SIP Call-ID) plus headerless auto-inferred causal call chains (format: \"inferred\", trace_id: \"auto-*\") reconstructed from business keys, calibrated time-window containment, PID affinity, and dual-vantage 5-tuples",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "format": { "type": "string", "enum": ["w3c", "b3", "sw8", "jaeger", "xray", "sqlcommenter", "request-id", "sip", "inferred"] },
                    "only_errors": { "type": "boolean" },
                    "limit": { "type": "integer" }
                }
            }
        },
        {
            "name": "get_trace_waterfall",
            "description": "Build a cross-flow distributed trace waterfall for either an explicit trace_id or a headerless auto-inferred causal trace_id (auto-*), reporting span hierarchy, correlation type, confidence %, correlation_reason, idle gaps, optional same-host DB/Redis/DNS correlation (include_inferred, default true), and TCP retransmission/RST/TLS network overlays",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "trace_id": { "type": "string" },
                    "include_inferred": { "type": "boolean" }
                },
                "required": ["trace_id"]
            }
        },
        {
            "name": "get_service_topology",
            "description": "Build a service/host/hybrid call topology graph across all captured flows with edge latency percentiles (P50/P95/P99), error rates, TCP retransmissions/RSTs, top endpoints, and dual-vantage multi-node transit diagnostics. Supports JSON or Mermaid output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "granularity": { "type": "string", "enum": ["service", "host", "hybrid"] },
                    "include_dns": { "type": "boolean" },
                    "only_anomalies": { "type": "boolean" },
                    "trace_id": { "type": "string" },
                    "format": { "type": "string", "enum": ["json", "mermaid"] },
                    "max_nodes": { "type": "integer" }
                }
            }
        }
    ]) {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    if include_live_capture {
        tools.extend([
            json!({
                "name": "list_interfaces",
                "description": "List available network interfaces, live capture permission status (BPF/Npcap), and any currently active capture session",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            }),
            json!({
                "name": "capture_live",
                "description": "Capture live network traffic on an interface for a bounded duration, optionally save to .pcapng, and load packets for forensic analysis",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "iface": { "type": "string" },
                        "duration_sec": { "type": "integer" },
                        "bpf_filter": { "type": "string" },
                        "max_packets": { "type": "integer" },
                        "save_path": { "type": "string" }
                    },
                    "required": ["iface"]
                }
            }),
            json!({
                "name": "start_capture",
                "description": "Start a non-blocking background live capture session on an interface; call stop_capture to finalize and load packets",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "iface": { "type": "string" },
                        "bpf_filter": { "type": "string" },
                        "max_packets": { "type": "integer" },
                        "max_duration_sec": { "type": "integer" },
                        "save_path": { "type": "string" }
                    },
                    "required": ["iface"]
                }
            }),
            json!({
                "name": "stop_capture",
                "description": "Stop the running background live capture session, optionally save to .pcapng, and load packets for forensic analysis",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "save_path": { "type": "string" }
                    }
                }
            }),
        ]);
    }
    Value::Array(tools).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_ping_batch_and_invalid_json_rpc_frames() {
        let mut server = McpServer::new();

        let ping = server
            .handle_line(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#)
            .expect("ping returns response");
        assert!(ping.contains(r#""id":7"#));
        assert!(ping.contains(r#""result":{}"#));

        let non_obj = server.handle_line("42").expect("non-object returns -32600");
        assert!(non_obj.contains("-32600"));

        let empty_batch = server
            .handle_line("[]")
            .expect("empty batch returns -32600");
        assert!(empty_batch.contains("-32600"));

        let batch = server
            .handle_line(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#)
            .expect("batch returns array");
        assert!(batch.starts_with('[') && batch.ends_with(']'));
        assert!(batch.contains(r#""id":1"#));
        assert!(batch.contains(r#""id":2"#));
    }

    #[test]
    fn accepts_tool_parameter_aliases_and_search_flow_id() {
        let mut server = McpServer::new();
        let packets = wirefin_analyzer::build_demo_packets();
        server.load_packets("demo", &packets);
        assert!(!server.flows.is_empty());

        let first_flow_id = server.flows[0].id.0;
        let first_pkt_id = server.flows[0].stages[0].packets[0].frame_no;

        // `frame` alias for `packet_id`
        let layers = server
            .call_tool_direct(
                "get_packet_layers",
                &format!(r#"{{"frame":{first_pkt_id}}}"#),
            )
            .expect("frame alias should work");
        assert!(layers.contains(&format!("Packet #{first_pkt_id}")));

        // `limit` alias for `max_packets`
        let timeline = server
            .call_tool_direct(
                "get_flow_timeline",
                &format!(r#"{{"flow_id":{first_flow_id},"limit":1}}"#),
            )
            .expect("limit alias should work");
        assert!(timeline.contains(&format!("Flow #{first_flow_id}")));

        // `max_bytes` alias for `max_chars`
        let stream = server
            .call_tool_direct(
                "follow_stream",
                &format!(r#"{{"flow_id":{first_flow_id},"max_bytes":256}}"#),
            )
            .expect("max_bytes alias should work");
        assert!(stream.contains(&format!("Flow #{first_flow_id}")));

        // `flow_id` filter in `search_payloads`
        let search_out = server
            .call_tool_direct(
                "search_payloads",
                &format!(r#"{{"query":"a","flow_id":{first_flow_id},"limit":5}}"#),
            )
            .expect("search_payloads flow_id filter should work");
        let parsed: Value = serde_json::from_str(&search_out).unwrap();
        for item in parsed.as_array().unwrap() {
            assert_eq!(
                item.get("flow_id").and_then(Value::as_u64),
                Some(first_flow_id)
            );
        }
    }

    #[test]
    fn mcp_discovers_and_queries_headerless_causal_trace() {
        use wirefin_core::LinkType;

        fn eth_ipv4_tcp(
            id: u64,
            ts_ms: u64,
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            sport: u16,
            dport: u16,
            seq: u32,
            flags: u8,
            payload: &[u8],
        ) -> RawPacket {
            let mut frame = Vec::new();
            frame.extend_from_slice(&[0xaa; 6]);
            frame.extend_from_slice(&[0xbb; 6]);
            frame.extend_from_slice(&0x0800u16.to_be_bytes());
            let l4_len = 20 + payload.len();
            frame.push(0x45);
            frame.push(0x00);
            frame.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
            frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
            frame.extend_from_slice(&src_ip);
            frame.extend_from_slice(&dst_ip);
            frame.extend_from_slice(&sport.to_be_bytes());
            frame.extend_from_slice(&dport.to_be_bytes());
            frame.extend_from_slice(&seq.to_be_bytes());
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame.push(0x50);
            frame.push(flags);
            frame.extend_from_slice(&65535u16.to_be_bytes());
            frame.extend_from_slice(&[0, 0, 0, 0]);
            frame.extend_from_slice(payload);
            let len = frame.len() as u32;
            RawPacket {
                id: PacketId(id),
                timestamp_ns: ts_ms * 1_000_000,
                link_type: LinkType::Ethernet,
                wire_len: len,
                data: Arc::from(frame),
                process: None,
                iface: Some("en0".to_string()),
                capture_node: None,
            }
        }

        let packets = vec![
            eth_ipv4_tcp(
                1,
                1000,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                50001,
                8080,
                1,
                0x18,
                b"POST /api/orders?order_id=ORD-889911 HTTP/1.1\r\nHost: gateway\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_tcp(
                2,
                1015,
                [10, 0, 0, 10],
                [10, 0, 0, 20],
                51002,
                8081,
                1,
                0x18,
                b"POST /internal/pay?order_id=ORD-889911 HTTP/1.1\r\nHost: pay-svc\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_tcp(
                3,
                1095,
                [10, 0, 0, 20],
                [10, 0, 0, 10],
                8081,
                51002,
                1,
                0x18,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            ),
            eth_ipv4_tcp(
                4,
                1120,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                50001,
                1,
                0x18,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            ),
        ];

        let mut server = McpServer::new();
        server.load_packets("headerless-test", &packets);

        let list_raw = server
            .call_tool_direct("list_traces", r#"{"format":"inferred"}"#)
            .expect("list_traces(inferred) should succeed");
        let list_val: Value = serde_json::from_str(&list_raw).unwrap();
        let traces = list_val["traces"].as_array().expect("traces array");
        assert_eq!(traces.len(), 1);
        let tid = traces[0]["trace_id"]
            .as_str()
            .expect("trace_id")
            .to_string();
        assert!(tid.starts_with("auto-"));
        assert_eq!(traces[0]["inferred"].as_bool(), Some(true));
        assert!(traces[0]["avg_confidence"].as_u64().unwrap_or(0) >= 90);

        let wf_raw = server
            .call_tool_direct("get_trace_waterfall", &format!(r#"{{"trace_id":"{tid}"}}"#))
            .expect("get_trace_waterfall(auto-*) should succeed");
        let wf_val: Value = serde_json::from_str(&wf_raw).unwrap();
        assert_eq!(wf_val["inferred_root"].as_bool(), Some(true));
        let spans = wf_val["spans"].as_array().expect("spans");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[1]["correlation"].as_str(), Some("inferred_key"));
        assert!(
            spans[1]["correlation_reason"]
                .as_str()
                .unwrap_or("")
                .contains("ORD-889911")
        );

        let flows_out = server
            .call_tool_direct("list_flows", &format!(r#"{{"trace_id":"{tid}"}}"#))
            .expect("list_flows(auto-*) should match both flows");
        assert!(flows_out.contains("10.0.0.10:8080"));
        assert!(flows_out.contains("10.0.0.20:8081"));
    }
}
