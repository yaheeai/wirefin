//! Headless MCP stdio server exposing Wirefin packet/flow analysis tools.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, Write};

use wirefin_ai::{SecretRedactor, build_flow_digest};
use wirefin_analyzer::{analyze_packets, read_capture};
use wirefin_core::{DecodedPacket, FlowChain, FlowId, PacketId, RawPacket};

use crate::json::{JsonValue, json_quote, parse_json};

/// Canonical MCP tool names exposed by `wirefin mcp --stdio`.
pub const TOOL_NAMES: [&str; 6] = [
    "open_capture",
    "list_flows",
    "get_flow_timeline",
    "get_packet_layers",
    "get_packet_hex",
    "compare_flows",
];

/// Stateful headless MCP server operating over an in-memory analyzed capture.
#[derive(Debug, Default)]
pub struct McpServer {
    pub source_label: Option<String>,
    pub flows: Vec<FlowChain>,
    pub redactor: SecretRedactor,
}

impl McpServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads raw packets directly into memory (used by tests and GUI bridge).
    pub fn load_packets(&mut self, label: impl Into<String>, packets: &[RawPacket]) {
        self.source_label = Some(label.into());
        self.flows = analyze_packets(packets);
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

    /// Processes a single JSON-RPC 2.0 request line. Returns `None` for notifications.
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
        let id = req.get("id").map(JsonValue::to_json);
        let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let params = req.get("params");

        // Notifications omit `id` and expect no response.
        let id_str = id?;

        match method {
            "initialize" => Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"wirefin-mcp\",\"version\":\"0.1.0\"}}}}}}"
            )),
            "tools/list" => Some(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"tools\":{}}}}}",
                tools_list_json()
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

        let result = match name {
            "open_capture" => self.tool_open_capture(args),
            "list_flows" => self.tool_list_flows(args),
            "get_flow_timeline" => self.tool_get_flow_timeline(args),
            "get_packet_layers" => self.tool_get_packet_layers(args),
            "get_packet_hex" => self.tool_get_packet_hex(args),
            "compare_flows" => self.tool_compare_flows(args),
            other => Err(format!("unknown tool: {other}")),
        };

        match result {
            Ok(text) => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":false}}}}",
                json_quote(&text)
            ),
            Err(msg) => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}}}",
                json_quote(&msg)
            ),
        }
    }

    fn tool_open_capture(&mut self, args: Option<&JsonValue>) -> Result<String, String> {
        let path = args
            .and_then(|a| a.get("path"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing required argument: path".to_string())?;
        let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
        let packets =
            read_capture(&bytes).map_err(|e| format!("failed to parse capture '{path}': {e}"))?;
        self.load_packets(path.to_string(), &packets);
        Ok(format!(
            "Loaded {path}: {} packets reconstructed into {} flows.",
            packets.len(),
            self.flows.len()
        ))
    }

    fn tool_list_flows(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let only_errors = args
            .and_then(|a| a.get("only_errors"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let filter = args
            .and_then(|a| a.get("query"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();

        let mut out = String::new();
        let mut count = 0usize;
        for flow in &self.flows {
            if only_errors && flow.severity != wirefin_core::Severity::Error {
                continue;
            }
            if !filter.is_empty()
                && !flow.service_name.to_ascii_lowercase().contains(&filter)
                && !flow.title.to_ascii_lowercase().contains(&filter)
                && !flow
                    .app_proto
                    .label()
                    .to_ascii_lowercase()
                    .contains(&filter)
            {
                continue;
            }
            count += 1;
            let flag = flow.flag_text.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "#{} [{}] {} {} | {} | {:.1}ms | {} pkts | flag={}",
                flow.id.0,
                flow.app_proto.label(),
                flow.service_name,
                flow.title,
                flow.key.server,
                flow.duration_ms(),
                flow.packet_count(),
                flag
            );
        }
        if count == 0 {
            return Ok("No flows match the current filter.".to_string());
        }
        Ok(out)
    }

    fn tool_get_flow_timeline(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let flow = self.find_flow(args, "flow_id")?;
        let mut out = build_flow_digest(flow, &self.redactor);
        for stage in &flow.stages {
            for pkt in &stage.packets {
                let pair = pkt
                    .pair_id
                    .map(|p| format!(" pair={p}"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  #{} +{:>6.1}ms {} {} ({}B){}",
                    pkt.frame_no,
                    pkt.rel_ns as f64 / 1_000_000.0,
                    pkt.direction.glyph(),
                    self.redactor.redact_text(&pkt.summary),
                    pkt.wire_len,
                    pair
                );
            }
        }
        Ok(out)
    }

    fn tool_get_packet_layers(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let pkt = self.find_packet(args)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Packet #{} ({} bytes) — {}",
            pkt.frame_no,
            pkt.wire_len,
            self.redactor.redact_text(&pkt.summary)
        );
        for layer in &pkt.layers {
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
        Ok(out)
    }

    fn tool_get_packet_hex(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let pkt = self.find_packet(args)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Packet #{} Hex ({} bytes):",
            pkt.frame_no,
            pkt.raw_bytes.len()
        );
        for (row_idx, chunk) in pkt.raw_bytes.chunks(16).enumerate() {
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
        Ok(out)
    }

    fn tool_compare_flows(&self, args: Option<&JsonValue>) -> Result<String, String> {
        let a = self.find_flow(args, "flow_a")?;
        let b = self.find_flow(args, "flow_b")?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Compare Flow #{} ({}) vs Flow #{} ({})",
            a.id.0, a.title, b.id.0, b.title
        );
        let _ = writeln!(
            out,
            "- Protocol: {} vs {}",
            a.app_proto.label(),
            b.app_proto.label()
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
            "- Flag: {} vs {}",
            a.flag_text.as_deref().unwrap_or("OK"),
            b.flag_text.as_deref().unwrap_or("OK")
        );
        Ok(out)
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

    fn find_packet(&self, args: Option<&JsonValue>) -> Result<&DecodedPacket, String> {
        let pkt_id = args
            .and_then(|a| a.get("packet_id"))
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "missing required integer argument: packet_id".to_string())?;
        for flow in &self.flows {
            if let Some(pkt) = flow.find_packet(PacketId(pkt_id)) {
                return Ok(pkt);
            }
            if let Some(pkt) = flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .find(|p| p.frame_no == pkt_id)
            {
                return Ok(pkt);
            }
        }
        Err(format!("packet #{pkt_id} not found"))
    }
}

fn json_rpc_error(id_str: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json_quote(message)
    )
}

fn tools_list_json() -> &'static str {
    concat!(
        "[",
        "{\"name\":\"open_capture\",\"description\":\"Open and analyze a .pcap or .pcapng file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},",
        "{\"name\":\"list_flows\",\"description\":\"List reconstructed flows with optional error/query filter\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"only_errors\":{\"type\":\"boolean\"},\"query\":{\"type\":\"string\"}}}},",
        "{\"name\":\"get_flow_timeline\",\"description\":\"Return redacted stage timeline and break events for one flow\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"flow_id\":{\"type\":\"integer\"}},\"required\":[\"flow_id\"]}},",
        "{\"name\":\"get_packet_layers\",\"description\":\"Return top-down L7->L1 decoded layers and byte spans for one packet\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"packet_id\":{\"type\":\"integer\"}},\"required\":[\"packet_id\"]}},",
        "{\"name\":\"get_packet_hex\",\"description\":\"Return 16-byte aligned Hex+ASCII dump for one packet\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"packet_id\":{\"type\":\"integer\"}},\"required\":[\"packet_id\"]}},",
        "{\"name\":\"compare_flows\",\"description\":\"Compare protocol, latency, packet count, and break flags between two flows\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"flow_a\":{\"type\":\"integer\"},\"flow_b\":{\"type\":\"integer\"}},\"required\":[\"flow_a\",\"flow_b\"]}}",
        "]"
    )
}
