//! Service and node call topology aggregation, dual-vantage diagnostics, and layered DAG layout.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;

use wirefin_core::{
    AppProto, Direction, FlowChain, FlowId, FlowKey, Severity, StageKind, TraceContext, TraceFormat,
};
use wirefin_protocol::{
    ProtocolTransaction, TxSeverity, dissect_protocol_streams, extract_caller_service_from_headers,
    extract_otlp_service_names, is_otlp_export_target, reassemble_flow_streams,
};

const NODE_W: f32 = 216.0;
const NODE_H: f32 = 44.0;
const COL_GAP: f32 = 104.0;
const ROW_GAP: f32 = 14.0;
const PAD_X: f32 = 40.0;
const PAD_Y: f32 = 44.0;
const GROUP_PAD: f32 = 18.0;
const GROUP_HEADER_H: f32 = 32.0;

const COLLAPSED_NODE_ID: &str = "__collapsed__";

/// Aggregation granularity for building a [`TopologyGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TopologyGranularity {
    #[default]
    Service,
    Host,
    Hybrid,
}

impl TopologyGranularity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Host => "host",
            Self::Hybrid => "hybrid",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "service" | "svc" => Some(Self::Service),
            "host" | "ip" | "node" => Some(Self::Host),
            "hybrid" | "grouped" => Some(Self::Hybrid),
            _ => None,
        }
    }
}

/// Semantic role classification for a node in [`TopologyGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopologyNodeKind {
    Client,
    Gateway,
    Service,
    Database,
    Cache,
    Queue,
    Dns,
    External,
    CollapsedGroup,
}

impl TopologyNodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Gateway => "gateway",
            Self::Service => "service",
            Self::Database => "database",
            Self::Cache => "cache",
            Self::Queue => "queue",
            Self::Dns => "dns",
            Self::External => "external",
            Self::CollapsedGroup => "collapsed_group",
        }
    }
}

/// Configuration options for [`build_service_topology`].
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyOptions {
    pub granularity: TopologyGranularity,
    pub include_dns_and_control: bool,
    pub only_anomalies: bool,
    pub trace_id: Option<String>,
    pub max_nodes: usize,
    pub node_clock_offsets: Option<HashMap<String, i64>>,
}

impl Default for TopologyOptions {
    fn default() -> Self {
        Self {
            granularity: TopologyGranularity::Service,
            include_dns_and_control: false,
            only_anomalies: false,
            trace_id: None,
            max_nodes: 24,
            node_clock_offsets: None,
        }
    }
}

/// Structured anomaly or error reason aggregated on a node or edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyAnomalyItem {
    pub reason: String,
    pub count: usize,
    pub severity: Severity,
    pub sample_flow_id: Option<FlowId>,
}

/// Summary of a member node folded into the `__collapsed__` anti-hairball group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollapsedMemberBrief {
    pub id: String,
    pub label: String,
    pub kind: TopologyNodeKind,
    pub requests: usize,
    pub total_bytes: u64,
    pub error_count: usize,
}

/// A single node (service, host, infra dependency, or collapsed group) in [`TopologyGraph`].
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub kind: TopologyNodeKind,
    pub capture_node: Option<String>,
    pub observed_on_nodes: Vec<String>,
    pub ips: Vec<String>,
    pub protocols: Vec<String>,
    pub inbound_flows: usize,
    pub outbound_flows: usize,
    pub inbound_requests: usize,
    pub outbound_requests: usize,
    pub total_bytes: u64,
    pub error_count: usize,
    pub warn_count: usize,
    pub severity: Severity,
    pub p95_ms: Option<f64>,
    pub error_reasons: Vec<TopologyAnomalyItem>,
    pub collapsed_member_count: usize,
    pub collapsed_members: Vec<CollapsedMemberBrief>,
    pub layer: usize,
    pub order_in_layer: usize,
    pub x: f32,
    pub y: f32,
}

/// Aggregated per-endpoint / per-operation statistics along a [`TopologyEdge`].
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyEndpointStat {
    pub method_or_op: String,
    pub target: String,
    pub protocol: String,
    pub count: usize,
    pub error_count: usize,
    pub p95_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

/// Directed call edge between two nodes in [`TopologyGraph`].
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub protocols: Vec<String>,
    pub primary_protocol: String,
    pub flow_ids: Vec<FlowId>,
    pub flow_count: usize,
    pub request_count: usize,
    pub packet_count: usize,
    pub total_bytes: u64,
    pub error_count: usize,
    pub warn_count: usize,
    pub error_rate_pct: f64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub tcp_retransmissions: u32,
    pub tcp_resets: u32,
    pub tls_handshake_avg_ms: Option<f64>,
    pub trace_ids: Vec<String>,
    pub observed_on_nodes: Vec<String>,
    pub net_transit_ms: Option<f64>,
    pub packet_drop_suspected: bool,
    pub severity: Severity,
    pub error_reasons: Vec<TopologyAnomalyItem>,
    pub top_endpoints: Vec<TopologyEndpointStat>,
    pub bidirectional: bool,
    pub route_points: Vec<(f32, f32)>,
}

/// Bounding box grouping member nodes by `capture_node` in [`TopologyGranularity::Hybrid`] mode.
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyGroupBox {
    pub capture_node: String,
    pub node_ids: Vec<String>,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Complete computed service/node call topology with layout coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct TopologyGraph {
    pub granularity: TopologyGranularity,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub groups: Vec<TopologyGroupBox>,
    pub total_flows_considered: usize,
    pub filtered_noise_flows: usize,
    pub collapsed_node_count: usize,
    pub distinct_capture_nodes: Vec<String>,
    pub canvas_width: f32,
    pub canvas_height: f32,
}

impl TopologyGraph {
    /// Renders this topology as a Mermaid `flowchart LR` diagram.
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("flowchart LR\n");
        let mut id_map: HashMap<&str, String> = HashMap::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            id_map.insert(node.id.as_str(), format!("n{idx}"));
        }

        let format_node_def = |node: &TopologyNode, mid: &str| -> String {
            let label = mermaid_escape(&node.label);
            match node.kind {
                TopologyNodeKind::Database | TopologyNodeKind::Cache => {
                    format!("{mid}[(\"{label}\")]")
                }
                TopologyNodeKind::Client => format!("{mid}([\"{label}\"])"),
                TopologyNodeKind::Queue => format!("{mid}[[\"{label}\"]]"),
                TopologyNodeKind::Gateway => format!("{mid}{{\"{label}\"}}"),
                TopologyNodeKind::CollapsedGroup => format!("{mid}((\"{label}\"))"),
                _ => format!("{mid}[\"{label}\"]"),
            }
        };

        let grouped_ids: HashSet<&str> = self
            .groups
            .iter()
            .flat_map(|g| g.node_ids.iter().map(String::as_str))
            .collect();

        if self.granularity == TopologyGranularity::Hybrid && !self.groups.is_empty() {
            let node_by_id: HashMap<&str, &TopologyNode> =
                self.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
            for (gidx, group) in self.groups.iter().enumerate() {
                let gtitle = mermaid_escape(&group.capture_node);
                let _ = writeln!(out, "  subgraph g{gidx}[\"{gtitle}\"]");
                for nid in &group.node_ids {
                    if let (Some(node), Some(mid)) =
                        (node_by_id.get(nid.as_str()), id_map.get(nid.as_str()))
                    {
                        let _ = writeln!(out, "    {}", format_node_def(node, mid));
                    }
                }
                let _ = writeln!(out, "  end");
            }
            for node in &self.nodes {
                if !grouped_ids.contains(node.id.as_str())
                    && let Some(mid) = id_map.get(node.id.as_str())
                {
                    let _ = writeln!(out, "  {}", format_node_def(node, mid));
                }
            }
        } else {
            for node in &self.nodes {
                if let Some(mid) = id_map.get(node.id.as_str()) {
                    let _ = writeln!(out, "  {}", format_node_def(node, mid));
                }
            }
        }

        for edge in &self.edges {
            let (Some(src), Some(dst)) = (
                id_map.get(edge.source.as_str()),
                id_map.get(edge.target.as_str()),
            ) else {
                continue;
            };
            let mut parts = Vec::new();
            parts.push(edge.primary_protocol.clone());
            if edge.request_count > 0 {
                parts.push(format!("{} req", edge.request_count));
            } else {
                parts.push(format!("{} flows", edge.flow_count));
            }
            if let Some(p95) = edge.p95_ms {
                parts.push(format!("P95 {p95:.0}ms"));
            }
            if edge.error_count > 0 {
                parts.push(format!("err {:.0}%", edge.error_rate_pct));
            }
            let lbl = mermaid_escape(&parts.join(" · "));
            let arrow = if edge.severity == Severity::Error {
                "==>"
            } else {
                "-->"
            };
            let _ = writeln!(out, "  {src} {arrow}|\"{lbl}\"| {dst}");
        }

        out
    }

    /// Renders a readable ASCII summary table of nodes, edges, latencies, and anomalies.
    pub fn to_text_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Service Topology ({}): {} nodes, {} edges ({} flows considered, {} noise filtered, {} collapsed)",
            self.granularity.as_str(),
            self.nodes.len(),
            self.edges.len(),
            self.total_flows_considered,
            self.filtered_noise_flows,
            self.collapsed_node_count
        );
        if !self.distinct_capture_nodes.is_empty() {
            let _ = writeln!(
                out,
                "Capture Nodes: {}",
                self.distinct_capture_nodes.join(", ")
            );
        }
        if self.nodes.is_empty() {
            out.push_str("(no topology nodes)\n");
            return out;
        }

        out.push_str("\nNodes:\n");
        let _ = writeln!(
            out,
            "  {:<28} {:<10} {:<8} {:>6} {:>6} {:>6} {:>9}",
            "LABEL", "KIND", "SEV", "IN", "OUT", "ERR", "P95(ms)"
        );
        for n in &self.nodes {
            let p95 = n
                .p95_ms
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "-".to_string());
            let node_tag = n
                .capture_node
                .as_deref()
                .map(|cn| format!(" [{cn}]"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {:<28} {:<10} {:<8} {:>6} {:>6} {:>6} {:>9}",
                truncate_chars(&format!("{}{node_tag}", n.label), 28),
                n.kind.as_str(),
                severity_str(n.severity),
                n.inbound_flows,
                n.outbound_flows,
                n.error_count,
                p95
            );
        }

        out.push_str("\nEdges:\n");
        if self.edges.is_empty() {
            out.push_str("  (no edges)\n");
            return out;
        }
        let label_by_id: HashMap<&str, &str> = self
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.label.as_str()))
            .collect();
        for e in &self.edges {
            let src = label_by_id
                .get(e.source.as_str())
                .copied()
                .unwrap_or(&e.source);
            let dst = label_by_id
                .get(e.target.as_str())
                .copied()
                .unwrap_or(&e.target);
            let p95 = e
                .p95_ms
                .map(|v| format!("p95={v:.1}ms"))
                .unwrap_or_else(|| "p95=-".to_string());
            let mut flags = Vec::new();
            if e.error_count > 0 {
                flags.push(format!("err={}({:.1}%)", e.error_count, e.error_rate_pct));
            }
            if e.tcp_retransmissions > 0 {
                flags.push(format!("retrans={}", e.tcp_retransmissions));
            }
            if e.tcp_resets > 0 {
                flags.push(format!("rst={}", e.tcp_resets));
            }
            if let Some(transit) = e.net_transit_ms {
                flags.push(format!("transit={transit:.1}ms"));
            }
            if e.packet_drop_suspected {
                flags.push("DROP_SUSPECTED".to_string());
            }
            if e.bidirectional {
                flags.push("bidir".to_string());
            }
            let extra = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(", "))
            };
            let arrow = if e.bidirectional { "<->" } else { "->" };
            let _ = writeln!(
                out,
                "  {} {} {} | {} | flows={} req={} {} | {}{}",
                src,
                arrow,
                dst,
                e.primary_protocol,
                e.flow_count,
                e.request_count,
                p95,
                severity_str(e.severity),
                extra
            );
        }
        out
    }
}

/// Builds a service/node call topology graph from analyzed [`FlowChain`]s.
pub fn build_service_topology(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    options: &TopologyOptions,
) -> TopologyGraph {
    let trace_filter = options
        .trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut distinct_capture_nodes_set: BTreeSet<String> = BTreeSet::new();
    for f in flows {
        if let Some(ref cn) = f.capture_node
            && !cn.trim().is_empty()
        {
            distinct_capture_nodes_set.insert(cn.clone());
        }
    }
    let distinct_capture_nodes: Vec<String> = distinct_capture_nodes_set.into_iter().collect();

    // Dissect each flow at most once so service-directory learning (W3C baggage, OTLP passive
    // sniffing, parent_span_id / W3C hop inference) and edge aggregation share the exact same txs.
    let mut resolved_txs: HashMap<FlowId, Vec<ProtocolTransaction>> =
        HashMap::with_capacity(flows.len());
    for flow in flows {
        let txs = resolve_txs_for_flow(flow, extra_txs);
        if !txs.is_empty() {
            resolved_txs.insert(flow.id, txs);
        }
    }

    let dir = TopoServiceDir::learn(flows, &resolved_txs, options.node_clock_offsets.as_ref());

    let mut filtered_noise_flows = 0usize;
    let mut considered_flows: Vec<&FlowChain> = Vec::new();
    for flow in flows {
        // Control-plane / broadcast chatter (ARP, ICMP, mDNS, SSDP, routing) is always hidden
        // so the `include_dns_and_control` toggle strictly overlays DNS without polluting the graph.
        if is_control_or_broadcast_noise(flow) {
            filtered_noise_flows += 1;
            continue;
        }
        if !options.include_dns_and_control && is_dns_flow(flow) {
            filtered_noise_flows += 1;
            continue;
        }
        if let Some(ref tf) = trace_filter
            && !flow_matches_trace(flow, extra_txs.get(&flow.id), tf)
        {
            continue;
        }
        considered_flows.push(flow);
    }
    let total_flows_considered = considered_flows.len();

    // Dual-vantage tracking by canonical FlowKey.
    #[derive(Default)]
    struct VantageObs {
        node: String,
        first_ts_cal: u64,
        syn_only: bool,
        has_reply: bool,
        retrans: u32,
        rst: u32,
    }
    let mut key_vantages: HashMap<FlowKey, Vec<VantageObs>> = HashMap::new();

    #[derive(Default)]
    struct NodeAcc {
        id: String,
        label: String,
        ips: BTreeSet<String>,
        protocols: BTreeSet<String>,
        observed_on_nodes: BTreeSet<String>,
        capture_node_counts: HashMap<String, usize>,
        kind_hint: Option<TopologyNodeKind>,
        inbound_flows: usize,
        outbound_flows: usize,
        inbound_requests: usize,
        outbound_requests: usize,
        total_bytes: u64,
        error_count: usize,
        warn_count: usize,
        latencies_ms: Vec<f64>,
        error_reasons: HashMap<(String, Severity), (usize, Option<FlowId>)>,
        collapsed_member_count: usize,
    }

    #[derive(Default)]
    struct EndpointAcc {
        method_or_op: String,
        target: String,
        protocol: String,
        count: usize,
        error_count: usize,
        latencies_ms: Vec<f64>,
    }

    #[derive(Default)]
    struct EdgeAcc {
        protocol_counts: HashMap<String, usize>,
        flow_ids: BTreeSet<FlowId>,
        flow_keys: HashSet<FlowKey>,
        request_count: usize,
        packet_count: usize,
        total_bytes: u64,
        error_count: usize,
        warn_count: usize,
        latencies_ms: Vec<f64>,
        tcp_retransmissions: u32,
        tcp_resets: u32,
        tls_handshakes_ms: Vec<f64>,
        trace_ids: BTreeSet<String>,
        observed_on_nodes: BTreeSet<String>,
        endpoints: HashMap<(String, String, String), EndpointAcc>,
        error_reasons: HashMap<(String, Severity), (usize, Option<FlowId>)>,
    }

    let mut nodes_map: BTreeMap<String, NodeAcc> = BTreeMap::new();
    let mut edges_map: BTreeMap<(String, String), EdgeAcc> = BTreeMap::new();

    for flow in &considered_flows {
        let client_ip = flow.key.client.ip.to_string();
        let server_ip = flow.key.server.ip.to_string();
        let server_port = flow.key.server.port;

        let empty_txs: &[ProtocolTransaction] = &[];
        let flow_txs: &[ProtocolTransaction] = resolved_txs
            .get(&flow.id)
            .map(Vec::as_slice)
            .unwrap_or(empty_txs);
        let first_trace = flow
            .traces
            .first()
            .or_else(|| flow_txs.iter().find_map(|t| t.traces.first()));

        let (src_id, src_label, src_kind_hint) = match options.granularity {
            TopologyGranularity::Host => (client_ip.clone(), client_ip.clone(), None),
            TopologyGranularity::Service | TopologyGranularity::Hybrid => {
                resolve_caller_node(flow, first_trace, &dir)
            }
        };
        let (dst_id, dst_label, dst_kind_hint) = match options.granularity {
            TopologyGranularity::Host => (server_ip.clone(), server_ip.clone(), None),
            TopologyGranularity::Service | TopologyGranularity::Hybrid => {
                resolve_callee_node(flow, first_trace, &dir, server_port)
            }
        };

        // Avoid degenerate self-loops unless both sides are identical in host mode.
        let proto_label = flow.app_proto.label().to_string();
        let FlowMetrics {
            pkt_count,
            byte_count,
            retrans,
            resets,
            tls_ms,
            first_ts_raw,
            syn_only,
            has_reply,
            has_tls_alert,
        } = scan_flow_metrics(flow);

        let first_ts_cal = calibrate_ts(
            flow.capture_node.as_deref(),
            first_ts_raw,
            options.node_clock_offsets.as_ref(),
        );
        if let Some(ref cn) = flow.capture_node {
            key_vantages
                .entry(flow.key.canonical())
                .or_default()
                .push(VantageObs {
                    node: cn.clone(),
                    first_ts_cal,
                    syn_only,
                    has_reply,
                    retrans,
                    rst: resets,
                });
        }

        let mut req_count = 0usize;
        let mut flow_errs = 0usize;
        let mut flow_warns = 0usize;
        let mut flow_latencies: Vec<f64> = Vec::new();
        let mut flow_traces: BTreeSet<String> = BTreeSet::new();
        for t in &flow.traces {
            if !t.trace_id.is_empty() {
                flow_traces.insert(t.trace_id.clone());
            }
        }

        let edge_entry = edges_map
            .entry((src_id.clone(), dst_id.clone()))
            .or_default();

        let mut flow_anomalies: Vec<(String, Severity)> = Vec::new();

        if !flow_txs.is_empty() {
            for tx in flow_txs {
                req_count += 1;
                let tx_proto = tx.kind.label().to_string();
                *edge_entry
                    .protocol_counts
                    .entry(tx_proto.clone())
                    .or_insert(0) += 1;
                let is_err = tx.severity == TxSeverity::Error;
                let is_warn = tx.severity == TxSeverity::Warn;
                if is_err {
                    flow_errs += 1;
                } else if is_warn {
                    flow_warns += 1;
                }
                if tx.severity != TxSeverity::Ok {
                    let sev = if is_err {
                        Severity::Error
                    } else {
                        Severity::Warn
                    };
                    let status = tx.status_text.trim();
                    let detail = tx
                        .error_detail
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let raw_reason = match (status.is_empty(), detail) {
                        (false, Some(d)) => format!("{tx_proto} {status}: {d}"),
                        (false, None) => format!("{tx_proto} {status}"),
                        (true, Some(d)) => format!("{tx_proto}: {d}"),
                        (true, None) => format!("{tx_proto} ERR"),
                    };
                    flow_anomalies.push((truncate_chars(&raw_reason, 72), sev));
                }
                let dur_ms = tx
                    .duration_ns
                    .map(|ns| ns as f64 / 1_000_000.0)
                    .filter(|v| *v >= 0.0 && v.is_finite());
                if let Some(ms) = dur_ms {
                    flow_latencies.push(ms);
                    edge_entry.latencies_ms.push(ms);
                }
                for t in &tx.traces {
                    if !t.trace_id.is_empty() {
                        flow_traces.insert(t.trace_id.clone());
                    }
                }
                let ep_key = (
                    tx.operation.clone(),
                    truncate_chars(&tx.target, 96),
                    tx_proto.clone(),
                );
                let ep = edge_entry
                    .endpoints
                    .entry(ep_key.clone())
                    .or_insert_with(|| EndpointAcc {
                        method_or_op: ep_key.0,
                        target: ep_key.1,
                        protocol: ep_key.2,
                        ..Default::default()
                    });
                ep.count += 1;
                if is_err {
                    ep.error_count += 1;
                }
                if let Some(ms) = dur_ms {
                    ep.latencies_ms.push(ms);
                }
            }
        } else {
            *edge_entry
                .protocol_counts
                .entry(proto_label.clone())
                .or_insert(0) += 1;
            let dur_ms = flow.duration_ms();
            if dur_ms > 0.0 && dur_ms.is_finite() {
                flow_latencies.push(dur_ms);
                edge_entry.latencies_ms.push(dur_ms);
            }
            if flow.severity == Severity::Error {
                flow_errs += 1;
            } else if flow.severity == Severity::Warn {
                flow_warns += 1;
            }
        }

        // Flow-level transport / TLS / latency diagnostics.
        if let Some(flag) = flow.flag_text.as_deref().map(str::trim)
            && !flag.is_empty()
        {
            let sev = if flow.severity == Severity::Ok {
                Severity::Warn
            } else {
                flow.severity
            };
            flow_anomalies.push((truncate_chars(flag, 72), sev));
        }
        if syn_only && !has_reply {
            flow_anomalies.push(("TCP SYN 无响应 / 连接超时".to_string(), Severity::Error));
        }
        if resets > 0 {
            flow_anomalies.push(("TCP RST 连接重置 / 被拒绝".to_string(), Severity::Error));
        }
        if has_tls_alert {
            flow_anomalies.push(("TLS 握手失败 / 告警".to_string(), Severity::Error));
        }
        if retrans > 0 {
            flow_anomalies.push(("TCP 重传".to_string(), Severity::Warn));
        }
        let flow_dur_ms = flow.duration_ms();
        if flow_dur_ms >= 500.0 && flow.severity == Severity::Error {
            flow_anomalies.push(("响应高延迟 (≥500ms)".to_string(), Severity::Error));
        }
        if flow.severity == Severity::Error
            && !flow_anomalies.iter().any(|(_, s)| *s == Severity::Error)
        {
            flow_anomalies.push(("会话异常".to_string(), Severity::Error));
        }
        for (reason, sev) in &flow_anomalies {
            record_anomaly(
                &mut edge_entry.error_reasons,
                reason.clone(),
                *sev,
                Some(flow.id),
                1,
            );
        }

        edge_entry.flow_ids.insert(flow.id);
        edge_entry.flow_keys.insert(flow.key.canonical());
        edge_entry.request_count += req_count;
        edge_entry.packet_count += pkt_count;
        edge_entry.total_bytes += byte_count;
        edge_entry.error_count += flow_errs;
        edge_entry.warn_count += flow_warns;
        edge_entry.tcp_retransmissions += retrans;
        edge_entry.tcp_resets += resets;
        if let Some(ms) = tls_ms {
            edge_entry.tls_handshakes_ms.push(ms);
        }
        edge_entry.trace_ids.extend(flow_traces);
        if let Some(ref cn) = flow.capture_node {
            edge_entry.observed_on_nodes.insert(cn.clone());
        }

        // Update source node accumulator.
        {
            let snode = nodes_map.entry(src_id.clone()).or_insert_with(|| NodeAcc {
                id: src_id.clone(),
                label: src_label.clone(),
                ..Default::default()
            });
            snode.ips.insert(client_ip.clone());
            snode.protocols.insert(proto_label.clone());
            snode.outbound_flows += 1;
            snode.outbound_requests += req_count;
            snode.total_bytes += byte_count;
            if snode.kind_hint.is_none() {
                snode.kind_hint = src_kind_hint;
            }
            if let Some(ref cn) = flow.capture_node {
                snode.observed_on_nodes.insert(cn.clone());
                *snode.capture_node_counts.entry(cn.clone()).or_insert(0) += 1;
            }
        }

        // Update target node accumulator.
        {
            let dnode = nodes_map.entry(dst_id.clone()).or_insert_with(|| NodeAcc {
                id: dst_id.clone(),
                label: dst_label.clone(),
                ..Default::default()
            });
            dnode.ips.insert(server_ip.clone());
            dnode.protocols.insert(proto_label);
            dnode.inbound_flows += 1;
            dnode.inbound_requests += req_count;
            dnode.total_bytes += byte_count;
            dnode.error_count += flow_errs;
            dnode.warn_count += flow_warns;
            dnode.latencies_ms.extend(flow_latencies);
            for (reason, sev) in flow_anomalies {
                record_anomaly(&mut dnode.error_reasons, reason, sev, Some(flow.id), 1);
            }
            if let Some(kh) = dst_kind_hint {
                // Strong infra hints overwrite weaker hints.
                if matches!(
                    kh,
                    TopologyNodeKind::Database
                        | TopologyNodeKind::Cache
                        | TopologyNodeKind::Queue
                        | TopologyNodeKind::Dns
                        | TopologyNodeKind::Gateway
                ) || dnode.kind_hint.is_none()
                {
                    dnode.kind_hint = Some(kh);
                }
            }
            if let Some(ref cn) = flow.capture_node {
                dnode.observed_on_nodes.insert(cn.clone());
                *dnode.capture_node_counts.entry(cn.clone()).or_insert(0) += 1;
            }
        }
    }

    // Materialize initial edges with metrics & dual-vantage analysis.
    let edge_keys: HashSet<(String, String)> = edges_map.keys().cloned().collect();
    let mut edges: Vec<TopologyEdge> = Vec::with_capacity(edges_map.len());
    for ((src, dst), acc) in edges_map {
        let mut proto_list: Vec<(String, usize)> = acc.protocol_counts.into_iter().collect();
        proto_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let primary_protocol = proto_list
            .first()
            .map(|(p, _)| p.clone())
            .unwrap_or_else(|| "TCP".to_string());
        let protocols: Vec<String> = proto_list.into_iter().map(|(p, _)| p).collect();

        let flow_count = acc.flow_ids.len();
        let denom = if acc.request_count > 0 {
            acc.request_count
        } else {
            flow_count.max(1)
        };
        let error_rate_pct = (acc.error_count as f64 / denom as f64) * 100.0;

        let mut lats = acc.latencies_ms;
        lats.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p50_ms = percentile(&lats, 0.50);
        let p95_ms = percentile(&lats, 0.95);
        let p99_ms = percentile(&lats, 0.99);
        let avg_ms = (!lats.is_empty()).then(|| lats.iter().sum::<f64>() / lats.len() as f64);

        let tls_handshake_avg_ms = (!acc.tls_handshakes_ms.is_empty()).then(|| {
            acc.tls_handshakes_ms.iter().sum::<f64>() / acc.tls_handshakes_ms.len() as f64
        });

        // Dual-vantage transit & packet drop check.
        let mut transit_deltas: Vec<f64> = Vec::new();
        let mut packet_drop_suspected = false;
        for fk in &acc.flow_keys {
            if let Some(obs_list) = key_vantages.get(fk) {
                let mut distinct_nodes: HashSet<&str> = HashSet::new();
                for o in obs_list {
                    distinct_nodes.insert(o.node.as_str());
                }
                if distinct_nodes.len() >= 2 {
                    let min_ts = obs_list.iter().map(|o| o.first_ts_cal).min().unwrap_or(0);
                    let max_ts = obs_list.iter().map(|o| o.first_ts_cal).max().unwrap_or(0);
                    let delta_ms = max_ts.saturating_sub(min_ts) as f64 / 1_000_000.0;
                    if (0.0..=5000.0).contains(&delta_ms) {
                        transit_deltas.push(delta_ms);
                    }
                    let any_retrans_or_rst = obs_list.iter().any(|o| o.retrans > 0 || o.rst > 0);
                    let any_syn_no_reply = obs_list.iter().any(|o| o.syn_only && !o.has_reply);
                    let any_has_reply = obs_list.iter().any(|o| o.has_reply);
                    if (any_syn_no_reply && any_has_reply)
                        || (any_retrans_or_rst && obs_list.iter().any(|o| o.retrans == 0))
                    {
                        packet_drop_suspected = true;
                    }
                }
            }
        }
        let net_transit_ms = (!transit_deltas.is_empty())
            .then(|| transit_deltas.iter().sum::<f64>() / transit_deltas.len() as f64);

        let severity = if acc.error_count > 0
            || acc.tcp_resets > 0
            || p95_ms.is_some_and(|p| p >= 500.0)
            || packet_drop_suspected
        {
            Severity::Error
        } else if acc.warn_count > 0
            || acc.tcp_retransmissions > 0
            || p95_ms.is_some_and(|p| p >= 100.0)
        {
            Severity::Warn
        } else {
            Severity::Ok
        };

        let mut top_endpoints: Vec<TopologyEndpointStat> = acc
            .endpoints
            .into_values()
            .map(|mut ep| {
                ep.latencies_ms
                    .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let ep_p95 = percentile(&ep.latencies_ms, 0.95);
                let ep_max = ep.latencies_ms.last().copied();
                TopologyEndpointStat {
                    method_or_op: ep.method_or_op,
                    target: ep.target,
                    protocol: ep.protocol,
                    count: ep.count,
                    error_count: ep.error_count,
                    p95_ms: ep_p95,
                    max_ms: ep_max,
                }
            })
            .collect();
        top_endpoints.sort_by(|a, b| {
            b.error_count
                .cmp(&a.error_count)
                .then_with(|| {
                    b.p95_ms
                        .unwrap_or(0.0)
                        .partial_cmp(&a.p95_ms.unwrap_or(0.0))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.count.cmp(&a.count))
        });
        top_endpoints.truncate(8);

        let bidirectional = src != dst && edge_keys.contains(&(dst.clone(), src.clone()));
        let edge_id = format!("{src}->{dst}");

        edges.push(TopologyEdge {
            id: edge_id,
            source: src,
            target: dst,
            protocols,
            primary_protocol,
            flow_ids: acc.flow_ids.into_iter().collect(),
            flow_count,
            request_count: acc.request_count,
            packet_count: acc.packet_count,
            total_bytes: acc.total_bytes,
            error_count: acc.error_count,
            warn_count: acc.warn_count,
            error_rate_pct,
            p50_ms,
            p95_ms,
            p99_ms,
            avg_ms,
            tcp_retransmissions: acc.tcp_retransmissions,
            tcp_resets: acc.tcp_resets,
            tls_handshake_avg_ms,
            trace_ids: acc.trace_ids.into_iter().collect(),
            observed_on_nodes: acc.observed_on_nodes.into_iter().collect(),
            net_transit_ms,
            packet_drop_suspected,
            severity,
            error_reasons: finalize_anomalies(acc.error_reasons),
            top_endpoints,
            bidirectional,
            route_points: Vec::new(),
        });
    }

    // Apply `only_anomalies` filter before node materialization.
    if options.only_anomalies {
        edges.retain(|e| {
            e.severity != Severity::Ok
                || e.error_count > 0
                || e.tcp_retransmissions > 0
                || e.tcp_resets > 0
                || e.p95_ms.is_some_and(|p| p >= 100.0)
        });
        let active_nodes: HashSet<&str> = edges
            .iter()
            .flat_map(|e| [e.source.as_str(), e.target.as_str()])
            .collect();
        nodes_map.retain(|id, _| active_nodes.contains(id.as_str()));
    }

    // Collect enterprise/intranet IPv4 /16 prefixes observed on capture nodes so
    // non-RFC1918 corporate LAN ranges (e.g. 192.40.x.x) are not misclassified as External.
    let internal_v4_prefixes = collect_capture_v4_prefixes(&distinct_capture_nodes);

    // Materialize nodes.
    let mut nodes: Vec<TopologyNode> = nodes_map
        .into_values()
        .map(|mut acc| {
            acc.latencies_ms
                .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let p95_ms = percentile(&acc.latencies_ms, 0.95);
            let severity = if acc.error_count > 0 || p95_ms.is_some_and(|p| p >= 500.0) {
                Severity::Error
            } else if acc.warn_count > 0 || p95_ms.is_some_and(|p| p >= 100.0) {
                Severity::Warn
            } else {
                Severity::Ok
            };

            let ips: Vec<String> = acc.ips.into_iter().collect();
            let protocols: Vec<String> = acc.protocols.into_iter().collect();
            let observed_on_nodes: Vec<String> = acc.observed_on_nodes.into_iter().collect();

            let capture_node = if options.granularity == TopologyGranularity::Hybrid
                && distinct_capture_nodes.len() >= 2
            {
                acc.capture_node_counts
                    .into_iter()
                    .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                    .map(|(n, _)| n)
            } else {
                None
            };

            let kind = classify_node_kind(
                acc.kind_hint,
                &acc.label,
                &ips,
                acc.inbound_flows,
                acc.outbound_flows,
                &internal_v4_prefixes,
            );

            let subtitle = if !ips.is_empty() && ips.len() == 1 && acc.label != ips[0] {
                ips[0].clone()
            } else if !protocols.is_empty() {
                protocols
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" · ")
            } else {
                kind.as_str().to_string()
            };

            TopologyNode {
                id: acc.id,
                label: acc.label,
                subtitle,
                kind,
                capture_node,
                observed_on_nodes,
                ips,
                protocols,
                inbound_flows: acc.inbound_flows,
                outbound_flows: acc.outbound_flows,
                inbound_requests: acc.inbound_requests,
                outbound_requests: acc.outbound_requests,
                total_bytes: acc.total_bytes,
                error_count: acc.error_count,
                warn_count: acc.warn_count,
                severity,
                p95_ms,
                error_reasons: finalize_anomalies(acc.error_reasons),
                collapsed_member_count: acc.collapsed_member_count,
                collapsed_members: Vec::new(),
                layer: 0,
                order_in_layer: 0,
                x: 0.0,
                y: 0.0,
            }
        })
        .collect();

    // Anti-hairball node folding.
    // Core business nodes always keep their top-N budget so toggling DNS on acts as a true
    // non-destructive overlay (up to 8 bonus DNS slots) instead of evicting business services.
    let max_nodes = options.max_nodes.max(4);
    let mut collapsed_node_count = 0usize;
    let is_pure_dns = |n: &TopologyNode| {
        n.kind == TopologyNodeKind::Dns || (n.protocols.len() == 1 && n.protocols[0] == "DNS")
    };
    let business_count = nodes.iter().filter(|n| !is_pure_dns(n)).count();
    let dns_count = nodes.len().saturating_sub(business_count);
    let needs_fold = business_count > max_nodes
        || (options.include_dns_and_control && dns_count > 8)
        || (!options.include_dns_and_control && nodes.len() > max_nodes);
    if needs_fold {
        let score_node = |n: &TopologyNode| -> (bool, usize) {
            let is_important = n.error_count > 0 || n.warn_count > 0;
            let total_reqs = n.inbound_requests + n.outbound_requests;
            let total_flows = n.inbound_flows + n.outbound_flows;
            let score = total_reqs + total_flows * 2 + n.error_count * 10;
            (is_important, score)
        };
        let mut biz_ranked: Vec<(usize, bool, usize)> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !is_pure_dns(n))
            .map(|(idx, n)| {
                let (imp, sc) = score_node(n);
                (idx, imp, sc)
            })
            .collect();
        biz_ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| nodes[a.0].id.cmp(&nodes[b.0].id))
        });

        let mut dns_ranked: Vec<(usize, bool, usize)> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| is_pure_dns(n))
            .map(|(idx, n)| {
                let (imp, sc) = score_node(n);
                (idx, imp, sc)
            })
            .collect();
        dns_ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| nodes[a.0].id.cmp(&nodes[b.0].id))
        });

        let has_extra_dns_fold = options.include_dns_and_control && dns_ranked.len() > 8;
        let biz_keep_limit = if business_count > max_nodes || has_extra_dns_fold {
            max_nodes.saturating_sub(1).max(1)
        } else {
            max_nodes
        };
        let mut keep_ids: HashSet<String> = HashSet::new();
        for (idx, _, _) in biz_ranked.iter().take(biz_keep_limit) {
            keep_ids.insert(nodes[*idx].id.clone());
        }
        if options.include_dns_and_control {
            for (idx, _, _) in dns_ranked.iter().take(8) {
                keep_ids.insert(nodes[*idx].id.clone());
            }
        }
        let fold_ids: HashSet<String> = nodes
            .iter()
            .filter(|n| !keep_ids.contains(&n.id))
            .map(|n| n.id.clone())
            .collect();
        if !fold_ids.is_empty() {
            collapsed_node_count = fold_ids.len();
            let folded_nodes: Vec<TopologyNode> = nodes
                .iter()
                .filter(|n| fold_ids.contains(&n.id))
                .cloned()
                .collect();
            nodes.retain(|n| keep_ids.contains(&n.id));

            let mut collapsed_reasons: Vec<TopologyAnomalyItem> = Vec::new();
            for n in &folded_nodes {
                if !n.error_reasons.is_empty() {
                    merge_anomaly_vecs(&mut collapsed_reasons, n.error_reasons.clone());
                }
            }
            let mut collapsed_members: Vec<CollapsedMemberBrief> = folded_nodes
                .iter()
                .map(|n| CollapsedMemberBrief {
                    id: n.id.clone(),
                    label: n.label.clone(),
                    kind: n.kind,
                    requests: n.inbound_requests + n.outbound_requests,
                    total_bytes: n.total_bytes,
                    error_count: n.error_count,
                })
                .collect();
            collapsed_members.sort_by(|a, b| {
                b.error_count
                    .cmp(&a.error_count)
                    .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                    .then_with(|| a.label.cmp(&b.label))
            });
            collapsed_members.truncate(60);

            let collapsed_node = TopologyNode {
                id: COLLAPSED_NODE_ID.to_string(),
                label: format!("Other Nodes ({collapsed_node_count})"),
                subtitle: format!("{collapsed_node_count} folded"),
                kind: TopologyNodeKind::CollapsedGroup,
                capture_node: None,
                observed_on_nodes: folded_nodes
                    .iter()
                    .flat_map(|n| n.observed_on_nodes.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                ips: Vec::new(),
                protocols: folded_nodes
                    .iter()
                    .flat_map(|n| n.protocols.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                inbound_flows: folded_nodes.iter().map(|n| n.inbound_flows).sum(),
                outbound_flows: folded_nodes.iter().map(|n| n.outbound_flows).sum(),
                inbound_requests: folded_nodes.iter().map(|n| n.inbound_requests).sum(),
                outbound_requests: folded_nodes.iter().map(|n| n.outbound_requests).sum(),
                total_bytes: folded_nodes.iter().map(|n| n.total_bytes).sum(),
                error_count: folded_nodes.iter().map(|n| n.error_count).sum(),
                warn_count: folded_nodes.iter().map(|n| n.warn_count).sum(),
                severity: folded_nodes
                    .iter()
                    .map(|n| n.severity)
                    .max_by_key(|s| severity_rank(*s))
                    .unwrap_or(Severity::Ok),
                p95_ms: folded_nodes
                    .iter()
                    .filter_map(|n| n.p95_ms)
                    .fold(None, |acc: Option<f64>, v| {
                        Some(acc.map_or(v, |a| a.max(v)))
                    }),
                error_reasons: collapsed_reasons,
                collapsed_member_count: collapsed_node_count,
                collapsed_members,
                layer: 0,
                order_in_layer: 0,
                x: 0.0,
                y: 0.0,
            };
            nodes.push(collapsed_node);

            // Re-route & merge edges pointing to/from folded nodes.
            let mut merged_edges: BTreeMap<(String, String), TopologyEdge> = BTreeMap::new();
            for mut e in edges {
                if fold_ids.contains(&e.source) {
                    e.source = COLLAPSED_NODE_ID.to_string();
                }
                if fold_ids.contains(&e.target) {
                    e.target = COLLAPSED_NODE_ID.to_string();
                }
                if e.source == e.target && e.source == COLLAPSED_NODE_ID {
                    continue;
                }
                let key = (e.source.clone(), e.target.clone());
                if let Some(existing) = merged_edges.get_mut(&key) {
                    merge_edge_into(existing, e);
                } else {
                    e.id = format!("{}->{}", e.source, e.target);
                    merged_edges.insert(key, e);
                }
            }
            let new_keys: HashSet<(String, String)> = merged_edges.keys().cloned().collect();
            edges = merged_edges.into_values().collect();
            for e in &mut edges {
                e.bidirectional = e.source != e.target
                    && new_keys.contains(&(e.target.clone(), e.source.clone()));
            }
        }
    }

    // Deterministic Sugiyama-lite layered DAG layout (with disjoint horizontal
    // capture-node swimlanes in multi-node Hybrid mode so group boxes never overlap).
    let use_hybrid_swimlanes =
        options.granularity == TopologyGranularity::Hybrid && distinct_capture_nodes.len() >= 2;
    let (canvas_width, canvas_height) = assign_layered_layout(
        &mut nodes,
        &edges,
        if use_hybrid_swimlanes {
            Some(&distinct_capture_nodes)
        } else {
            None
        },
    );

    // Build Hybrid capture-node group boxes.
    let mut groups = if use_hybrid_swimlanes {
        build_group_boxes(&nodes, &distinct_capture_nodes)
    } else {
        Vec::new()
    };

    // Compute clean orthogonal Manhattan channel routing coordinates for all edges.
    let (min_x, min_y, max_x, max_y) =
        compute_orthogonal_routes(&nodes, &mut edges, NODE_W, NODE_H);
    let shift_x = if min_x < 24.0 { 24.0 - min_x } else { 0.0 };
    let shift_y = if min_y < 24.0 { 24.0 - min_y } else { 0.0 };
    if shift_x > 0.0 || shift_y > 0.0 {
        for n in &mut nodes {
            n.x += shift_x;
            n.y += shift_y;
        }
        for g in &mut groups {
            g.x += shift_x;
            g.y += shift_y;
        }
        for e in &mut edges {
            for pt in &mut e.route_points {
                pt.0 += shift_x;
                pt.1 += shift_y;
            }
        }
    }
    let canvas_width = canvas_width.max(max_x + shift_x + PAD_X);
    let canvas_height = canvas_height.max(max_y + shift_y + PAD_Y);

    TopologyGraph {
        granularity: options.granularity,
        nodes,
        edges,
        groups,
        total_flows_considered,
        filtered_noise_flows,
        collapsed_node_count,
        distinct_capture_nodes,
        canvas_width,
        canvas_height,
    }
}

fn merge_edge_into(dst: &mut TopologyEdge, src: TopologyEdge) {
    let mut proto_set: BTreeSet<String> = dst.protocols.iter().cloned().collect();
    proto_set.extend(src.protocols);
    dst.protocols = proto_set.into_iter().collect();

    let mut fid_set: BTreeSet<FlowId> = dst.flow_ids.iter().copied().collect();
    fid_set.extend(src.flow_ids);
    dst.flow_ids = fid_set.into_iter().collect();
    dst.flow_count = dst.flow_ids.len();

    dst.request_count += src.request_count;
    dst.packet_count += src.packet_count;
    dst.total_bytes += src.total_bytes;
    dst.error_count += src.error_count;
    dst.warn_count += src.warn_count;
    let denom = if dst.request_count > 0 {
        dst.request_count
    } else {
        dst.flow_count.max(1)
    };
    dst.error_rate_pct = (dst.error_count as f64 / denom as f64) * 100.0;
    dst.tcp_retransmissions += src.tcp_retransmissions;
    dst.tcp_resets += src.tcp_resets;
    dst.packet_drop_suspected |= src.packet_drop_suspected;
    if severity_rank(src.severity) > severity_rank(dst.severity) {
        dst.severity = src.severity;
    }
    dst.p95_ms = match (dst.p95_ms, src.p95_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    dst.p99_ms = match (dst.p99_ms, src.p99_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    dst.p50_ms = match (dst.p50_ms, src.p50_ms) {
        (Some(a), Some(b)) => Some((a + b) * 0.5),
        (a, b) => a.or(b),
    };
    dst.avg_ms = match (dst.avg_ms, src.avg_ms) {
        (Some(a), Some(b)) => Some((a + b) * 0.5),
        (a, b) => a.or(b),
    };
    let mut tids: BTreeSet<String> = dst.trace_ids.iter().cloned().collect();
    tids.extend(src.trace_ids);
    dst.trace_ids = tids.into_iter().collect();

    let mut obs: BTreeSet<String> = dst.observed_on_nodes.iter().cloned().collect();
    obs.extend(src.observed_on_nodes);
    dst.observed_on_nodes = obs.into_iter().collect();

    if !src.error_reasons.is_empty() {
        merge_anomaly_vecs(&mut dst.error_reasons, src.error_reasons);
    }
}

fn record_anomaly(
    map: &mut HashMap<(String, Severity), (usize, Option<FlowId>)>,
    reason: String,
    severity: Severity,
    sample_flow_id: Option<FlowId>,
    count: usize,
) {
    let entry = map.entry((reason, severity)).or_insert((0, sample_flow_id));
    entry.0 += count;
    if entry.1.is_none() {
        entry.1 = sample_flow_id;
    }
}

fn finalize_anomalies(
    map: HashMap<(String, Severity), (usize, Option<FlowId>)>,
) -> Vec<TopologyAnomalyItem> {
    let mut items: Vec<TopologyAnomalyItem> = map
        .into_iter()
        .map(
            |((reason, severity), (count, sample_flow_id))| TopologyAnomalyItem {
                reason,
                count,
                severity,
                sample_flow_id,
            },
        )
        .collect();
    items.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    items.truncate(6);
    items
}

fn merge_anomaly_vecs(dst: &mut Vec<TopologyAnomalyItem>, src: Vec<TopologyAnomalyItem>) {
    let mut map: HashMap<(String, Severity), (usize, Option<FlowId>)> = HashMap::new();
    for item in dst.drain(..) {
        record_anomaly(
            &mut map,
            item.reason,
            item.severity,
            item.sample_flow_id,
            item.count,
        );
    }
    for item in src {
        record_anomaly(
            &mut map,
            item.reason,
            item.severity,
            item.sample_flow_id,
            item.count,
        );
    }
    *dst = finalize_anomalies(map);
}

/// Computes deterministic orthogonal Manhattan channel routing coordinates for every edge.
///
/// Returns `(min_x, min_y, max_x, max_y)` spanning all nodes and routed bypass bus lanes.
pub fn compute_orthogonal_routes(
    nodes: &[TopologyNode],
    edges: &mut [TopologyEdge],
    node_w: f32,
    node_h: f32,
) -> (f32, f32, f32, f32) {
    if nodes.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }

    let node_by_id: HashMap<&str, &TopologyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let min_node_x = nodes.iter().map(|n| n.x).fold(f32::INFINITY, f32::min);
    let min_node_y = nodes.iter().map(|n| n.y).fold(f32::INFINITY, f32::min);
    let max_node_x = nodes
        .iter()
        .map(|n| n.x + node_w)
        .fold(f32::NEG_INFINITY, f32::max);
    let max_node_y = nodes
        .iter()
        .map(|n| n.y + node_h)
        .fold(f32::NEG_INFINITY, f32::max);
    let mid_node_y = (min_node_y + max_node_y) * 0.5;

    if edges.is_empty() {
        return (min_node_x, min_node_y, max_node_x, max_node_y);
    }

    let port_pad = (node_h * 0.5).min(10.0);
    let assign_ports = |node_y: f32, count: usize, rank: usize| -> f32 {
        if count <= 1 {
            return node_y + node_h * 0.5;
        }
        let span = (node_h - port_pad * 2.0).max(0.0);
        let step = span / ((count - 1) as f32);
        node_y + port_pad + step * (rank as f32)
    };

    // 1. Distributed port anchors (right edge for outgoing, left edge for incoming).
    let mut out_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut in_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, e) in edges.iter_mut().enumerate() {
        if node_by_id.contains_key(e.source.as_str()) && node_by_id.contains_key(e.target.as_str())
        {
            out_groups.entry(e.source.clone()).or_default().push(idx);
            in_groups.entry(e.target.clone()).or_default().push(idx);
        } else {
            e.route_points.clear();
        }
    }

    let mut out_ports: Vec<(f32, f32)> = vec![(0.0, 0.0); edges.len()];
    let mut in_ports: Vec<(f32, f32)> = vec![(0.0, 0.0); edges.len()];

    for (src_id, group) in &mut out_groups {
        let src = node_by_id[src_id.as_str()];
        group.sort_by(|&a, &b| {
            let da = node_by_id[edges[a].target.as_str()];
            let db = node_by_id[edges[b].target.as_str()];
            let ca = da.y + node_h * 0.5;
            let cb = db.y + node_h * 0.5;
            ca.partial_cmp(&cb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| da.x.partial_cmp(&db.x).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| edges[a].id.cmp(&edges[b].id))
        });
        let count = group.len();
        for (rank, &eidx) in group.iter().enumerate() {
            out_ports[eidx] = (src.x + node_w, assign_ports(src.y, count, rank));
        }
    }

    for (dst_id, group) in &mut in_groups {
        let dst = node_by_id[dst_id.as_str()];
        group.sort_by(|&a, &b| {
            let sa = node_by_id[edges[a].source.as_str()];
            let sb = node_by_id[edges[b].source.as_str()];
            let ca = sa.y + node_h * 0.5;
            let cb = sb.y + node_h * 0.5;
            ca.partial_cmp(&cb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| sa.x.partial_cmp(&sb.x).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| edges[a].id.cmp(&edges[b].id))
        });
        let count = group.len();
        for (rank, &eidx) in group.iter().enumerate() {
            in_ports[eidx] = (dst.x, assign_ports(dst.y, count, rank));
        }
    }

    // 2. Detect disjoint vertical swimlanes (Hybrid multi-node mode) so cross-lane edges
    //    NEVER get stuffed into a narrow intra-lane gap or slice through swimlane headers.
    let lane_keys: Vec<Option<&str>> = {
        let mut seen: Vec<Option<&str>> = Vec::new();
        for n in nodes {
            if !seen.contains(&n.capture_node.as_deref()) {
                seen.push(n.capture_node.as_deref());
            }
        }
        seen
    };
    let mut lane_bounds: HashMap<Option<&str>, (f32, f32)> = HashMap::new();
    for &lk in &lane_keys {
        let mut lmin = f32::INFINITY;
        let mut lmax = f32::NEG_INFINITY;
        for n in nodes.iter().filter(|n| n.capture_node.as_deref() == lk) {
            lmin = lmin.min(n.y);
            lmax = lmax.max(n.y + node_h);
        }
        if lmin.is_finite() {
            lane_bounds.insert(lk, (lmin, lmax));
        }
    }
    let has_disjoint_swimlanes = lane_keys.len() >= 2 && {
        let mut ranges: Vec<(f32, f32)> = lane_bounds.values().copied().collect();
        ranges.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        ranges.windows(2).all(|w| w[1].0 >= w[0].1 + 8.0)
    };

    // 3. Partition edges into routing classes.
    let mut adj_gaps: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut cross_lane_edges: Vec<usize> = Vec::new();
    let mut top_bus_edges: Vec<usize> = Vec::new();
    let mut bot_bus_edges: Vec<usize> = Vec::new();
    let mut self_loops: Vec<usize> = Vec::new();

    for (idx, e) in edges.iter().enumerate() {
        let (Some(&src), Some(&dst)) = (
            node_by_id.get(e.source.as_str()),
            node_by_id.get(e.target.as_str()),
        ) else {
            continue;
        };
        if src.id == dst.id {
            self_loops.push(idx);
        } else if has_disjoint_swimlanes && src.capture_node != dst.capture_node {
            cross_lane_edges.push(idx);
        } else if dst.layer == src.layer + 1 && dst.x > src.x + node_w {
            adj_gaps.entry(src.layer).or_default().push(idx);
        } else {
            let avg_cy = (src.y + dst.y) * 0.5 + node_h * 0.5;
            if avg_cy <= mid_node_y {
                top_bus_edges.push(idx);
            } else {
                bot_bus_edges.push(idx);
            }
        }
    }

    // Case 1: Same-swimlane adjacent forward edges with dedicated vertical gap tracks.
    for group in adj_gaps.values_mut() {
        group.sort_by(|&a, &b| {
            out_ports[a]
                .1
                .partial_cmp(&out_ports[b].1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    in_ports[a]
                        .1
                        .partial_cmp(&in_ports[b].1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| edges[a].id.cmp(&edges[b].id))
        });
        let count = group.len();
        for (rank, &eidx) in group.iter().enumerate() {
            let (x_out, y_out) = out_ports[eidx];
            let (x_in, y_in) = in_ports[eidx];
            if (y_out - y_in).abs() < 2.0 {
                edges[eidx].route_points = simplify_orthogonal(vec![(x_out, y_out), (x_in, y_in)]);
            } else {
                let gap = (x_in - x_out).max(0.0);
                let track_step = ((gap - 24.0) / ((count + 1) as f32)).clamp(5.0, 12.0);
                let total_span = ((count.saturating_sub(1)) as f32) * track_step;
                let gap_mid = (x_out + x_in) * 0.5;
                let raw_track = gap_mid - total_span * 0.5 + (rank as f32) * track_step;
                let min_track = x_out + 12.0_f32.min(gap * 0.25);
                let max_track = x_in - 12.0_f32.min(gap * 0.25);
                let x_track = if min_track <= max_track {
                    raw_track.clamp(min_track, max_track)
                } else {
                    gap_mid
                };
                edges[eidx].route_points = simplify_orthogonal(vec![
                    (x_out, y_out),
                    (x_track, y_out),
                    (x_track, y_in),
                    (x_in, y_in),
                ]);
            }
        }
    }

    // Case 1b: Hybrid cross-swimlane edges routed via per-lane horizontal gutters and a
    // dedicated outer right-hand vertical bus outside ALL swimlane containers and headers.
    if !cross_lane_edges.is_empty() {
        cross_lane_edges.sort_by(|&a, &b| {
            let sa = node_by_id[edges[a].source.as_str()];
            let sb = node_by_id[edges[b].source.as_str()];
            let da = node_by_id[edges[a].target.as_str()];
            let db = node_by_id[edges[b].target.as_str()];
            sa.y.partial_cmp(&sb.y)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| da.y.partial_cmp(&db.y).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| edges[a].id.cmp(&edges[b].id))
        });
        let mut src_lane_rank: HashMap<Option<&str>, usize> = HashMap::new();
        let mut dst_lane_rank: HashMap<Option<&str>, usize> = HashMap::new();
        let mut exit_col_rank: HashMap<(Option<&str>, usize), usize> = HashMap::new();
        let mut entry_col_rank: HashMap<(Option<&str>, usize), usize> = HashMap::new();
        for (bus_idx, &eidx) in cross_lane_edges.iter().enumerate() {
            let src = node_by_id[edges[eidx].source.as_str()];
            let dst = node_by_id[edges[eidx].target.as_str()];
            let (x_out, y_out) = out_ports[eidx];
            let (x_in, y_in) = in_ports[eidx];

            let s_key = src.capture_node.as_deref();
            let d_key = dst.capture_node.as_deref();
            let (_, s_max_y) = lane_bounds
                .get(&s_key)
                .copied()
                .unwrap_or((src.y, src.y + node_h));
            let (_, d_max_y) = lane_bounds
                .get(&d_key)
                .copied()
                .unwrap_or((dst.y, dst.y + node_h));

            let sg_rank = {
                let c = src_lane_rank.entry(s_key).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };
            let dg_rank = {
                let c = dst_lane_rank.entry(d_key).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };
            let ex_r = {
                let c = exit_col_rank.entry((s_key, src.layer)).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };
            let en_r = {
                let c = entry_col_rank.entry((d_key, dst.layer)).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };

            let x_exit = x_out + 10.0 + ((ex_r % 6) as f32) * 5.0;
            let x_entry = x_in - 10.0 - ((en_r % 6) as f32) * 5.0;
            // Horizontal corridors sit strictly below each lane's card row and above the next header.
            let y_src_gutter = s_max_y + 22.0 + ((sg_rank % 6) as f32) * 5.0;
            let y_dst_gutter = d_max_y + 26.0 + ((dg_rank % 6) as f32) * 5.0;
            let x_outer_bus = max_node_x + 30.0 + (bus_idx as f32) * 7.0;

            edges[eidx].route_points = simplify_orthogonal(vec![
                (x_out, y_out),
                (x_exit, y_out),
                (x_exit, y_src_gutter),
                (x_outer_bus, y_src_gutter),
                (x_outer_bus, y_dst_gutter),
                (x_entry, y_dst_gutter),
                (x_entry, y_in),
                (x_in, y_in),
            ]);
        }
    }

    // Track per-column exit/entry stub offsets so bypass vertical lines stay separated.
    let mut col_exit_counts: HashMap<usize, usize> = HashMap::new();
    let mut col_entry_counts: HashMap<usize, usize> = HashMap::new();
    let mut route_bus_group = |group: &mut [usize], is_top: bool, edges: &mut [TopologyEdge]| {
        group.sort_by(|&a, &b| {
            let sa = node_by_id[edges[a].source.as_str()];
            let sb = node_by_id[edges[b].source.as_str()];
            let da = node_by_id[edges[a].target.as_str()];
            let db = node_by_id[edges[b].target.as_str()];
            sa.layer
                .cmp(&sb.layer)
                .then_with(|| da.layer.cmp(&db.layer))
                .then_with(|| edges[a].id.cmp(&edges[b].id))
        });
        for (lane, &eidx) in group.iter().enumerate() {
            let src = node_by_id[edges[eidx].source.as_str()];
            let dst = node_by_id[edges[eidx].target.as_str()];
            let (x_out, y_out) = out_ports[eidx];
            let (x_in, y_in) = in_ports[eidx];
            let exit_rank = {
                let c = col_exit_counts.entry(src.layer).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };
            let entry_rank = {
                let c = col_entry_counts.entry(dst.layer).or_insert(0);
                let r = *c;
                *c += 1;
                r
            };
            let x_exit = x_out + 12.0 + (exit_rank as f32) * 6.0;
            let x_entry = x_in - 12.0 - (entry_rank as f32) * 6.0;
            let y_bus = if is_top {
                min_node_y - 16.0 - (lane as f32) * 7.0
            } else {
                max_node_y + 16.0 + (lane as f32) * 7.0
            };
            edges[eidx].route_points = simplify_orthogonal(vec![
                (x_out, y_out),
                (x_exit, y_out),
                (x_exit, y_bus),
                (x_entry, y_bus),
                (x_entry, y_in),
                (x_in, y_in),
            ]);
        }
    };

    // Cases 2 & 3: Multi-column bypass, same-column vertical, and back-edges.
    route_bus_group(&mut top_bus_edges, true, edges);
    route_bus_group(&mut bot_bus_edges, false, edges);

    // Self-loops: neat 6-point orthogonal top loop around the node card.
    self_loops.sort_by(|&a, &b| edges[a].id.cmp(&edges[b].id));
    for (lane, &eidx) in self_loops.iter().enumerate() {
        let src = node_by_id[edges[eidx].source.as_str()];
        let (x_out, y_out) = out_ports[eidx];
        let (x_in, y_in) = in_ports[eidx];
        let stub = 14.0 + (lane as f32) * 6.0;
        let y_top = src.y - 14.0 - (lane as f32) * 7.0;
        edges[eidx].route_points = simplify_orthogonal(vec![
            (x_out, y_out),
            (x_out + stub, y_out),
            (x_out + stub, y_top),
            (x_in - stub, y_top),
            (x_in - stub, y_in),
            (x_in, y_in),
        ]);
    }

    // 3. Compute overall bounds including all routed points.
    let mut min_x = min_node_x;
    let mut min_y = min_node_y;
    let mut max_x = max_node_x;
    let mut max_y = max_node_y;
    for e in edges.iter() {
        for &(px, py) in &e.route_points {
            min_x = min_x.min(px);
            min_y = min_y.min(py);
            max_x = max_x.max(px);
            max_y = max_y.max(py);
        }
    }
    (min_x, min_y, max_x, max_y)
}

fn simplify_orthogonal(points: Vec<(f32, f32)>) -> Vec<(f32, f32)> {
    const EPS: f32 = 0.01;
    let mut dedup: Vec<(f32, f32)> = Vec::with_capacity(points.len());
    for pt in points {
        if let Some(last) = dedup.last()
            && (last.0 - pt.0).abs() <= EPS
            && (last.1 - pt.1).abs() <= EPS
        {
            continue;
        }
        dedup.push(pt);
    }
    if dedup.len() <= 2 {
        return dedup;
    }
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(dedup.len());
    for pt in dedup {
        while out.len() >= 2 {
            let a = out[out.len() - 2];
            let b = out[out.len() - 1];
            let same_x = (a.0 - b.0).abs() <= EPS && (b.0 - pt.0).abs() <= EPS;
            let same_y = (a.1 - b.1).abs() <= EPS && (b.1 - pt.1).abs() <= EPS;
            if same_x || same_y {
                out.pop();
            } else {
                break;
            }
        }
        out.push(pt);
    }
    out
}

fn assign_layered_layout(
    nodes: &mut [TopologyNode],
    edges: &[TopologyEdge],
    hybrid_swimlanes: Option<&[String]>,
) -> (f32, f32) {
    if nodes.is_empty() {
        return (PAD_X * 2.0 + NODE_W, PAD_Y * 2.0 + NODE_H);
    }

    let id_to_idx: HashMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.clone(), i))
        .collect();

    let n = nodes.len();
    let is_aux_node = |idx: usize| {
        matches!(
            nodes[idx].kind,
            TopologyNodeKind::Dns | TopologyNodeKind::CollapsedGroup
        )
    };
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut full_rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_deg: Vec<usize> = vec![0; n];

    for e in edges {
        let (Some(&u), Some(&v)) = (
            id_to_idx.get(e.source.as_str()),
            id_to_idx.get(e.target.as_str()),
        ) else {
            continue;
        };
        if u == v {
            continue;
        }
        if !full_rev_adj[v].contains(&u) {
            full_rev_adj[v].push(u);
        }
        // Keep DNS overlay & synthetic folded nodes out of the core DAG layering pass so
        // toggling `含 DNS` or folding tail nodes never stretches a 2-column graph into 4 columns.
        if is_aux_node(u) || is_aux_node(v) || e.primary_protocol == "DNS" {
            continue;
        }
        if adj[u].contains(&v) {
            continue;
        }
        adj[u].push(v);
        rev_adj[v].push(u);
        in_deg[v] += 1;
    }

    // Kahn-style topological pass with cycle breaking (core business nodes only).
    let mut layer: Vec<usize> = vec![0; n];
    let mut visited: Vec<bool> = (0..n).map(is_aux_node).collect();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut rem_in = in_deg.clone();

    let mut seeds: Vec<usize> = (0..n)
        .filter(|&i| !is_aux_node(i) && rem_in[i] == 0)
        .collect();
    seeds.sort_by(|&a, &b| {
        let ka = matches!(nodes[a].kind, TopologyNodeKind::Client);
        let kb = matches!(nodes[b].kind, TopologyNodeKind::Client);
        kb.cmp(&ka).then_with(|| nodes[a].id.cmp(&nodes[b].id))
    });
    for s in seeds {
        queue.push_back(s);
    }

    let core_total = visited.iter().filter(|&&v| !v).count();
    let mut processed = 0usize;
    while processed < core_total {
        let u = if let Some(u) = queue.pop_front() {
            if visited[u] {
                continue;
            }
            u
        } else {
            // Cycle detected: pick unvisited node with smallest remaining in-degree, highest out-degree.
            let next = (0..n).filter(|&i| !visited[i]).min_by(|&a, &b| {
                rem_in[a]
                    .cmp(&rem_in[b])
                    .then_with(|| adj[b].len().cmp(&adj[a].len()))
                    .then_with(|| nodes[a].id.cmp(&nodes[b].id))
            });
            match next {
                Some(idx) => idx,
                None => break,
            }
        };
        visited[u] = true;
        processed += 1;
        for &v in &adj[u] {
            if !visited[v] {
                layer[v] = layer[v].max(layer[u] + 1);
                rem_in[v] = rem_in[v].saturating_sub(1);
                if rem_in[v] == 0 {
                    queue.push_back(v);
                }
            }
        }
    }

    let mut max_layer = layer.iter().copied().max().unwrap_or(0);
    // Push sink infra nodes (Database / Cache / Queue) to the rightmost layer when max_layer >= 1.
    if max_layer >= 1 {
        for i in 0..n {
            if adj[i].is_empty()
                && matches!(
                    nodes[i].kind,
                    TopologyNodeKind::Database | TopologyNodeKind::Cache | TopologyNodeKind::Queue
                )
            {
                layer[i] = max_layer;
            }
        }
    } else if n > 1 && edges.iter().any(|e| e.source != e.target) {
        max_layer = 1;
    }

    // ALAP pull-right pass: slide nodes that only feed much deeper layers horizontally closer
    // to their nearest successor, balancing tall col 0 stacks and shortening horizontal bypass wires.
    if max_layer >= 2 {
        for _ in 0..max_layer {
            let mut moved = false;
            for i in 0..n {
                let min_succ = adj[i]
                    .iter()
                    .filter(|&&v| layer[v] > layer[i])
                    .map(|&v| layer[v])
                    .min();
                if let Some(target_layer) = min_succ
                    && target_layer > layer[i] + 1
                {
                    layer[i] = target_layer - 1;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
    }

    // Place auxiliary DNS & folded nodes cleanly next to their callers without stretching max_layer.
    let aux_cap = if max_layer >= 1 { max_layer } else { 1 };
    let mut aux_placed_any = false;
    for i in 0..n {
        if !is_aux_node(i) {
            continue;
        }
        let max_pred = full_rev_adj[i]
            .iter()
            .filter(|&&p| !is_aux_node(p))
            .map(|&p| layer[p])
            .max();
        layer[i] = match max_pred {
            Some(pl) => (pl + 1).min(aux_cap),
            None => aux_cap.min(1),
        };
        aux_placed_any = true;
    }
    if aux_placed_any && max_layer == 0 && layer.iter().any(|&l| l >= 1) {
        max_layer = 1;
    }

    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (i, &l) in layer.iter().enumerate() {
        nodes[i].layer = l;
        layers[l].push(i);
    }

    // Initial deterministic order inside each layer.
    for bucket in &mut layers {
        bucket.sort_by(|&a, &b| nodes[a].id.cmp(&nodes[b].id));
        for (pos, &idx) in bucket.iter().enumerate() {
            nodes[idx].order_in_layer = pos;
        }
    }

    // 2 passes of barycenter crossing minimization.
    for _ in 0..2 {
        // Forward sweep (by predecessors in earlier layers).
        for l in 1..=max_layer {
            let mut scored: Vec<(usize, f64)> = layers[l]
                .iter()
                .map(|&idx| {
                    let preds: Vec<f64> = rev_adj[idx]
                        .iter()
                        .filter(|&&p| nodes[p].layer < l)
                        .map(|&p| nodes[p].order_in_layer as f64)
                        .collect();
                    let bc = if preds.is_empty() {
                        nodes[idx].order_in_layer as f64
                    } else {
                        preds.iter().sum::<f64>() / preds.len() as f64
                    };
                    (idx, bc)
                })
                .collect();
            scored.sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| nodes[a.0].id.cmp(&nodes[b.0].id))
            });
            layers[l] = scored.into_iter().map(|(i, _)| i).collect();
            for (pos, &idx) in layers[l].iter().enumerate() {
                nodes[idx].order_in_layer = pos;
            }
        }
        // Backward sweep (by successors in later layers).
        for l in (0..max_layer).rev() {
            let mut scored: Vec<(usize, f64)> = layers[l]
                .iter()
                .map(|&idx| {
                    let succs: Vec<f64> = adj[idx]
                        .iter()
                        .filter(|&&s| nodes[s].layer > l)
                        .map(|&s| nodes[s].order_in_layer as f64)
                        .collect();
                    let bc = if succs.is_empty() {
                        nodes[idx].order_in_layer as f64
                    } else {
                        succs.iter().sum::<f64>() / succs.len() as f64
                    };
                    (idx, bc)
                })
                .collect();
            scored.sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| nodes[a.0].id.cmp(&nodes[b.0].id))
            });
            layers[l] = scored.into_iter().map(|(i, _)| i).collect();
            for (pos, &idx) in layers[l].iter().enumerate() {
                nodes[idx].order_in_layer = pos;
            }
        }
    }

    let num_cols = max_layer + 1;
    // Dynamically widen column gap when Hybrid intra-swimlane gaps carry many vertical wires.
    let effective_col_gap = if hybrid_swimlanes.is_some() {
        let mut max_intra_edges = 0usize;
        let mut gap_counts: HashMap<(Option<&str>, usize), usize> = HashMap::new();
        for e in edges {
            if let (Some(&u), Some(&v)) = (
                id_to_idx.get(e.source.as_str()),
                id_to_idx.get(e.target.as_str()),
            ) && nodes[u].capture_node == nodes[v].capture_node
                && nodes[v].layer == nodes[u].layer + 1
            {
                let c = gap_counts
                    .entry((nodes[u].capture_node.as_deref(), nodes[u].layer))
                    .or_insert(0);
                *c += 1;
                max_intra_edges = max_intra_edges.max(*c);
            }
        }
        ((max_intra_edges as f32) * 8.0 + 44.0).max(COL_GAP)
    } else {
        COL_GAP
    };
    let canvas_width = PAD_X * 2.0
        + (num_cols as f32) * NODE_W
        + ((num_cols.saturating_sub(1)) as f32) * effective_col_gap;

    if let Some(capture_nodes) = hybrid_swimlanes {
        // Assign disjoint vertical swimlanes per capture_node so Hybrid server
        // containers never overlap while preserving left-to-right topological layers.
        let mut lane_keys: Vec<Option<&str>> =
            capture_nodes.iter().map(|cn| Some(cn.as_str())).collect();
        if nodes.iter().any(|n| n.capture_node.is_none()) {
            lane_keys.push(None);
        }

        let lane_gap = GROUP_PAD * 2.0 + 60.0;
        let mut cur_y = PAD_Y;
        let mut laid_out_any = false;

        for lane_key in lane_keys {
            let mut per_col: Vec<Vec<usize>> = vec![Vec::new(); num_cols];
            for (l, bucket) in layers.iter().enumerate() {
                for &idx in bucket {
                    if nodes[idx].capture_node.as_deref() == lane_key {
                        per_col[l].push(idx);
                    }
                }
            }
            let max_rows = per_col.iter().map(Vec::len).max().unwrap_or(0);
            if max_rows == 0 {
                continue;
            }
            if laid_out_any {
                cur_y += lane_gap;
            }
            laid_out_any = true;

            let header_pad = if lane_key.is_some() {
                GROUP_HEADER_H + GROUP_PAD * 0.5
            } else {
                0.0
            };
            let nodes_top = cur_y + header_pad;
            let lane_h =
                (max_rows as f32) * NODE_H + ((max_rows.saturating_sub(1)) as f32) * ROW_GAP;

            for (l, col_nodes) in per_col.iter().enumerate() {
                let col_h = (col_nodes.len() as f32) * NODE_H
                    + ((col_nodes.len().saturating_sub(1)) as f32) * ROW_GAP;
                let y_offset = (lane_h - col_h) * 0.5;
                let x = PAD_X + (l as f32) * (NODE_W + effective_col_gap);
                for (pos, &idx) in col_nodes.iter().enumerate() {
                    nodes[idx].x = x;
                    nodes[idx].y = nodes_top + y_offset + (pos as f32) * (NODE_H + ROW_GAP);
                }
            }
            cur_y = nodes_top + lane_h;
        }

        let canvas_height = (cur_y + PAD_Y).max(PAD_Y * 2.0 + NODE_H);
        return (canvas_width, canvas_height);
    }

    let max_col_len = layers.iter().map(Vec::len).max().unwrap_or(1);
    let total_col_h =
        (max_col_len as f32) * NODE_H + ((max_col_len.saturating_sub(1)) as f32) * ROW_GAP;

    for (l, bucket) in layers.iter().enumerate() {
        let col_h =
            (bucket.len() as f32) * NODE_H + ((bucket.len().saturating_sub(1)) as f32) * ROW_GAP;
        let y_offset = (total_col_h - col_h) * 0.5;
        let x = PAD_X + (l as f32) * (NODE_W + COL_GAP);
        for (pos, &idx) in bucket.iter().enumerate() {
            nodes[idx].x = x;
            nodes[idx].y = PAD_Y + y_offset + (pos as f32) * (NODE_H + ROW_GAP);
        }
    }

    let canvas_height = PAD_Y * 2.0 + total_col_h;
    (canvas_width, canvas_height)
}

fn build_group_boxes(
    nodes: &[TopologyNode],
    distinct_capture_nodes: &[String],
) -> Vec<TopologyGroupBox> {
    let mut boxes = Vec::new();
    for cn in distinct_capture_nodes {
        let members: Vec<&TopologyNode> = nodes
            .iter()
            .filter(|n| n.capture_node.as_deref() == Some(cn.as_str()))
            .collect();
        if members.is_empty() {
            continue;
        }
        let min_x = members.iter().map(|n| n.x).fold(f32::INFINITY, f32::min);
        let min_y = members.iter().map(|n| n.y).fold(f32::INFINITY, f32::min);
        let max_x = members
            .iter()
            .map(|n| n.x + NODE_W)
            .fold(f32::NEG_INFINITY, f32::max);
        let max_y = members
            .iter()
            .map(|n| n.y + NODE_H)
            .fold(f32::NEG_INFINITY, f32::max);

        boxes.push(TopologyGroupBox {
            capture_node: cn.clone(),
            node_ids: members.iter().map(|n| n.id.clone()).collect(),
            x: (min_x - GROUP_PAD).max(8.0),
            y: (min_y - GROUP_HEADER_H - GROUP_PAD * 0.5).max(8.0),
            width: (max_x - min_x) + GROUP_PAD * 2.0,
            height: (max_y - min_y) + GROUP_HEADER_H + GROUP_PAD * 1.5,
        });
    }
    boxes
}

fn is_dns_flow(flow: &FlowChain) -> bool {
    flow.app_proto == AppProto::Dns
}

fn is_control_or_broadcast_noise(flow: &FlowChain) -> bool {
    if is_control_noise_proto(flow.app_proto) {
        return true;
    }
    let dst_ip = flow.key.server.ip;
    if dst_ip.is_multicast() {
        return true;
    }
    let is_v4_broadcast = match dst_ip {
        IpAddr::V4(v4) => {
            v4.is_broadcast()
                || (v4.octets()[3] == 255
                    && matches!(flow.app_proto, AppProto::Udp | AppProto::Unknown))
        }
        IpAddr::V6(_) => false,
    };
    if is_v4_broadcast {
        return true;
    }
    // Well-known LAN discovery chatter (mDNS / SSDP / NetBIOS / LLMNR) when UDP/Unknown.
    matches!(flow.app_proto, AppProto::Udp | AppProto::Unknown)
        && matches!(flow.key.server.port, 137 | 138 | 1900 | 5353 | 5355)
}

fn is_control_noise_proto(proto: AppProto) -> bool {
    matches!(
        proto,
        AppProto::Arp
            | AppProto::Icmp
            | AppProto::Icmpv6
            | AppProto::Igmp
            | AppProto::Lldp
            | AppProto::Stp
            | AppProto::Ospf
            | AppProto::Bgp
            | AppProto::Isis
            | AppProto::Bfd
            | AppProto::Vrrp
            | AppProto::Eigrp
            | AppProto::Pim
    )
}

fn flow_matches_trace(
    flow: &FlowChain,
    extra: Option<&Vec<ProtocolTransaction>>,
    trace_lower: &str,
) -> bool {
    if flow
        .traces
        .iter()
        .any(|t| t.trace_id.to_ascii_lowercase().contains(trace_lower))
    {
        return true;
    }
    if let Some(txs) = extra {
        for tx in txs {
            if tx
                .traces
                .iter()
                .any(|t| t.trace_id.to_ascii_lowercase().contains(trace_lower))
            {
                return true;
            }
        }
    }
    false
}

fn resolve_txs_for_flow(
    flow: &FlowChain,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Vec<ProtocolTransaction> {
    if let Some(txs) = extra_txs.get(&flow.id) {
        return txs.clone();
    }
    if !matches!(
        flow.app_proto,
        AppProto::Http1
            | AppProto::Https
            | AppProto::Grpc
            | AppProto::WebSocket
            | AppProto::Redis
            | AppProto::MySql
            | AppProto::Postgres
            | AppProto::Kafka
            | AppProto::Oracle
            | AppProto::Sip
    ) {
        return Vec::new();
    }
    let streams = reassemble_flow_streams(flow);
    let scheme = match flow.app_proto {
        AppProto::Https => "https",
        AppProto::Sip => "sip",
        _ => "http",
    };
    let hint_h2 = matches!(flow.app_proto, AppProto::Grpc);
    dissect_protocol_streams(&streams.outbound, &streams.inbound, scheme, hint_h2).transactions
}

struct FlowMetrics {
    pkt_count: usize,
    byte_count: u64,
    retrans: u32,
    resets: u32,
    tls_ms: Option<f64>,
    first_ts_raw: u64,
    syn_only: bool,
    has_reply: bool,
    has_tls_alert: bool,
}

fn scan_flow_metrics(flow: &FlowChain) -> FlowMetrics {
    let mut pkt_count = 0usize;
    let mut byte_count = 0u64;
    let mut retrans = 0u32;
    let mut resets = 0u32;
    let mut tls_ms: Option<f64> = None;
    let mut first_ts = flow.start_ns;
    let mut saw_ts = false;
    let mut saw_syn = false;
    let mut saw_inbound = false;
    let mut has_tls_alert = false;

    for stage in &flow.stages {
        if matches!(stage.kind, StageKind::TlsHandshake) {
            let ms = stage.duration_ms();
            tls_ms = Some(tls_ms.map_or(ms, |p| p + ms));
        }
        for pkt in &stage.packets {
            pkt_count += 1;
            byte_count += u64::from(pkt.wire_len);
            if !saw_ts {
                first_ts = pkt.timestamp_ns;
                saw_ts = true;
            }
            if pkt.direction == Direction::Outbound && pkt.summary.contains("[SYN]") {
                saw_syn = true;
            }
            if pkt.direction == Direction::Inbound {
                saw_inbound = true;
            }
            let has_retrans_field = pkt.layers.iter().any(|l| {
                l.fields.iter().any(|f| {
                    f.name == "TCP Analysis"
                        && f.value.to_ascii_lowercase().contains("retransmission")
                })
            });
            if pkt.direction == Direction::Retransmission
                || pkt.summary.contains("Retrans")
                || pkt.summary.contains("[RETRANS]")
                || has_retrans_field
            {
                retrans += 1;
            }
            if pkt.summary.contains("RST") {
                resets += 1;
            }
            if pkt.summary.contains("Alert") || pkt.summary.contains("Fatal") {
                has_tls_alert = true;
            }
        }
    }
    FlowMetrics {
        pkt_count,
        byte_count,
        retrans,
        resets,
        tls_ms,
        first_ts_raw: first_ts,
        syn_only: saw_syn,
        has_reply: saw_inbound,
        has_tls_alert,
    }
}

fn calibrate_ts(
    capture_node: Option<&str>,
    ts_ns: u64,
    offsets: Option<&HashMap<String, i64>>,
) -> u64 {
    let (Some(offsets), Some(node)) = (offsets, capture_node) else {
        return ts_ns;
    };
    let Some(&offset_ns) = offsets.get(node) else {
        return ts_ns;
    };
    crate::engine::apply_clock_offset_ns(ts_ns, offset_ns)
}

#[derive(Default)]
struct TopoServiceDir {
    endpoint_to_service: HashMap<String, String>,
    ip_to_services: HashMap<String, BTreeSet<String>>,
    flow_caller_service: HashMap<FlowId, String>,
    otlp_collectors: HashSet<String>,
}

impl TopoServiceDir {
    fn learn(
        flows: &[FlowChain],
        resolved_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
        node_clock_offsets: Option<&HashMap<String, i64>>,
    ) -> Self {
        let mut dir = Self::default();

        // Pass 1: learn from HTTP Host / TLS SNI / DNS, sw8 parent_service/target,
        // W3C baggage / gateway caller headers, and passive OTLP export payloads.
        for flow in flows {
            let server_ep = flow.key.server.to_string();
            let client_ip = flow.key.client.ip.to_string();

            if is_meaningful_name(&flow.service_name) {
                dir.endpoint_to_service
                    .entry(server_ep.clone())
                    .or_insert_with(|| strip_port(&flow.service_name).to_string());
            }

            if let Some(txs) = resolved_txs.get(&flow.id) {
                for tx in txs {
                    if let Some(ref req) = tx.request {
                        if let Some(caller) = extract_caller_service_from_headers(&req.metadata)
                            && is_meaningful_name(&caller)
                        {
                            dir.flow_caller_service
                                .entry(flow.id)
                                .or_insert_with(|| caller.clone());
                            dir.ip_to_services
                                .entry(client_ip.clone())
                                .or_default()
                                .insert(caller);
                        }
                        if is_otlp_export_target(&tx.target) {
                            dir.otlp_collectors.insert(server_ep.clone());
                            for svc in extract_otlp_service_names(&tx.target, &req.payload) {
                                if is_meaningful_name(&svc) {
                                    dir.flow_caller_service
                                        .entry(flow.id)
                                        .or_insert_with(|| svc.clone());
                                    dir.ip_to_services
                                        .entry(client_ip.clone())
                                        .or_default()
                                        .insert(svc);
                                }
                            }
                        }
                    }
                }
            }

            let all_traces = flow.traces.iter().chain(
                resolved_txs
                    .get(&flow.id)
                    .into_iter()
                    .flat_map(|txs| txs.iter().flat_map(|tx| tx.traces.iter())),
            );
            for trace in all_traces {
                if let Some(ref psvc) = trace.parent_service
                    && is_meaningful_name(psvc)
                {
                    dir.flow_caller_service
                        .entry(flow.id)
                        .or_insert_with(|| psvc.clone());
                    dir.ip_to_services
                        .entry(client_ip.clone())
                        .or_default()
                        .insert(psvc.clone());
                }
                if let Some(target_svc) = parse_sw8_target(trace) {
                    dir.endpoint_to_service
                        .entry(server_ep.clone())
                        .or_insert(target_svc);
                }
            }
        }

        // Pass 2: Infer service names across OTel (W3C traceparent), Zipkin B3, Jaeger,
        // and X-Ray parent->child hops:
        // - Forward: if parent span P calls `target_service` at `P.server_ip`, and child span C
        //   links via `C.parent_span_id == P.span_id` OR same-trace host-hop containment
        //   (`C.client_ip == P.server_ip` during P's active window), then C's caller is `P.target_service`.
        // - Reverse: if child span C knows its `caller_service` and links to parent P whose target
        //   service is unknown, then `P.server_ep` is `C.caller_service`.
        struct SpanObs {
            flow_id: FlowId,
            trace_id: String,
            span_id: Option<String>,
            parent_span_id: Option<String>,
            client_ip: String,
            server_ip: String,
            server_ep: String,
            start_ns: u64,
            end_ns: u64,
            caller_svc: Option<String>,
            target_svc: Option<String>,
        }

        let mut spans: Vec<SpanObs> = Vec::new();
        for flow in flows {
            let client_ip = flow.key.client.ip.to_string();
            let server_ip = flow.key.server.ip.to_string();
            let server_ep = flow.key.server.to_string();
            let start_ns = calibrate_ts(
                flow.capture_node.as_deref(),
                flow.start_ns,
                node_clock_offsets,
            );
            let end_ns = calibrate_ts(
                flow.capture_node.as_deref(),
                flow.end_ns,
                node_clock_offsets,
            )
            .max(start_ns);
            let base_target = dir
                .endpoint_to_service
                .get(&server_ep)
                .cloned()
                .or_else(|| {
                    is_meaningful_name(&flow.service_name)
                        .then(|| strip_port(&flow.service_name).to_string())
                });
            let base_caller = dir.flow_caller_service.get(&flow.id).cloned();

            let mut seen_trace_keys: HashSet<(String, Option<String>)> = HashSet::new();
            let all_traces = flow.traces.iter().chain(
                resolved_txs
                    .get(&flow.id)
                    .into_iter()
                    .flat_map(|txs| txs.iter().flat_map(|tx| tx.traces.iter())),
            );
            for tr in all_traces {
                let tid = tr.trace_id.to_ascii_lowercase();
                let sid = tr.span_id.as_ref().map(|s| s.to_ascii_lowercase());
                if !seen_trace_keys.insert((tid.clone(), sid.clone())) {
                    continue;
                }
                let psid = tr.parent_span_id.as_ref().map(|s| s.to_ascii_lowercase());
                let caller_svc = tr
                    .parent_service
                    .clone()
                    .filter(|s| is_meaningful_name(s))
                    .or_else(|| base_caller.clone());
                let target_svc = parse_sw8_target(tr).or_else(|| base_target.clone());
                spans.push(SpanObs {
                    flow_id: flow.id,
                    trace_id: tid,
                    span_id: sid,
                    parent_span_id: psid,
                    client_ip: client_ip.clone(),
                    server_ip: server_ip.clone(),
                    server_ep: server_ep.clone(),
                    start_ns,
                    end_ns,
                    caller_svc,
                    target_svc,
                });
            }
        }

        if spans.len() >= 2 {
            // Group spans by trace_id so inference stays O(sum(k^2)) instead of O(N^2).
            let mut by_trace: HashMap<String, Vec<usize>> = HashMap::new();
            for (idx, sp) in spans.iter().enumerate() {
                by_trace.entry(sp.trace_id.clone()).or_default().push(idx);
            }

            for group in by_trace.values() {
                if group.len() < 2 {
                    continue;
                }
                for &c_idx in group {
                    let c = &spans[c_idx];
                    let mut best_parent: Option<(usize, u64)> = None;
                    for &p_idx in group {
                        if p_idx == c_idx {
                            continue;
                        }
                        let p = &spans[p_idx];
                        if p.flow_id == c.flow_id {
                            continue;
                        }
                        let explicit_link =
                            c.parent_span_id.is_some() && c.parent_span_id == p.span_id;
                        let host_hop = p.server_ip == c.client_ip
                            && c.start_ns.saturating_add(2_000_000) >= p.start_ns
                            && c.start_ns <= p.end_ns.saturating_add(5_000_000);
                        if explicit_link || host_hop {
                            let dur = p.end_ns.saturating_sub(p.start_ns);
                            // Prefer explicit parent_span_id link over heuristic containment.
                            let score = if explicit_link {
                                0
                            } else {
                                dur.saturating_add(1)
                            };
                            if best_parent.is_none_or(|(_, best)| score < best) {
                                best_parent = Some((p_idx, score));
                            }
                        }
                    }

                    if let Some((p_idx, _)) = best_parent {
                        let p = &spans[p_idx];
                        // Forward inference: P's target_svc identifies C's caller!
                        if c.caller_svc.is_none()
                            && let Some(ref p_target) = p.target_svc
                        {
                            dir.flow_caller_service
                                .entry(c.flow_id)
                                .or_insert_with(|| p_target.clone());
                            dir.ip_to_services
                                .entry(c.client_ip.clone())
                                .or_default()
                                .insert(p_target.clone());
                        }
                        // Reverse inference: C's caller_svc identifies P's target endpoint!
                        if p.target_svc.is_none()
                            && let Some(ref c_caller) = c.caller_svc
                        {
                            dir.endpoint_to_service
                                .entry(p.server_ep.clone())
                                .or_insert_with(|| c_caller.clone());
                        }
                    }
                }
            }
        }

        dir
    }

    fn single_service_for_ip(&self, ip: &str) -> Option<String> {
        let svcs = self.ip_to_services.get(ip)?;
        if svcs.len() == 1 {
            svcs.iter().next().cloned()
        } else {
            None
        }
    }
}

fn resolve_caller_node(
    flow: &FlowChain,
    trace: Option<&TraceContext>,
    dir: &TopoServiceDir,
) -> (String, String, Option<TopologyNodeKind>) {
    if let Some(tr) = trace
        && let Some(ref psvc) = tr.parent_service
        && is_meaningful_name(psvc)
    {
        return (format!("svc:{psvc}"), psvc.clone(), gateway_hint(psvc));
    }
    if let Some(svc) = dir.flow_caller_service.get(&flow.id) {
        return (format!("svc:{svc}"), svc.clone(), gateway_hint(svc));
    }
    let client_ip = flow.key.client.ip.to_string();
    if let Some(svc) = dir.single_service_for_ip(&client_ip) {
        return (format!("svc:{svc}"), svc.clone(), gateway_hint(&svc));
    }
    if let Some(ref proc) = flow.process
        && !proc.name.trim().is_empty()
    {
        let pname = proc.name.trim();
        return (
            format!("proc:{pname}"),
            pname.to_string(),
            gateway_hint(pname),
        );
    }
    (client_ip.clone(), client_ip, None)
}

fn resolve_callee_node(
    flow: &FlowChain,
    trace: Option<&TraceContext>,
    dir: &TopoServiceDir,
    server_port: u16,
) -> (String, String, Option<TopologyNodeKind>) {
    let server_ep = flow.key.server.to_string();
    let server_ip = flow.key.server.ip.to_string();

    if let Some(tr) = trace
        && let Some(svc) = parse_sw8_target(tr)
    {
        let hint = infra_kind_for_proto(flow.app_proto).or_else(|| gateway_hint(&svc));
        return (format!("svc:{svc}"), svc, hint);
    }
    if let Some(svc) = dir.endpoint_to_service.get(&server_ep) {
        let hint = infra_kind_for_proto(flow.app_proto).or_else(|| gateway_hint(svc));
        return (format!("svc:{svc}"), svc.clone(), hint);
    }
    if is_meaningful_name(&flow.service_name) {
        let svc = strip_port(&flow.service_name).to_string();
        let hint = infra_kind_for_proto(flow.app_proto).or_else(|| gateway_hint(&svc));
        return (format!("svc:{svc}"), svc, hint);
    }
    if dir.otlp_collectors.contains(&server_ep) {
        let label = format!("OTLP Collector ({server_ip}:{server_port})");
        return (
            format!("otlp:{server_ip}:{server_port}"),
            label,
            Some(TopologyNodeKind::Service),
        );
    }
    if let Some(infra) = infra_kind_for_proto(flow.app_proto) {
        let label = format!("{} ({server_ip}:{server_port})", flow.app_proto.label());
        return (
            format!("infra:{server_ip}:{server_port}"),
            label,
            Some(infra),
        );
    }
    let label = if server_port > 0 {
        format!("{server_ip}:{server_port}")
    } else {
        server_ip.clone()
    };
    let port_hint = infra_kind_for_port(server_port);
    (label.clone(), label, port_hint)
}

fn infra_kind_for_port(port: u16) -> Option<TopologyNodeKind> {
    match port {
        3306 | 5432 | 5433 | 1521 | 7687 | 9200 | 27017 => Some(TopologyNodeKind::Database),
        6379 | 11211 => Some(TopologyNodeKind::Cache),
        9092 | 5672 | 4222 => Some(TopologyNodeKind::Queue),
        _ => None,
    }
}

fn collect_capture_v4_prefixes(capture_nodes: &[String]) -> HashSet<(u8, u8)> {
    let mut prefixes = HashSet::new();
    for cn in capture_nodes {
        let host_part = cn.rsplit('@').next().unwrap_or(cn);
        let host_only = strip_port(host_part);
        if let Ok(IpAddr::V4(v4)) = host_only.parse::<IpAddr>() {
            let o = v4.octets();
            prefixes.insert((o[0], o[1]));
        }
    }
    prefixes
}

fn infra_kind_for_proto(proto: AppProto) -> Option<TopologyNodeKind> {
    match proto {
        AppProto::MySql | AppProto::Postgres | AppProto::Oracle => Some(TopologyNodeKind::Database),
        AppProto::Redis => Some(TopologyNodeKind::Cache),
        AppProto::Kafka => Some(TopologyNodeKind::Queue),
        AppProto::Dns => Some(TopologyNodeKind::Dns),
        _ => None,
    }
}

fn gateway_hint(name: &str) -> Option<TopologyNodeKind> {
    let lower = name.to_ascii_lowercase();
    if [
        "gateway", "nginx", "envoy", "ingress", "proxy", "traefik", "haproxy",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        Some(TopologyNodeKind::Gateway)
    } else {
        None
    }
}

fn classify_node_kind(
    hint: Option<TopologyNodeKind>,
    label: &str,
    ips: &[String],
    inbound_flows: usize,
    outbound_flows: usize,
    internal_v4_prefixes: &HashSet<(u8, u8)>,
) -> TopologyNodeKind {
    if let Some(h) = hint {
        return h;
    }
    if let Some(gw) = gateway_hint(label) {
        return gw;
    }
    if inbound_flows == 0 && outbound_flows > 0 {
        return TopologyNodeKind::Client;
    }
    if !ips.is_empty()
        && !is_meaningful_name(label)
        && ips
            .iter()
            .all(|ip| is_public_ip_str(ip, internal_v4_prefixes))
    {
        return TopologyNodeKind::External;
    }
    TopologyNodeKind::Service
}

fn is_public_ip_str(s: &str, internal_v4_prefixes: &HashSet<(u8, u8)>) -> bool {
    let Ok(ip) = s.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if internal_v4_prefixes.contains(&(o[0], o[1])) {
                return false;
            }
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
    }
}

fn strip_port(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((v6, _)) = rest.split_once(']')
    {
        return v6;
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host;
    }
    trimmed
}

fn is_meaningful_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return false;
    }
    let host = strip_port(trimmed);
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "localhost"
            | "unknown"
            | "tcp"
            | "udp"
            | "http"
            | "http/1.1"
            | "http/2"
            | "https"
            | "tls"
            | "other"
            | "-"
    )
}

fn parse_sw8_target(trace: &TraceContext) -> Option<String> {
    if trace.format != TraceFormat::SkyWalkingSw8 {
        return None;
    }
    let parts: Vec<&str> = trace.raw_value.trim().split('-').collect();
    if parts.len() != 8 {
        return None;
    }
    let decoded = decode_b64_utf8(parts[7])?;
    let host = strip_port(decoded.trim());
    is_meaningful_name(host).then(|| host.to_string())
}

fn decode_b64_utf8(input: &str) -> Option<String> {
    let cleaned = input.trim().trim_end_matches('=');
    if cleaned.is_empty() {
        return Some(String::new());
    }
    let mut bytes = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in cleaned.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((acc >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

fn percentile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    if sorted.len() == 1 {
        return Some(sorted[0]);
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied()
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Error => 2,
        Severity::Warn => 1,
        Severity::Ok => 0,
    }
}

fn severity_str(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Ok => "ok",
    }
}

fn mermaid_escape(s: &str) -> String {
    s.replace('"', "'").replace('\n', " ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use wirefin_core::{
        DecodedPacket, Endpoint, FlowStage, LinkType, PacketId, ProcessInfo, StageId,
        TransportProto,
    };

    fn make_flow(
        id: u64,
        client_ip: [u8; 4],
        client_port: u16,
        server_ip: [u8; 4],
        server_port: u16,
        proto: AppProto,
        service_name: &str,
        start_ns: u64,
        dur_ns: u64,
        severity: Severity,
        capture_node: Option<&str>,
    ) -> FlowChain {
        let end_ns = start_ns + dur_ns;
        let pkt_out = DecodedPacket {
            id: PacketId(id * 10 + 1),
            frame_no: id * 10 + 1,
            timestamp_ns: start_ns,
            link_type: LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 120,
            direction: Direction::Outbound,
            summary: "[SYN]".to_string(),
            pair_id: None,
            layers: Arc::default(),
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from([]),
            capture_node: capture_node.map(str::to_string),
        };
        let pkt_in = DecodedPacket {
            id: PacketId(id * 10 + 2),
            frame_no: id * 10 + 2,
            timestamp_ns: end_ns,
            link_type: LinkType::Ethernet,
            rel_ns: dur_ns,
            delta_prev_ns: dur_ns,
            wire_len: 240,
            direction: Direction::Inbound,
            summary: if severity == Severity::Error {
                "HTTP 500 [RST]".to_string()
            } else {
                "OK".to_string()
            },
            pair_id: None,
            layers: Arc::default(),
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from([]),
            capture_node: capture_node.map(str::to_string),
        };
        FlowChain {
            iface: None,
            id: FlowId(id),
            key: FlowKey {
                proto: if proto == AppProto::Dns {
                    TransportProto::Udp
                } else {
                    TransportProto::Tcp
                },
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::from(client_ip)),
                    port: client_port,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::from(server_ip)),
                    port: server_port,
                },
            },
            app_proto: proto,
            service_name: service_name.to_string(),
            title: format!("{} {}", proto.label(), service_name),
            start_ns,
            end_ns,
            severity,
            flag_text: None,
            process: None,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::DataTransfer,
                title: "Exchange".to_string(),
                start_ns,
                end_ns,
                packets: vec![pkt_out, pkt_in],
                break_event: None,
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: capture_node.map(str::to_string),
        }
    }

    #[test]
    fn service_topology_builds_layers_and_kinds() {
        let mut f_gw_order = make_flow(
            1,
            [10, 0, 0, 1],
            50001,
            [10, 0, 0, 2],
            8080,
            AppProto::Http1,
            "order-service",
            1_000_000,
            20_000_000,
            Severity::Ok,
            None,
        );
        f_gw_order.process = Some(ProcessInfo {
            pid: 100,
            name: "api-gateway".to_string(),
            exe_path: None,
        });
        f_gw_order.traces.push(TraceContext {
            trace_id: "trace-abc".to_string(),
            span_id: Some("s1".to_string()),
            parent_span_id: None,
            sampled: Some(true),
            format: TraceFormat::W3c,
            trace_state: None,
            parent_service: Some("api-gateway".to_string()),
            parent_endpoint: None,
            source_header: "traceparent".to_string(),
            raw_value: String::new(),
        });

        let mut f_order_db = make_flow(
            2,
            [10, 0, 0, 2],
            50002,
            [10, 0, 0, 10],
            3306,
            AppProto::MySql,
            "10.0.0.10",
            5_000_000,
            120_000_000,
            Severity::Warn,
            None,
        );
        f_order_db.process = Some(ProcessInfo {
            pid: 200,
            name: "order-service".to_string(),
            exe_path: None,
        });
        f_order_db.traces.push(TraceContext {
            trace_id: "trace-abc".to_string(),
            span_id: Some("s2".to_string()),
            parent_span_id: Some("s1".to_string()),
            sampled: Some(true),
            format: TraceFormat::W3c,
            trace_state: None,
            parent_service: Some("order-service".to_string()),
            parent_endpoint: None,
            source_header: "traceparent".to_string(),
            raw_value: String::new(),
        });

        let f_dns = make_flow(
            3,
            [10, 0, 0, 1],
            53001,
            [8, 8, 8, 8],
            53,
            AppProto::Dns,
            "8.8.8.8",
            0,
            10_000_000,
            Severity::Ok,
            None,
        );

        let graph = build_service_topology(
            &[f_gw_order, f_order_db, f_dns],
            &HashMap::new(),
            &TopologyOptions::default(),
        );
        assert_eq!(graph.filtered_noise_flows, 1);
        assert_eq!(graph.total_flows_considered, 2);
        assert_eq!(graph.nodes.len(), 3);
        assert_eq!(graph.edges.len(), 2);

        let gw = graph
            .nodes
            .iter()
            .find(|n| n.label == "api-gateway")
            .unwrap();
        assert_eq!(gw.kind, TopologyNodeKind::Gateway);
        assert_eq!(gw.layer, 0);

        let db = graph
            .nodes
            .iter()
            .find(|n| n.kind == TopologyNodeKind::Database)
            .unwrap();
        assert!(db.label.contains("MySQL"));
        assert!(db.layer >= 2);
        assert!(graph.to_mermaid().contains("flowchart LR"));
        assert!(graph.to_text_report().contains("api-gateway"));
    }

    #[test]
    fn hybrid_mode_emits_group_boxes_and_dual_vantage_transit() {
        let f1 = make_flow(
            1,
            [10, 0, 0, 1],
            51000,
            [10, 0, 0, 2],
            8080,
            AppProto::Http1,
            "order-svc",
            1_000_000,
            10_000_000,
            Severity::Ok,
            Some("gw-01"),
        );
        let f2 = make_flow(
            2,
            [10, 0, 0, 1],
            51000,
            [10, 0, 0, 2],
            8080,
            AppProto::Http1,
            "order-svc",
            4_000_000, // 3ms transit delta
            10_000_000,
            Severity::Ok,
            Some("order-02"),
        );

        let opts = TopologyOptions {
            granularity: TopologyGranularity::Hybrid,
            ..Default::default()
        };
        let graph = build_service_topology(&[f1, f2], &HashMap::new(), &opts);
        assert_eq!(graph.distinct_capture_nodes, vec!["gw-01", "order-02"]);
        assert!(!graph.groups.is_empty());
        assert_eq!(graph.edges.len(), 1);
        let transit = graph.edges[0].net_transit_ms.expect("transit ms");
        assert!((transit - 3.0).abs() < 0.01);
        assert!(graph.to_mermaid().contains("subgraph"));
    }

    #[test]
    fn anti_hairball_collapses_excess_nodes_and_only_anomalies_filters() {
        let mut flows = Vec::new();
        for i in 1..=10u64 {
            flows.push(make_flow(
                i,
                [10, 0, 0, i as u8],
                50000 + i as u16,
                [10, 0, 1, 1],
                8080,
                AppProto::Http1,
                "core-api",
                i * 1_000_000,
                if i == 1 { 600_000_000 } else { 5_000_000 },
                if i == 1 {
                    Severity::Error
                } else {
                    Severity::Ok
                },
                None,
            ));
        }

        let folded = build_service_topology(
            &flows,
            &HashMap::new(),
            &TopologyOptions {
                max_nodes: 5,
                ..Default::default()
            },
        );
        assert!(folded.nodes.len() <= 5);
        assert!(folded.collapsed_node_count >= 1);
        assert!(folded.nodes.iter().any(|n| n.id == COLLAPSED_NODE_ID));

        let anom = build_service_topology(
            &flows,
            &HashMap::new(),
            &TopologyOptions {
                only_anomalies: true,
                ..Default::default()
            },
        );
        assert_eq!(anom.edges.len(), 1);
        assert_eq!(anom.nodes.len(), 2);
        assert_eq!(anom.edges[0].severity, Severity::Error);
    }

    #[test]
    fn host_mode_and_trace_filter_work() {
        let mut f1 = make_flow(
            1,
            [10, 0, 0, 1],
            50001,
            [10, 0, 0, 2],
            80,
            AppProto::Http1,
            "web.local",
            0,
            5_000_000,
            Severity::Ok,
            None,
        );
        f1.traces.push(TraceContext {
            trace_id: "tid-match".to_string(),
            span_id: None,
            parent_span_id: None,
            sampled: None,
            format: TraceFormat::RequestId,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: "x-request-id".to_string(),
            raw_value: String::new(),
        });
        let f2 = make_flow(
            2,
            [10, 0, 0, 3],
            50002,
            [10, 0, 0, 4],
            80,
            AppProto::Http1,
            "other.local",
            0,
            5_000_000,
            Severity::Ok,
            None,
        );

        let graph = build_service_topology(
            &[f1, f2],
            &HashMap::new(),
            &TopologyOptions {
                granularity: TopologyGranularity::Host,
                trace_id: Some("tid-match".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(graph.total_flows_considered, 1);
        assert!(graph.nodes.iter().any(|n| n.label == "10.0.0.1"));
        assert!(graph.nodes.iter().any(|n| n.label == "10.0.0.2"));
    }

    #[test]
    fn pure_w3c_otel_and_otlp_passive_sniffing_infer_service_names_without_sw8() {
        use wirefin_protocol::{ProtocolKind, ProtocolMessageSide, decode_payload};

        // Hop 1: 10.0.0.5 -> api-gateway (10.0.1.10:8080) with pure W3C traceparent
        let mut f1 = make_flow(
            1,
            [10, 0, 0, 5],
            50100,
            [10, 0, 1, 10],
            8080,
            AppProto::Http1,
            "api-gateway",
            0,
            60_000_000,
            Severity::Ok,
            None,
        );
        f1.traces.push(TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: Some("1111111111111111".to_string()),
            parent_span_id: None,
            sampled: Some(true),
            format: TraceFormat::W3c,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: "traceparent".to_string(),
            raw_value: "00-4bf92f3577b34da6a3ce929d0e0e4736-1111111111111111-01".to_string(),
        });

        // Hop 2: 10.0.1.10 -> order-svc (10.0.2.20:8080), nested inside Hop 1 (pure W3C, NO parent_span_id!)
        let mut f2 = make_flow(
            2,
            [10, 0, 1, 10],
            50200,
            [10, 0, 2, 20],
            8080,
            AppProto::Http1,
            "order-svc",
            5_000_000,
            45_000_000,
            Severity::Ok,
            None,
        );
        f2.traces.push(TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: Some("2222222222222222".to_string()),
            parent_span_id: None,
            sampled: Some(true),
            format: TraceFormat::W3c,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: "traceparent".to_string(),
            raw_value: "00-4bf92f3577b34da6a3ce929d0e0e4736-2222222222222222-01".to_string(),
        });

        // Hop 3: 10.0.2.20 -> MySQL (10.0.3.30:3306) with SQLCommenter traceparent (parent_span_id = 2222...)
        let mut f3 = make_flow(
            3,
            [10, 0, 2, 20],
            50300,
            [10, 0, 3, 30],
            3306,
            AppProto::MySql,
            "10.0.3.30",
            10_000_000,
            25_000_000,
            Severity::Ok,
            None,
        );
        f3.traces.push(TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: Some("3333333333333333".to_string()),
            parent_span_id: Some("2222222222222222".to_string()),
            sampled: Some(true),
            format: TraceFormat::SqlCommenter,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: "sqlcommenter".to_string(),
            raw_value: String::new(),
        });

        // Flow 4: OTLP passive telemetry export from 10.0.0.5 revealing `service.name = web-frontend`
        let f4 = make_flow(
            4,
            [10, 0, 0, 5],
            50400,
            [10, 0, 9, 9],
            4318,
            AppProto::Http1,
            "10.0.9.9",
            70_000_000,
            75_000_000,
            Severity::Ok,
            None,
        );
        let otlp_tx = ProtocolTransaction {
            kind: ProtocolKind::Http1,
            index: 0,
            tag: "#1".to_string(),
            operation: "POST".to_string(),
            target: "/v1/traces".to_string(),
            status_text: "200".to_string(),
            severity: TxSeverity::Ok,
            error_detail: None,
            duration_ns: Some(5_000_000),
            response_size: 2,
            badges: Vec::new(),
            traces: Vec::new(),
            curl: None,
            request: Some(ProtocolMessageSide {
                label: "Request".to_string(),
                summary: "POST /v1/traces".to_string(),
                metadata: Vec::new(),
                query_params: Vec::new(),
                payload: decode_payload(
                    br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"web-frontend"}}]}}]}"#,
                    Some("application/json"),
                ),
                raw_text: None,
                note: None,
                byte_len: 120,
                packet_ids: Vec::new(),
                stream_range: (0, 120),
            }),
            response: None,
        };
        let mut extra = HashMap::new();
        extra.insert(FlowId(4), vec![otlp_tx]);

        let graph = build_service_topology(&[f1, f2, f3, f4], &extra, &TopologyOptions::default());

        // Every single hop must now be named by its inferred OTel service rather than bare IPs!
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.source == "svc:web-frontend" && e.target == "svc:api-gateway"),
            "expected web-frontend -> api-gateway edge, got {:?}",
            graph.edges
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.source == "svc:api-gateway" && e.target == "svc:order-svc"),
            "expected api-gateway -> order-svc edge, got {:?}",
            graph.edges
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.source == "svc:order-svc" && e.target == "infra:10.0.3.30:3306"),
            "expected order-svc -> MySQL edge, got {:?}",
            graph.edges
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.label.starts_with("OTLP Collector")),
            "expected OTLP Collector node label"
        );
    }

    #[test]
    fn hybrid_swimlanes_never_overlap_and_filter_multicast_and_intranet_hosts() {
        let f_host_a = make_flow(
            1,
            [192, 40, 0, 215],
            51000,
            [192, 40, 0, 214],
            5433,
            AppProto::Tcp,
            "192.40.0.214",
            1_000_000,
            5_000_000,
            Severity::Ok,
            Some("root@192.40.0.215"),
        );
        let f_host_b = make_flow(
            2,
            [192, 40, 0, 217],
            52000,
            [192, 40, 0, 218],
            8080,
            AppProto::Http1,
            "192.40.0.218",
            2_000_000,
            8_000_000,
            Severity::Ok,
            Some("root@192.40.0.217"),
        );
        let f_mdns = make_flow(
            3,
            [192, 40, 0, 217],
            5353,
            [224, 0, 0, 251],
            5353,
            AppProto::Udp,
            "224.0.0.251",
            3_000_000,
            1_000_000,
            Severity::Ok,
            Some("root@192.40.0.217"),
        );
        let f_bcast = make_flow(
            4,
            [192, 40, 0, 215],
            50000,
            [192, 40, 0, 255],
            9999,
            AppProto::Udp,
            "192.40.0.255",
            4_000_000,
            1_000_000,
            Severity::Ok,
            Some("root@192.40.0.215"),
        );

        let graph = build_service_topology(
            &[f_host_a, f_host_b, f_mdns, f_bcast],
            &HashMap::new(),
            &TopologyOptions {
                granularity: TopologyGranularity::Hybrid,
                ..Default::default()
            },
        );
        assert_eq!(graph.filtered_noise_flows, 2);
        assert!(graph.nodes.iter().all(|n| !n.label.contains("224.0.0.251")));
        assert!(
            graph
                .nodes
                .iter()
                .all(|n| !n.label.contains("192.40.0.255"))
        );

        // 192.40.0.214:5433 must be Database, 192.40.0.218:8080 must be Service (not External).
        let pg = graph
            .nodes
            .iter()
            .find(|n| n.label == "192.40.0.214:5433")
            .expect("pg node");
        assert_eq!(pg.kind, TopologyNodeKind::Database);
        let svc = graph
            .nodes
            .iter()
            .find(|n| n.label == "192.40.0.218:8080")
            .expect("svc node");
        assert_eq!(svc.kind, TopologyNodeKind::Service);

        // Two capture-node Hybrid group boxes must be vertically disjoint.
        assert_eq!(graph.groups.len(), 2);
        let (a, b) = (&graph.groups[0], &graph.groups[1]);
        assert!(
            a.y + a.height <= b.y || b.y + b.height <= a.y,
            "expected disjoint Hybrid group boxes, got a={a:?}, b={b:?}"
        );
    }

    #[test]
    fn error_reasons_capture_syn_timeout_rst_and_http_500() {
        use wirefin_protocol::ProtocolKind;

        // 1. TCP SYN without reply (no inbound packet).
        let mut f_syn = make_flow(
            1,
            [10, 0, 0, 1],
            51001,
            [10, 0, 0, 2],
            8080,
            AppProto::Tcp,
            "timeout-svc",
            1_000_000,
            2_000_000,
            Severity::Error,
            None,
        );
        f_syn.stages[0].packets.truncate(1); // keep only outbound [SYN]

        // 2. TCP RST.
        let f_rst = make_flow(
            2,
            [10, 0, 0, 1],
            51002,
            [10, 0, 0, 3],
            9090,
            AppProto::Tcp,
            "rst-svc",
            3_000_000,
            5_000_000,
            Severity::Error,
            None,
        );

        // 3. HTTP 500 with error_detail.
        let mut f_http = make_flow(
            3,
            [10, 0, 0, 1],
            51003,
            [10, 0, 0, 4],
            80,
            AppProto::Http1,
            "err-api",
            5_000_000,
            10_000_000,
            Severity::Error,
            None,
        );
        f_http.stages[0].packets[1].summary = "HTTP/1.1 500".to_string();
        let tx_500 = ProtocolTransaction {
            kind: ProtocolKind::Http1,
            index: 0,
            tag: "#1".to_string(),
            operation: "GET".to_string(),
            target: "/boom".to_string(),
            status_text: "500".to_string(),
            severity: TxSeverity::Error,
            error_detail: Some("Internal Server Error".to_string()),
            duration_ns: Some(8_000_000),
            response_size: 21,
            badges: Vec::new(),
            traces: Vec::new(),
            curl: None,
            request: None,
            response: None,
        };
        let mut extra = HashMap::new();
        extra.insert(FlowId(3), vec![tx_500]);

        let graph =
            build_service_topology(&[f_syn, f_rst, f_http], &extra, &TopologyOptions::default());

        let syn_node = graph
            .nodes
            .iter()
            .find(|n| n.label == "timeout-svc")
            .unwrap();
        assert!(
            syn_node
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("SYN")
                    && r.severity == Severity::Error
                    && r.sample_flow_id == Some(FlowId(1))),
            "expected SYN timeout reason on node, got {:?}",
            syn_node.error_reasons
        );
        let syn_edge = graph
            .edges
            .iter()
            .find(|e| e.target == syn_node.id)
            .unwrap();
        assert!(
            syn_edge
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("SYN"))
        );

        let rst_node = graph.nodes.iter().find(|n| n.label == "rst-svc").unwrap();
        assert!(
            rst_node
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("RST") && r.severity == Severity::Error),
            "expected RST reason on node, got {:?}",
            rst_node.error_reasons
        );
        let rst_edge = graph
            .edges
            .iter()
            .find(|e| e.target == rst_node.id)
            .unwrap();
        assert!(
            rst_edge
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("RST"))
        );

        let http_node = graph.nodes.iter().find(|n| n.label == "err-api").unwrap();
        assert!(
            http_node
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("HTTP/1.1 500")
                    && r.reason.contains("Internal Server Error")),
            "expected HTTP 500 reason on node, got {:?}",
            http_node.error_reasons
        );
        let http_edge = graph
            .edges
            .iter()
            .find(|e| e.target == http_node.id)
            .unwrap();
        assert!(
            http_edge
                .error_reasons
                .iter()
                .any(|r| r.reason.contains("HTTP/1.1 500"))
        );
    }

    #[test]
    fn collapsed_node_populates_sorted_collapsed_members() {
        let mut flows = Vec::new();
        for i in 1..=10u64 {
            flows.push(make_flow(
                i,
                [10, 0, 0, i as u8],
                50000 + i as u16,
                [10, 0, 1, 1],
                8080,
                AppProto::Http1,
                "core-api",
                i * 1_000_000,
                5_000_000,
                Severity::Ok,
                None,
            ));
        }

        let graph = build_service_topology(
            &flows,
            &HashMap::new(),
            &TopologyOptions {
                max_nodes: 5,
                ..Default::default()
            },
        );
        let collapsed = graph
            .nodes
            .iter()
            .find(|n| n.id == COLLAPSED_NODE_ID)
            .expect("collapsed node");
        assert_eq!(collapsed.collapsed_member_count, graph.collapsed_node_count);
        assert_eq!(
            collapsed.collapsed_members.len(),
            graph.collapsed_node_count
        );
        assert_eq!(
            collapsed.label,
            format!("Other Nodes ({})", graph.collapsed_node_count)
        );
        for pair in collapsed.collapsed_members.windows(2) {
            assert!(
                (pair[0].error_count, pair[0].total_bytes)
                    >= (pair[1].error_count, pair[1].total_bytes)
            );
        }
        // Normal nodes must have empty collapsed_members.
        for n in graph.nodes.iter().filter(|n| n.id != COLLAPSED_NODE_ID) {
            assert!(n.collapsed_members.is_empty());
        }
    }

    #[test]
    fn orthogonal_routes_are_axis_aligned_distributed_and_avoid_intermediate_cards() {
        // Chain A (layer 0) -> B (layer 1) -> C (layer 2), plus bypass A -> C and parallel A -> D (layer 1).
        let f_ab = make_flow(
            1,
            [10, 0, 0, 1],
            50001,
            [10, 0, 0, 2],
            8080,
            AppProto::Http1,
            "svc-b",
            0,
            10_000_000,
            Severity::Ok,
            None,
        );
        let mut f_bc = make_flow(
            2,
            [10, 0, 0, 2],
            50002,
            [10, 0, 0, 3],
            3306,
            AppProto::MySql,
            "10.0.0.3",
            1_000_000,
            10_000_000,
            Severity::Ok,
            None,
        );
        f_bc.process = Some(ProcessInfo {
            pid: 2,
            name: "svc-b".to_string(),
            exe_path: None,
        });
        let f_ac = make_flow(
            3,
            [10, 0, 0, 1],
            50003,
            [10, 0, 0, 3],
            3306,
            AppProto::MySql,
            "10.0.0.3",
            2_000_000,
            10_000_000,
            Severity::Ok,
            None,
        );
        let f_ad = make_flow(
            4,
            [10, 0, 0, 1],
            50004,
            [10, 0, 0, 4],
            8080,
            AppProto::Http1,
            "svc-d",
            3_000_000,
            10_000_000,
            Severity::Ok,
            None,
        );

        let graph = build_service_topology(
            &[f_ab, f_bc, f_ac, f_ad],
            &HashMap::new(),
            &TopologyOptions::default(),
        );
        assert!(graph.nodes.iter().all(|n| n.x >= 24.0 && n.y >= 24.0));

        let node_by_id: HashMap<&str, &TopologyNode> =
            graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        // Check every route segment is strictly horizontal or vertical and ends going right.
        for e in &graph.edges {
            assert!(
                e.route_points.len() >= 2,
                "edge {} missing route points",
                e.id
            );
            for w in e.route_points.windows(2) {
                let dx = (w[1].0 - w[0].0).abs();
                let dy = (w[1].1 - w[0].1).abs();
                assert!(
                    dx < 0.05 || dy < 0.05,
                    "edge {} has diagonal segment {:?} -> {:?}",
                    e.id,
                    w[0],
                    w[1]
                );
            }
            let last = e.route_points[e.route_points.len() - 1];
            let prev = e.route_points[e.route_points.len() - 2];
            assert!(
                (last.1 - prev.1).abs() < 0.05 && last.0 > prev.0,
                "edge {} should end horizontally rightward: {:?} -> {:?}",
                e.id,
                prev,
                last
            );
            for &(px, py) in &e.route_points {
                assert!(
                    px >= 24.0 && py >= 24.0,
                    "route point below min bound: ({px}, {py})"
                );
            }
        }

        // Distributed outgoing ports from 10.0.0.1 must have distinct Y positions.
        let out_ys: Vec<f32> = graph
            .edges
            .iter()
            .filter(|e| e.source == "10.0.0.1")
            .map(|e| e.route_points[0].1)
            .collect();
        assert!(out_ys.len() >= 2);
        for i in 0..out_ys.len() {
            for j in (i + 1)..out_ys.len() {
                assert!(
                    (out_ys[i] - out_ys[j]).abs() > 1.0,
                    "expected distributed outgoing ports, got {:?}",
                    out_ys
                );
            }
        }

        // Bypass edge A -> C must never intersect intermediate card svc-b.
        if let (Some(bypass), Some(mid)) = (
            graph
                .edges
                .iter()
                .find(|e| e.source == "10.0.0.1" && e.target.contains("10.0.0.3")),
            node_by_id.get("svc:svc-b"),
        ) {
            for w in bypass.route_points.windows(2) {
                let x0 = w[0].0.min(w[1].0);
                let x1 = w[0].0.max(w[1].0);
                let y0 = w[0].1.min(w[1].1);
                let y1 = w[0].1.max(w[1].1);
                let hits_x = x1 > mid.x + 1.0 && x0 < mid.x + NODE_W - 1.0;
                let hits_y = y1 > mid.y + 1.0 && y0 < mid.y + NODE_H - 1.0;
                assert!(
                    !(hits_x && hits_y),
                    "bypass edge {:?} cuts through svc-b ({}, {}, {}, {})",
                    bypass.route_points,
                    mid.x,
                    mid.y,
                    NODE_W,
                    NODE_H
                );
            }
        }
    }

    #[test]
    fn dns_overlay_excludes_arp_and_preserves_business_layers() {
        let mut f_http = make_flow(
            1,
            [192, 40, 0, 218],
            51000,
            [192, 40, 0, 219],
            8080,
            AppProto::Http1,
            "order-svc",
            1_000_000,
            12_000_000,
            Severity::Ok,
            None,
        );
        f_http.stages[0].title = "GET /api/orders".to_string();
        let f_arp = make_flow(
            2,
            [192, 40, 0, 113],
            0,
            [192, 40, 0, 245],
            0,
            AppProto::Arp,
            "",
            2_000_000,
            500_000,
            Severity::Ok,
            None,
        );
        let f_dns = make_flow(
            3,
            [192, 40, 0, 218],
            55000,
            [8, 8, 8, 8],
            53,
            AppProto::Dns,
            "",
            3_000_000,
            5_000_000,
            Severity::Ok,
            None,
        );
        let flows = vec![f_http, f_arp, f_dns];

        let base = build_service_topology(&flows, &HashMap::new(), &TopologyOptions::default());
        let with_dns = build_service_topology(
            &flows,
            &HashMap::new(),
            &TopologyOptions {
                include_dns_and_control: true,
                ..Default::default()
            },
        );

        // ARP must never leak in when toggling `含 DNS`.
        assert!(
            !with_dns.nodes.iter().any(|n| n.id.contains("192.40.0.245")),
            "ARP node leaked into DNS overlay: {:?}",
            with_dns.nodes.iter().map(|n| &n.id).collect::<Vec<_>>()
        );
        // DNS node is overlaid on top.
        assert!(
            with_dns.nodes.iter().any(|n| n.id.contains("8.8.8.8")),
            "expected DNS server node in overlay"
        );
        // Existing business node layers stay identical.
        let base_layers: HashMap<&str, usize> = base
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.layer))
            .collect();
        for n in &with_dns.nodes {
            if let Some(&bl) = base_layers.get(n.id.as_str()) {
                assert_eq!(n.layer, bl, "node {} shifted layer when DNS toggled", n.id);
            }
        }
    }

    #[test]
    fn hybrid_cross_lane_edges_route_via_outer_bus() {
        let f1 = make_flow(
            1,
            [192, 40, 0, 215],
            50000,
            [192, 40, 0, 215],
            6379,
            AppProto::Redis,
            "",
            1_000_000,
            2_000_000,
            Severity::Ok,
            Some("root@192.40.0.215"),
        );
        let f2 = make_flow(
            2,
            [192, 40, 0, 217],
            50001,
            [192, 40, 0, 215],
            6379,
            AppProto::Redis,
            "",
            2_000_000,
            4_000_000,
            Severity::Ok,
            Some("root@192.40.0.217"),
        );
        let graph = build_service_topology(
            &[f1, f2],
            &HashMap::new(),
            &TopologyOptions {
                granularity: TopologyGranularity::Hybrid,
                ..Default::default()
            },
        );
        let max_node_x = graph
            .nodes
            .iter()
            .map(|n| n.x + NODE_W)
            .fold(f32::NEG_INFINITY, f32::max);
        let cross_edges: Vec<&TopologyEdge> = graph
            .edges
            .iter()
            .filter(|e| {
                let s = graph.nodes.iter().find(|n| n.id == e.source);
                let t = graph.nodes.iter().find(|n| n.id == e.target);
                matches!((s, t), (Some(sn), Some(tn)) if sn.capture_node != tn.capture_node)
            })
            .collect();
        for ce in cross_edges {
            assert!(
                ce.route_points
                    .iter()
                    .any(|&(px, _)| px > max_node_x + 16.0),
                "cross-lane edge {} should use outer right bus (> {max_node_x}), got {:?}",
                ce.id,
                ce.route_points
            );
        }
    }
}
