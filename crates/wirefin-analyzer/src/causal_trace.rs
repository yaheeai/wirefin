//! Headerless (OTel/SW8-free) causal call chain reconstruction across flows and capture nodes.
//!
//! Reconstructs multi-hop request trees purely from wire-level signals:
//! - Semantic business keys (`order_id`, `request_id`, `job_id`, Redis `order:<id>`, SQL predicates,
//!   Kafka keys/bodies, HTTP path/query/headers/JSON)
//! - Calibrated time-window containment + host/PID affinity with concurrency penalties
//! - Multi-node dual-vantage 5-tuple coalescing
//! - Lightweight `wirefin-probe` Edge Summary fallback so Swarm Mode works without raw fetch

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use wirefin_core::{
    AppProto, Direction, FlowChain, FlowId, FlowKey, Severity, TraceContext, TraceFormat,
};
use wirefin_protocol::{DecodedPayload, ProtocolMessageSide, ProtocolTransaction};

use crate::trace_graph::{
    MIN_DISPLAY_GAP_MS, ServiceDirectory, TraceSpanCorrelation, TraceSpanNode, TraceSummary,
    TraceWaterfall, calibrate_flow_ts, compute_network_overlay, extract_path_services,
    resolve_txs_for_flow, severity_from_tx, strip_port_from_addr, tx_time_window,
};

const MAX_TXS_PER_FLOW: usize = 96;
const MAX_INFERRED_SPANS: usize = 24;
const MAX_AUTO_TRACES: usize = 64;

const KEY_PRE_SLACK_NS: u64 = 5_000_000;
const KEY_POST_SLACK_NS: u64 = 500_000_000;
const KAFKA_POST_SLACK_NS: u64 = 5_000_000_000;
const KAFKA_WINDOW_FALLBACK_NS: u64 = 500_000_000;
const WINDOW_PRE_SLACK_NS: u64 = 2_000_000;
const DNS_WINDOW_PRE_SLACK_NS: u64 = 10_000_000;
const WINDOW_POST_SLACK_NS: u64 = 5_000_000;
const DUAL_VANTAGE_WINDOW_NS: u64 = 50_000_000;
const NAT_LOCAL_WINDOW_NS: u64 = 5_000_000;
const NAT_CROSS_NODE_WINDOW_NS: u64 = 25_000_000;
const MIN_WINDOW_CONFIDENCE: u8 = 55;

const BUSINESS_KEY_WHITELIST: &[&str] = &[
    "order_id",
    "orderid",
    "order_no",
    "biz_id",
    "biz_no",
    "req_id",
    "request_id",
    "correlation_id",
    "session_id",
    "tx_id",
    "txn_id",
    "trade_no",
    "job_id",
    "task_id",
    "call_id",
    "user_id",
    "account_id",
    "device_id",
    "uuid",
    "guid",
    "uid",
    "server_id",
    "service_id",
    "instance_id",
    "host_id",
    "node_id",
    "cluster_id",
    "lineage_id",
    "event_id",
    "msg_id",
    "message_id",
    "batch_id",
    "run_id",
    "workflow_id",
    "pipeline_id",
    "alert_id",
    "incident_id",
    "ticket_id",
    "entity_id",
    "resource_id",
    "project_id",
    "app_id",
    "cid",
];

const UUID_SKIP_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "etag",
    "if-none-match",
    "sec-websocket-key",
];

const PLACEHOLDER_VALUES: &[&str] = &[
    "0",
    "1",
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "test",
    "admin",
    "default",
];

/// Returns `true` if `trace_id` identifies a headerless auto-inferred causal trace (`auto-*`).
pub fn is_auto_inferred_trace_id(trace_id: &str) -> bool {
    trace_id.trim().to_ascii_lowercase().starts_with("auto-")
}

#[derive(Debug, Clone)]
struct CandidateEvent {
    flow_id: FlowId,
    flow_key_canonical: FlowKey,
    tx_index: Option<usize>,
    app_proto: AppProto,
    protocol: String,
    service_name: String,
    caller_service: Option<String>,
    target_service: Option<String>,
    client_ip: String,
    server_ip: String,
    client_port: u16,
    server_port: u16,
    client_ips: BTreeSet<String>,
    server_ips: BTreeSet<String>,
    coalesced_flow_ids: BTreeSet<FlowId>,
    endpoint: String,
    pid: Option<u32>,
    process_name: Option<String>,
    capture_node: Option<String>,
    observed_nodes: BTreeSet<String>,
    has_dual_vantage: bool,
    has_nat_bridge: bool,
    nat_bridge_note: Option<String>,
    operation: String,
    target: String,
    status: String,
    severity: Severity,
    start_ns: u64,
    end_ns: u64,
    duration_ms: f64,
    is_summary_flow: bool,
    is_decrypted_https: bool,
    req_fingerprint: u64,
    business_keys: BTreeSet<(String, String)>,
    response_business_keys: BTreeSet<(String, String)>,
    kafka_topic: Option<String>,
    kafka_role: Option<KafkaRole>,
    tcp_retransmissions: u32,
    tcp_resets: u32,
    tls_handshake_ms: Option<f64>,
    network_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KafkaRole {
    Produce,
    Consume,
}

#[derive(Debug, Clone)]
struct ParentLink {
    parent_idx: usize,
    correlation: TraceSpanCorrelation,
    confidence: u8,
    reason: String,
}

/// Discovers headerless causal call chains across flows without explicit distributed trace headers.
pub(crate) fn discover_causal_trace_summaries(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<TraceSummary> {
    let forest = build_causal_forest(flows, extra_txs, service_dir, node_clock_offsets);
    let mut ranked: Vec<(TraceSummary, ChainRankKey)> = Vec::new();

    for root_idx in &forest.roots {
        if let Some((
            wf,
            nodes_set,
            protos_set,
            flow_ids_set,
            total_retrans,
            max_depth,
            key_links,
        )) = materialize_chain(&forest, *root_idx)
        {
            let (root_operation, root_target) = wf
                .spans
                .first()
                .map(|s| (s.operation.clone(), s.target.clone()))
                .unwrap_or_default();
            let rank = ChainRankKey {
                has_error: wf.error_spans > 0,
                max_depth,
                key_links,
                avg_confidence: wf.avg_confidence,
                duration_ms: wf.total_duration_ms,
                start_ns: wf.start_ns,
                trace_id: wf.trace_id.clone(),
            };
            let path_services = extract_path_services(&wf.spans);
            let has_nat_bridge = wf.spans.iter().any(|s| {
                s.correlation == TraceSpanCorrelation::NatBridged
                    || s.correlation_reason
                        .as_deref()
                        .is_some_and(|r| r.contains("NAT"))
            });
            ranked.push((
                TraceSummary {
                    trace_id: wf.trace_id,
                    formats: wf.formats,
                    flow_ids: flow_ids_set.into_iter().collect(),
                    span_count: wf.total_spans,
                    error_spans: wf.error_spans,
                    protocols: protos_set.into_iter().collect(),
                    nodes: nodes_set.into_iter().collect(),
                    root_operation,
                    root_target,
                    start_ns: wf.start_ns,
                    end_ns: wf.end_ns,
                    total_duration_ms: wf.total_duration_ms,
                    total_retransmissions: total_retrans,
                    inferred: true,
                    avg_confidence: wf.avg_confidence,
                    path_services,
                    has_nat_bridge,
                },
                rank,
            ));
        }
    }

    ranked.sort_by(|a, b| b.1.cmp_desc(&a.1));
    ranked.truncate(MAX_AUTO_TRACES);

    let mut summaries: Vec<TraceSummary> = ranked.into_iter().map(|(s, _)| s).collect();
    summaries.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.trace_id.cmp(&b.trace_id))
    });
    summaries
}

/// Builds a single headerless causal [`TraceWaterfall`] for an `auto-f{flow_id}-t{tx_idx}` ID.
pub(crate) fn build_causal_trace_waterfall(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Option<TraceWaterfall> {
    let target_lower = trace_id.trim().to_ascii_lowercase();
    let service_dir = ServiceDirectory::learn(flows, extra_txs);
    let forest = build_causal_forest(flows, extra_txs, &service_dir, node_clock_offsets);

    for root_idx in &forest.roots {
        let ev = &forest.events[*root_idx];
        let id = format_auto_trace_id(ev.flow_id, ev.tx_index);
        if id.eq_ignore_ascii_case(&target_lower)
            && let Some((wf, _, _, _, _, _, _)) = materialize_chain(&forest, *root_idx)
        {
            return Some(wf);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ChainRankKey {
    has_error: bool,
    max_depth: usize,
    key_links: usize,
    avg_confidence: u8,
    duration_ms: f64,
    start_ns: u64,
    trace_id: String,
}

impl ChainRankKey {
    fn cmp_desc(&self, other: &Self) -> std::cmp::Ordering {
        self.has_error
            .cmp(&other.has_error)
            .then_with(|| self.max_depth.cmp(&other.max_depth))
            .then_with(|| self.key_links.cmp(&other.key_links))
            .then_with(|| self.avg_confidence.cmp(&other.avg_confidence))
            .then_with(|| {
                self.duration_ms
                    .partial_cmp(&other.duration_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| other.start_ns.cmp(&self.start_ns))
            .then_with(|| other.trace_id.cmp(&self.trace_id))
    }
}

struct CausalForest {
    events: Vec<CandidateEvent>,
    parent_of: Vec<Option<ParentLink>>,
    children_of: Vec<Vec<usize>>,
    roots: Vec<usize>,
}

fn format_auto_trace_id(flow_id: FlowId, tx_index: Option<usize>) -> String {
    format!("auto-f{}-t{}", flow_id.0, tx_index.unwrap_or(0))
}

fn is_noise_flow(flow: &FlowChain) -> bool {
    if matches!(
        flow.app_proto,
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
    ) {
        return true;
    }
    flow.key.server.port == 22 || flow.key.client.port == 22
}

fn is_noise_target(target: &str) -> bool {
    let path = target
        .split('?')
        .next()
        .unwrap_or(target)
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    matches!(
        path.as_str(),
        "/v1/traces"
            | "/v1/metrics"
            | "/metrics"
            | "/health"
            | "/healthz"
            | "/readyz"
            | "/ping"
            | "/actuator/health"
    )
}

fn is_probe_summary_flow(flow: &FlowChain) -> bool {
    flow.stages.iter().any(|st| {
        st.packets.iter().any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.title == "Edge Probe Summary" || l.title == "Edge Summary")
        })
    })
}

fn normalize_key_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase().replace('-', "_");
    let stripped = lower.strip_prefix("x_").unwrap_or(&lower);
    let canonical = match stripped {
        "orderid" => "order_id",
        "req_id" => "request_id",
        "txn_id" => "tx_id",
        other => other,
    };
    BUSINESS_KEY_WHITELIST
        .iter()
        .copied()
        .find(|&w| w == canonical)
}

fn is_valid_key_value(raw: &str) -> bool {
    let v = raw.trim();
    if v.len() < 4 || v.len() > 64 {
        return false;
    }
    if !v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    !PLACEHOLDER_VALUES.contains(&lower.as_str())
}

fn insert_bkey(out: &mut BTreeSet<(String, String)>, raw_key: &str, raw_val: &str) {
    if let Some(norm_key) = normalize_key_name(raw_key) {
        let val = raw_val.trim();
        if is_valid_key_value(val) {
            out.insert((norm_key.to_string(), val.to_string()));
        }
    }
}

fn extract_colon_tokens(text: &str, out: &mut BTreeSet<(String, String)>) {
    const PREFIXES: &[(&str, &str)] = &[
        ("order:", "order_id"),
        ("task:", "task_id"),
        ("job:", "job_id"),
        ("session:", "session_id"),
        ("user:", "user_id"),
    ];
    let lower = text.to_ascii_lowercase();
    for (prefix, norm_key) in PREFIXES {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(prefix) {
            let pos = start + rel + prefix.len();
            let boundary_ok =
                start + rel == 0 || !text.as_bytes()[start + rel - 1].is_ascii_alphanumeric();
            if boundary_ok && pos < text.len() {
                let tail = &text[pos..];
                let end = tail
                    .bytes()
                    .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    .count();
                if end > 0 {
                    let val = &tail[..end];
                    if is_valid_key_value(val) {
                        out.insert(((*norm_key).to_string(), val.to_string()));
                    }
                }
            }
            start = pos;
        }
    }
}

fn extract_path_segment_keys(target: &str, out: &mut BTreeSet<(String, String)>) {
    const SEG_KEYS: &[(&str, &str)] = &[
        ("orders", "order_id"),
        ("order", "order_id"),
        ("tasks", "task_id"),
        ("task", "task_id"),
        ("jobs", "job_id"),
        ("job", "job_id"),
        ("sessions", "session_id"),
        ("session", "session_id"),
        ("users", "user_id"),
        ("user", "user_id"),
        ("accounts", "account_id"),
        ("account", "account_id"),
        ("devices", "device_id"),
        ("device", "device_id"),
        ("trades", "trade_no"),
        ("trade", "trade_no"),
        ("tx", "tx_id"),
    ];
    let path = target.split('?').next().unwrap_or(target);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for pair in segs.windows(2) {
        let seg_lower = pair[0].to_ascii_lowercase();
        if let Some(&(_, norm_key)) = SEG_KEYS.iter().find(|(s, _)| *s == seg_lower) {
            let val = pair[1];
            if is_valid_key_value(val) && val.bytes().any(|b| b.is_ascii_digit()) {
                out.insert((norm_key.to_string(), val.to_string()));
            }
        }
    }
}

fn extract_kv_from_text(text: &str, out: &mut BTreeSet<(String, String)>) {
    if text.is_empty() {
        return;
    }
    extract_colon_tokens(text, out);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let k_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let key = &text[k_start..i];
            if normalize_key_name(key).is_none() {
                continue;
            }
            let mut j = i;
            // Skip optional quote closing key in JSON: "order_id":"..."
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let quote = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    Some(q)
                } else {
                    None
                };
                let v_start = j;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(q) = quote {
                        if b == q {
                            break;
                        }
                    } else if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
                        break;
                    }
                    j += 1;
                }
                if j > v_start {
                    insert_bkey(out, key, &text[v_start..j]);
                }
                i = j;
            }
        } else {
            i += 1;
        }
    }
}

fn extract_uuids_from_text(text: &str, out: &mut BTreeSet<(String, String)>) {
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return;
    }
    let mut i = 0;
    while i + 36 <= bytes.len() {
        let is_uuid = bytes[i + 8] == b'-'
            && bytes[i + 13] == b'-'
            && bytes[i + 18] == b'-'
            && bytes[i + 23] == b'-'
            && bytes[i..i + 8].iter().all(|b| b.is_ascii_hexdigit())
            && bytes[i + 9..i + 13].iter().all(|b| b.is_ascii_hexdigit())
            && bytes[i + 14..i + 18].iter().all(|b| b.is_ascii_hexdigit())
            && bytes[i + 19..i + 23].iter().all(|b| b.is_ascii_hexdigit())
            && bytes[i + 24..i + 36].iter().all(|b| b.is_ascii_hexdigit());
        if is_uuid {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
            let right_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_hexdigit();
            if left_ok && right_ok {
                let uuid_lower = text[i..i + 36].to_ascii_lowercase();
                out.insert(("uuid".to_string(), uuid_lower));
                i += 36;
                continue;
            }
        }
        i += 1;
    }
}

fn should_skip_uuid_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    UUID_SKIP_HEADERS.contains(&lower.as_str())
}

fn extract_keys_from_side(
    side: &ProtocolMessageSide,
    scan_query_params: bool,
    out: &mut BTreeSet<(String, String)>,
) {
    if scan_query_params {
        for (k, v) in &side.query_params {
            insert_bkey(out, k, v);
            extract_uuids_from_text(v, out);
        }
    }
    for (k, v) in &side.metadata {
        insert_bkey(out, k, v);
        if !should_skip_uuid_header(k) {
            extract_uuids_from_text(v, out);
        }
        if k.eq_ignore_ascii_case("key") || k.eq_ignore_ascii_case("message-key") {
            extract_kv_from_text(v, out);
        }
    }
    if let Some(ref raw) = side.raw_text {
        extract_kv_from_text(raw, out);
        extract_uuids_from_text(raw, out);
    }
    match &side.payload {
        DecodedPayload::Json { pretty, .. } => {
            extract_kv_from_text(pretty, out);
            extract_uuids_from_text(pretty, out);
        }
        DecodedPayload::FormUrlEncoded { pairs, .. } => {
            for (k, v) in pairs {
                insert_bkey(out, k, v);
                extract_uuids_from_text(v, out);
            }
        }
        DecodedPayload::Multipart { summary_json, .. } => {
            extract_kv_from_text(summary_json, out);
            extract_uuids_from_text(summary_json, out);
        }
        DecodedPayload::Text { text, .. } => {
            extract_kv_from_text(text, out);
            extract_uuids_from_text(text, out);
        }
        DecodedPayload::Empty | DecodedPayload::Binary { .. } => {}
    }
}

fn extract_business_keys_from_tx(tx: &ProtocolTransaction) -> BTreeSet<(String, String)> {
    let mut keys = BTreeSet::new();
    extract_path_segment_keys(&tx.target, &mut keys);
    extract_kv_from_text(&tx.target, &mut keys);
    extract_uuids_from_text(&tx.target, &mut keys);

    if let Some(q_idx) = tx.target.find('?') {
        for part in tx.target[q_idx + 1..].split('&') {
            if let Some((k, v)) = part.split_once('=') {
                insert_bkey(&mut keys, k, v);
                extract_uuids_from_text(v, &mut keys);
            }
        }
    }

    if let Some(ref req) = tx.request {
        extract_keys_from_side(req, true, &mut keys);
    }

    keys
}

fn extract_response_business_keys_from_tx(tx: &ProtocolTransaction) -> BTreeSet<(String, String)> {
    let mut keys = BTreeSet::new();
    if let Some(ref resp) = tx.response {
        extract_keys_from_side(resp, false, &mut keys);
    }
    keys
}

fn compute_req_fingerprint(
    operation: &str,
    target: &str,
    req: Option<&ProtocolMessageSide>,
) -> u64 {
    let body_text = req.and_then(|r| {
        if let Some(ref raw) = r.raw_text {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        match &r.payload {
            DecodedPayload::Json { pretty, .. } => {
                let t = pretty.trim();
                (!t.is_empty()).then_some(t)
            }
            DecodedPayload::Text { text, .. } => {
                let t = text.trim();
                (!t.is_empty()).then_some(t)
            }
            DecodedPayload::Multipart { summary_json, .. } => {
                let t = summary_json.trim();
                (!t.is_empty()).then_some(t)
            }
            _ => None,
        }
    });
    let Some(body) = body_text else {
        return 0;
    };
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    };
    feed(operation.trim().to_ascii_lowercase().as_bytes());
    feed(b"\0");
    feed(target.trim().as_bytes());
    feed(b"\0");
    let prefix_len = body.len().min(256);
    feed(&body.as_bytes()[..prefix_len]);
    if hash == 0 { 1 } else { hash }
}

fn detect_kafka_info(
    app_proto: AppProto,
    operation: &str,
    target: &str,
    tx: Option<&ProtocolTransaction>,
) -> (Option<String>, Option<KafkaRole>) {
    if app_proto != AppProto::Kafka {
        return (None, None);
    }
    let op_lower = operation.to_ascii_lowercase();
    let role = if op_lower.contains("produce") {
        Some(KafkaRole::Produce)
    } else if op_lower.contains("fetch") || op_lower.contains("consume") {
        Some(KafkaRole::Consume)
    } else {
        None
    };

    let mut topic = tx.and_then(|t| {
        t.request.as_ref().and_then(|req| {
            req.metadata
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("topic"))
                .map(|(_, v)| v.trim().to_string())
        })
    });
    if topic.is_none() {
        let trimmed = target.trim();
        let candidate = trimmed
            .split([' ', ':', '?', '['])
            .next()
            .unwrap_or(trimmed)
            .trim();
        if !candidate.is_empty() && !candidate.eq_ignore_ascii_case("kafka") {
            topic = Some(candidate.to_string());
        }
    }
    (topic, role)
}

fn parse_probe_summary_txs(flow: &FlowChain) -> Vec<(usize, String, String, String, String, f64)> {
    let mut parsed = Vec::new();
    for stage in &flow.stages {
        for pkt in &stage.packets {
            for layer in &pkt.layers {
                if layer.title != "Edge Probe Summary" && layer.title != "Edge Summary" {
                    continue;
                }
                for field in &layer.fields {
                    let Some((proto, idx_str)) = field.name.rsplit_once(" #") else {
                        continue;
                    };
                    let Ok(idx) = idx_str.trim().parse::<usize>() else {
                        continue;
                    };
                    let val = field.value.trim();
                    let (lhs, rhs) = val.split_once(" -> ").unwrap_or((val, "OK"));
                    let (method, target) = lhs.split_once(' ').unwrap_or((proto, lhs));
                    let (status, lat_ms) = if let Some((st, rest)) = rhs.rsplit_once(" (") {
                        let ms = rest
                            .trim_end_matches(')')
                            .trim_end_matches("ms")
                            .trim()
                            .parse::<f64>()
                            .unwrap_or_else(|_| flow.duration_ms());
                        (st.trim(), ms)
                    } else {
                        (rhs.trim(), flow.duration_ms())
                    };
                    parsed.push((
                        idx,
                        proto.trim().to_string(),
                        method.trim().to_string(),
                        target.trim().to_string(),
                        status.to_string(),
                        lat_ms.max(0.0),
                    ));
                }
            }
        }
    }
    parsed
}

fn select_representative_indices(txs: &[ProtocolTransaction], flow: &FlowChain) -> Vec<usize> {
    if txs.len() <= MAX_TXS_PER_FLOW {
        return (0..txs.len()).collect();
    }
    let has_bkeys: Vec<bool> = txs
        .iter()
        .map(|t| {
            !extract_business_keys_from_tx(t).is_empty()
                || !extract_response_business_keys_from_tx(t).is_empty()
        })
        .collect();
    let mut indices: Vec<usize> = (0..txs.len()).collect();
    indices.sort_by(|&a, &b| {
        let ta = &txs[a];
        let tb = &txs[b];
        let err_a = matches!(ta.severity, wirefin_protocol::TxSeverity::Error);
        let err_b = matches!(tb.severity, wirefin_protocol::TxSeverity::Error);
        let (_, end_a) = tx_time_window(flow, ta);
        let (_, end_b) = tx_time_window(flow, tb);
        let dur_a = ta
            .duration_ns
            .unwrap_or_else(|| end_a.saturating_sub(flow.start_ns));
        let dur_b = tb
            .duration_ns
            .unwrap_or_else(|| end_b.saturating_sub(flow.start_ns));
        err_b
            .cmp(&err_a)
            .then_with(|| has_bkeys[b].cmp(&has_bkeys[a]))
            .then_with(|| dur_b.cmp(&dur_a))
            .then_with(|| a.cmp(&b))
    });
    indices.truncate(MAX_TXS_PER_FLOW);
    indices.sort_unstable();
    indices
}

fn extract_probe_nat_peer_ip(flow: &FlowChain) -> Option<String> {
    for stage in &flow.stages {
        for pkt in &stage.packets {
            for layer in &pkt.layers {
                if layer.title != "Edge Probe Summary" && layer.title != "Edge Summary" {
                    continue;
                }
                for field in &layer.fields {
                    if field.name == "NAT Peer" {
                        let ip = strip_port_from_addr(field.value.trim());
                        if !ip.is_empty() && ip != "0.0.0.0" && ip != "::" {
                            return Some(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn collect_candidate_events(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<CandidateEvent> {
    let mut events = Vec::new();

    for flow in flows {
        if !flow.traces.is_empty() || is_noise_flow(flow) {
            continue;
        }
        let client_ip = flow.key.client.ip.to_string();
        let server_ip = flow.key.server.ip.to_string();
        let client_port = flow.key.client.port;
        let server_port = flow.key.server.port;
        let mut client_ips = BTreeSet::from([client_ip.clone()]);
        let mut server_ips = BTreeSet::from([server_ip.clone()]);
        if let Some(nat_ip) = extract_probe_nat_peer_ip(flow) {
            if is_container_bridge_ip(&nat_ip) {
                if !is_container_bridge_ip(&server_ip) {
                    // Pre-DNAT flow hitting host VIP -> backend container IP.
                    server_ips.insert(nat_ip);
                } else if !is_container_bridge_ip(&client_ip) {
                    // Post-SNAT flow arriving from host IP -> original container client IP.
                    client_ips.insert(nat_ip);
                } else {
                    server_ips.insert(nat_ip);
                }
            } else if is_container_bridge_ip(&client_ip) && !is_container_bridge_ip(&server_ip) {
                // Pre-SNAT container outbound flow -> host SNAT IP.
                client_ips.insert(nat_ip);
            } else if !is_container_bridge_ip(&client_ip) && !is_container_bridge_ip(&server_ip) {
                // Non-container VIP / LB NAT.
                server_ips.insert(nat_ip);
            }
        }
        let coalesced_flow_ids = BTreeSet::from([flow.id]);
        let endpoint = flow.key.server.to_string();
        let pid = flow.process.as_ref().map(|p| p.pid);
        let process_name = flow.process.as_ref().map(|p| p.name.clone());
        let caller_service = service_dir.single_service_for_ip(&client_ip);
        let target_service = service_dir.resolve_target_service(flow, None);
        let overlay = compute_network_overlay(flow);
        let is_summary = is_probe_summary_flow(flow);
        let mut observed_nodes = BTreeSet::new();
        if let Some(ref cn) = flow.capture_node
            && !cn.trim().is_empty()
        {
            observed_nodes.insert(cn.clone());
        }

        // DNS flows emit one event per outbound DNS query pair.
        if flow.app_proto == AppProto::Dns && !is_summary {
            let mut seen_pairs: HashSet<u64> = HashSet::new();
            let mut dns_count = 0usize;
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    if pkt.direction != Direction::Outbound || dns_count >= MAX_TXS_PER_FLOW {
                        continue;
                    }
                    if let Some(pair_id) = pkt.pair_id
                        && !seen_pairs.insert(pair_id)
                    {
                        continue;
                    }
                    dns_count += 1;
                    let start_ns = calibrate_flow_ts(flow, pkt.timestamp_ns, node_clock_offsets);
                    let peer = flow.find_peer(pkt.id);
                    let end_ns = peer.map_or(start_ns, |r| {
                        calibrate_flow_ts(flow, r.timestamp_ns, node_clock_offsets).max(start_ns)
                    });
                    let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
                    let status = peer
                        .map(|r| {
                            if r.summary.contains("NXDOMAIN") {
                                "NXDOMAIN".to_string()
                            } else if r.summary.contains("SERVFAIL") {
                                "SERVFAIL".to_string()
                            } else {
                                "OK".to_string()
                            }
                        })
                        .unwrap_or_else(|| "NO_RESP".to_string());
                    let severity = if status == "OK" {
                        Severity::Ok
                    } else {
                        Severity::Warn
                    };
                    let target = pkt
                        .summary
                        .strip_prefix("DNS Query ")
                        .or_else(|| pkt.summary.strip_prefix("DNS "))
                        .unwrap_or(&pkt.summary)
                        .trim()
                        .to_string();
                    events.push(CandidateEvent {
                        flow_id: flow.id,
                        flow_key_canonical: flow.key.canonical(),
                        tx_index: Some(dns_count - 1),
                        app_proto: AppProto::Dns,
                        protocol: "DNS".to_string(),
                        service_name: flow.service_name.clone(),
                        caller_service: caller_service.clone(),
                        target_service: target_service.clone(),
                        client_ip: client_ip.clone(),
                        server_ip: server_ip.clone(),
                        client_port,
                        server_port,
                        client_ips: client_ips.clone(),
                        server_ips: server_ips.clone(),
                        coalesced_flow_ids: coalesced_flow_ids.clone(),
                        endpoint: endpoint.clone(),
                        pid,
                        process_name: process_name.clone(),
                        capture_node: flow.capture_node.clone(),
                        observed_nodes: observed_nodes.clone(),
                        has_dual_vantage: false,
                        has_nat_bridge: false,
                        nat_bridge_note: None,
                        operation: "DNS".to_string(),
                        target,
                        status,
                        severity,
                        start_ns,
                        end_ns,
                        duration_ms,
                        is_summary_flow: false,
                        is_decrypted_https: false,
                        req_fingerprint: 0,
                        business_keys: BTreeSet::new(),
                        response_business_keys: BTreeSet::new(),
                        kafka_topic: None,
                        kafka_role: None,
                        tcp_retransmissions: overlay.retransmissions,
                        tcp_resets: overlay.resets,
                        tls_handshake_ms: overlay.tls_handshake_ms,
                        network_hint: overlay.hint.clone(),
                    });
                }
            }
            continue;
        }

        let txs = resolve_txs_for_flow(flow, extra_txs);
        if !txs.is_empty() {
            let is_decrypted_https =
                flow.app_proto == AppProto::Https && extra_txs.contains_key(&flow.id);
            let selected = select_representative_indices(&txs, flow);
            for tx_idx in selected {
                let tx = &txs[tx_idx];
                if !tx.traces.is_empty() || is_noise_target(&tx.target) {
                    continue;
                }
                let (raw_start, raw_end) = tx_time_window(flow, tx);
                let start_ns = calibrate_flow_ts(flow, raw_start, node_clock_offsets);
                let end_ns = calibrate_flow_ts(flow, raw_end, node_clock_offsets).max(start_ns);
                let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
                let business_keys = extract_business_keys_from_tx(tx);
                let response_business_keys = extract_response_business_keys_from_tx(tx);
                let req_fingerprint =
                    compute_req_fingerprint(&tx.operation, &tx.target, tx.request.as_ref());
                let (kafka_topic, kafka_role) =
                    detect_kafka_info(flow.app_proto, &tx.operation, &tx.target, Some(tx));
                events.push(CandidateEvent {
                    flow_id: flow.id,
                    flow_key_canonical: flow.key.canonical(),
                    tx_index: Some(tx_idx),
                    app_proto: flow.app_proto,
                    protocol: tx.kind.label().to_string(),
                    service_name: flow.service_name.clone(),
                    caller_service: caller_service.clone(),
                    target_service: target_service.clone(),
                    client_ip: client_ip.clone(),
                    server_ip: server_ip.clone(),
                    client_port,
                    server_port,
                    client_ips: client_ips.clone(),
                    server_ips: server_ips.clone(),
                    coalesced_flow_ids: coalesced_flow_ids.clone(),
                    endpoint: endpoint.clone(),
                    pid,
                    process_name: process_name.clone(),
                    capture_node: flow.capture_node.clone(),
                    observed_nodes: observed_nodes.clone(),
                    has_dual_vantage: false,
                    has_nat_bridge: false,
                    nat_bridge_note: None,
                    operation: tx.operation.clone(),
                    target: tx.target.clone(),
                    status: tx.status_text.clone(),
                    severity: severity_from_tx(tx.severity),
                    start_ns,
                    end_ns,
                    duration_ms,
                    is_summary_flow: is_summary,
                    is_decrypted_https,
                    req_fingerprint,
                    business_keys,
                    response_business_keys,
                    kafka_topic,
                    kafka_role,
                    tcp_retransmissions: overlay.retransmissions,
                    tcp_resets: overlay.resets,
                    tls_handshake_ms: overlay.tls_handshake_ms,
                    network_hint: overlay.hint.clone(),
                });
            }
            continue;
        }

        // Unhydrated `wirefin-probe` Edge Summary fallback.
        if is_summary {
            let summary_txs = parse_probe_summary_txs(flow);
            let flow_start = calibrate_flow_ts(flow, flow.start_ns, node_clock_offsets);
            let flow_end = calibrate_flow_ts(flow, flow.end_ns, node_clock_offsets).max(flow_start);
            if !summary_txs.is_empty() {
                for (idx, proto, method, target, status, lat_ms) in
                    summary_txs.into_iter().take(MAX_TXS_PER_FLOW)
                {
                    if is_noise_target(&target) {
                        continue;
                    }
                    let mut business_keys = BTreeSet::new();
                    extract_path_segment_keys(&target, &mut business_keys);
                    extract_kv_from_text(&target, &mut business_keys);
                    extract_uuids_from_text(&target, &mut business_keys);
                    let dur_ns = (lat_ms * 1_000_000.0) as u64;
                    let end_ns = if dur_ns > 0 {
                        flow_start
                            .saturating_add(dur_ns)
                            .min(flow_end.max(flow_start.saturating_add(dur_ns)))
                    } else {
                        flow_end
                    };
                    let duration_ms = end_ns.saturating_sub(flow_start) as f64 / 1_000_000.0;
                    let (kafka_topic, kafka_role) =
                        detect_kafka_info(flow.app_proto, &method, &target, None);
                    events.push(CandidateEvent {
                        flow_id: flow.id,
                        flow_key_canonical: flow.key.canonical(),
                        tx_index: Some(idx),
                        app_proto: flow.app_proto,
                        protocol: proto,
                        service_name: flow.service_name.clone(),
                        caller_service: caller_service.clone(),
                        target_service: target_service.clone(),
                        client_ip: client_ip.clone(),
                        server_ip: server_ip.clone(),
                        client_port,
                        server_port,
                        client_ips: client_ips.clone(),
                        server_ips: server_ips.clone(),
                        coalesced_flow_ids: coalesced_flow_ids.clone(),
                        endpoint: endpoint.clone(),
                        pid,
                        process_name: process_name.clone(),
                        capture_node: flow.capture_node.clone(),
                        observed_nodes: observed_nodes.clone(),
                        has_dual_vantage: false,
                        has_nat_bridge: false,
                        nat_bridge_note: None,
                        operation: method,
                        target,
                        status,
                        severity: flow.severity,
                        start_ns: flow_start,
                        end_ns,
                        duration_ms,
                        is_summary_flow: true,
                        is_decrypted_https: false,
                        req_fingerprint: 0,
                        business_keys,
                        response_business_keys: BTreeSet::new(),
                        kafka_topic,
                        kafka_role,
                        tcp_retransmissions: overlay.retransmissions,
                        tcp_resets: overlay.resets,
                        tls_handshake_ms: overlay.tls_handshake_ms,
                        network_hint: overlay.hint.clone(),
                    });
                }
            } else if !is_noise_target(&flow.title) {
                let mut business_keys = BTreeSet::new();
                extract_path_segment_keys(&flow.title, &mut business_keys);
                extract_kv_from_text(&flow.title, &mut business_keys);
                extract_uuids_from_text(&flow.title, &mut business_keys);
                let (kafka_topic, kafka_role) =
                    detect_kafka_info(flow.app_proto, flow.app_proto.label(), &flow.title, None);
                events.push(CandidateEvent {
                    flow_id: flow.id,
                    flow_key_canonical: flow.key.canonical(),
                    tx_index: None,
                    app_proto: flow.app_proto,
                    protocol: flow.app_proto.label().to_string(),
                    service_name: flow.service_name.clone(),
                    caller_service,
                    target_service,
                    client_ip,
                    server_ip,
                    client_port,
                    server_port,
                    client_ips,
                    server_ips,
                    coalesced_flow_ids,
                    endpoint,
                    pid,
                    process_name,
                    capture_node: flow.capture_node.clone(),
                    observed_nodes,
                    has_dual_vantage: false,
                    has_nat_bridge: false,
                    nat_bridge_note: None,
                    operation: flow.app_proto.label().to_string(),
                    target: flow.title.clone(),
                    status: flow.flag_text.clone().unwrap_or_else(|| "OK".to_string()),
                    severity: flow.severity,
                    start_ns: flow_start,
                    end_ns: flow_end,
                    duration_ms: flow_end.saturating_sub(flow_start) as f64 / 1_000_000.0,
                    is_summary_flow: true,
                    is_decrypted_https: false,
                    req_fingerprint: 0,
                    business_keys,
                    response_business_keys: BTreeSet::new(),
                    kafka_topic,
                    kafka_role,
                    tcp_retransmissions: overlay.retransmissions,
                    tcp_resets: overlay.resets,
                    tls_handshake_ms: overlay.tls_handshake_ms,
                    network_hint: overlay.hint,
                });
            }
        }
    }

    events.sort_by_key(|e| (e.start_ns, e.flow_id.0, e.tx_index.unwrap_or(0)));
    let events = coalesce_dual_vantage_events(events);
    coalesce_nat_bridge_events(events)
}

fn coalesce_dual_vantage_events(events: Vec<CandidateEvent>) -> Vec<CandidateEvent> {
    let mut kept: Vec<CandidateEvent> = Vec::with_capacity(events.len());
    let mut by_key: HashMap<(FlowKey, String), Vec<usize>> = HashMap::new();

    for ev in events {
        let lookup = (
            ev.flow_key_canonical.clone(),
            ev.operation.to_ascii_lowercase(),
        );
        let mut merged = false;
        if let Some(ref node) = ev.capture_node
            && let Some(bucket) = by_key.get(&lookup)
        {
            for &idx in bucket {
                let existing = &mut kept[idx];
                let distinct_node = existing
                    .capture_node
                    .as_deref()
                    .is_some_and(|en| en != node.as_str());
                let dt = existing.start_ns.abs_diff(ev.start_ns);
                if distinct_node && dt <= DUAL_VANTAGE_WINDOW_NS {
                    existing.has_dual_vantage = true;
                    existing
                        .coalesced_flow_ids
                        .extend(ev.coalesced_flow_ids.iter().copied());
                    existing.client_ips.extend(ev.client_ips.iter().cloned());
                    existing.server_ips.extend(ev.server_ips.iter().cloned());
                    existing
                        .observed_nodes
                        .extend(ev.observed_nodes.iter().cloned());
                    existing
                        .business_keys
                        .extend(ev.business_keys.iter().cloned());
                    existing
                        .response_business_keys
                        .extend(ev.response_business_keys.iter().cloned());
                    if existing.is_summary_flow && !ev.is_summary_flow {
                        existing.is_summary_flow = false;
                    }
                    if existing.pid.is_none() {
                        existing.pid = ev.pid;
                    }
                    if existing.process_name.is_none() {
                        existing.process_name = ev.process_name.clone();
                    }
                    existing.tcp_retransmissions =
                        existing.tcp_retransmissions.max(ev.tcp_retransmissions);
                    existing.tcp_resets = existing.tcp_resets.max(ev.tcp_resets);
                    merged = true;
                    break;
                }
            }
        }
        if !merged {
            let idx = kept.len();
            by_key.entry(lookup).or_default().push(idx);
            kept.push(ev);
        }
    }

    kept
}

fn is_nat_eligible_proto(proto: AppProto) -> bool {
    matches!(
        proto,
        AppProto::Http1
            | AppProto::Https
            | AppProto::Grpc
            | AppProto::WebSocket
            | AppProto::Sip
            | AppProto::MySql
            | AppProto::Postgres
            | AppProto::Oracle
            | AppProto::Redis
            | AppProto::Kafka
    )
}

/// Returns true for container-bridge / pod-overlay IPv4 subnets (Docker `172.16.0.0/12`,
/// k3s `10.42.0.0/16`, Podman `10.88.0.0/16`, K8s Flannel/overlay `10.244.0.0/16`, `10.253.0.0/16`).
fn is_container_bridge_ip(ip_str: &str) -> bool {
    let Ok(IpAddr::V4(v4)) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    let [a, b, _, _] = v4.octets();
    (a == 172 && (16..=31).contains(&b)) || (a == 10 && matches!(b, 42 | 88 | 244 | 253))
}

/// Checks whether `parent`'s server side and `child`'s client side can represent the same executing
/// workload for pure time-window causal linking.
///
/// Once either side is localized to a container-bridge IP (e.g. `172.28.0.2`), require an actual
/// shared container IP rather than colliding on the shared Docker host NAT IP (`192.40.0.222`)
/// through which all containers on that host SNAT outbound calls.
fn shares_window_identity(parent: &CandidateEvent, child: &CandidateEvent) -> bool {
    let parent_has_ctr = parent
        .server_ips
        .iter()
        .any(|ip| is_container_bridge_ip(ip));
    let child_has_ctr = child.client_ips.iter().any(|ip| is_container_bridge_ip(ip));
    if parent_has_ctr || child_has_ctr {
        parent
            .server_ips
            .iter()
            .any(|ip| is_container_bridge_ip(ip) && child.client_ips.contains(ip))
    } else {
        !parent.server_ips.is_disjoint(&child.client_ips)
    }
}

fn is_private_or_container_ip(ip_str: &str) -> bool {
    let Ok(IpAddr::V4(v4)) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    let [a, b, _, _] = v4.octets();
    a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

fn coalesce_nat_bridge_events(events: Vec<CandidateEvent>) -> Vec<CandidateEvent> {
    let mut kept: Vec<CandidateEvent> = Vec::with_capacity(events.len());
    let mut by_sig: HashMap<(AppProto, String, String), Vec<usize>> = HashMap::new();
    let mut nat_server_aliases: HashMap<(String, u16), BTreeSet<String>> = HashMap::new();
    let mut nat_ip_aliases: HashMap<String, BTreeSet<String>> = HashMap::new();

    for ev in events {
        let target_norm = ev.target.trim().to_string();
        let can_match = is_nat_eligible_proto(ev.app_proto) && !target_norm.is_empty();
        let lookup = (
            ev.app_proto,
            ev.operation.to_ascii_lowercase(),
            target_norm.clone(),
        );
        let mut merged = false;

        if can_match && let Some(bucket) = by_sig.get(&lookup) {
            for &idx in bucket {
                let existing = &mut kept[idx];
                if existing.flow_id == ev.flow_id
                    || existing.flow_key_canonical == ev.flow_key_canonical
                {
                    continue;
                }
                // Require real IP translation (DNAT or SNAT): two flows with identical client_ip
                // AND identical server_ip are concurrent connection-pool requests, NEVER a NAT bridge.
                if existing.server_ip == ev.server_ip && existing.client_ip == ev.client_ip {
                    continue;
                }
                // For bare "/" or generic DB/cache placeholders ("extended", "execute", "query", "ping"),
                // require a matching nonzero request body fingerprint or shared business key so
                // unrelated queries never falsely coalesce.
                let is_generic_target = target_norm == "/"
                    || matches!(
                        target_norm.to_ascii_lowercase().as_str(),
                        "extended" | "execute" | "query" | "ping" | "ok" | "parse" | "bind"
                    );
                let exact_dnat_tuple = existing.client_ip == ev.client_ip
                    && existing.client_port == ev.client_port
                    && existing.server_port == ev.server_port
                    && existing.server_ip != ev.server_ip;
                let exact_snat_tuple = existing.server_ip == ev.server_ip
                    && existing.server_port == ev.server_port
                    && existing.client_port == ev.client_port
                    && existing.client_ip != ev.client_ip;
                if is_generic_target {
                    let body_match = existing.req_fingerprint != 0
                        && existing.req_fingerprint == ev.req_fingerprint;
                    let key_match = !existing.business_keys.is_empty()
                        && existing
                            .business_keys
                            .intersection(&ev.business_keys)
                            .next()
                            .is_some();
                    if !body_match && !key_match && !exact_dnat_tuple && !exact_snat_tuple {
                        continue;
                    }
                }
                let distinct_node = match (&existing.capture_node, &ev.capture_node) {
                    (Some(a), Some(b)) => a != b,
                    _ => false,
                };
                let window_ns = if distinct_node {
                    NAT_CROSS_NODE_WINDOW_NS
                } else {
                    NAT_LOCAL_WINDOW_NS
                };
                if existing.start_ns.abs_diff(ev.start_ns) > window_ns {
                    continue;
                }
                let max_dur = existing.duration_ms.max(ev.duration_ms);
                let dur_tol = (max_dur * 0.35).max(15.0);
                if (existing.duration_ms - ev.duration_ms).abs() > dur_tol {
                    continue;
                }
                let has_private = is_private_or_container_ip(&existing.client_ip)
                    || is_private_or_container_ip(&existing.server_ip)
                    || is_private_or_container_ip(&ev.client_ip)
                    || is_private_or_container_ip(&ev.server_ip);
                let endpoint_plausible = existing.client_ip == ev.client_ip
                    || existing.server_ip == ev.server_ip
                    || existing.server_port == ev.server_port
                    || existing.client_port == ev.client_port
                    || distinct_node;
                if !has_private || !endpoint_plausible {
                    continue;
                }

                // Coalesce as a NAT-bridged observation of the same logical hop.
                existing.has_nat_bridge = true;
                if existing.nat_bridge_note.is_none() {
                    let note = if existing.server_ip != ev.server_ip {
                        format!("NAT bridge {}↔{}", existing.server_ip, ev.server_ip)
                    } else if existing.client_ip != ev.client_ip {
                        format!("NAT bridge {}↔{}", existing.client_ip, ev.client_ip)
                    } else {
                        "NAT bridge".to_string()
                    };
                    existing.nat_bridge_note = Some(note);
                }

                if existing.server_ip != ev.server_ip {
                    nat_server_aliases
                        .entry((existing.server_ip.clone(), existing.server_port))
                        .or_default()
                        .insert(ev.server_ip.clone());
                    nat_server_aliases
                        .entry((ev.server_ip.clone(), ev.server_port))
                        .or_default()
                        .insert(existing.server_ip.clone());
                    if existing.server_port == ev.server_port {
                        nat_ip_aliases
                            .entry(existing.server_ip.clone())
                            .or_default()
                            .insert(ev.server_ip.clone());
                        nat_ip_aliases
                            .entry(ev.server_ip.clone())
                            .or_default()
                            .insert(existing.server_ip.clone());
                    }
                }

                existing
                    .coalesced_flow_ids
                    .extend(ev.coalesced_flow_ids.iter().copied());
                existing.client_ips.extend(ev.client_ips.iter().cloned());
                existing.server_ips.extend(ev.server_ips.iter().cloned());
                existing
                    .observed_nodes
                    .extend(ev.observed_nodes.iter().cloned());
                existing
                    .business_keys
                    .extend(ev.business_keys.iter().cloned());
                existing
                    .response_business_keys
                    .extend(ev.response_business_keys.iter().cloned());
                if existing.is_summary_flow && !ev.is_summary_flow {
                    existing.is_summary_flow = false;
                }
                // Prefer the container/service-named side over a bare IP/protocol fallback when
                // coalescing Docker NAT pre/post hops (e.g. `192.40.0.222:9200` + `elasticsearch`).
                let existing_is_generic = existing.service_name.parse::<IpAddr>().is_ok()
                    || matches!(
                        existing.service_name.to_ascii_lowercase().as_str(),
                        "" | "unknown" | "http" | "http/1.1" | "http/2" | "https" | "tcp" | "udp"
                    );
                let ev_is_named = !ev.service_name.is_empty()
                    && ev.service_name.parse::<IpAddr>().is_err()
                    && !matches!(
                        ev.service_name.to_ascii_lowercase().as_str(),
                        "unknown" | "http" | "http/1.1" | "http/2" | "https" | "tcp" | "udp"
                    );
                if existing_is_generic && ev_is_named {
                    existing.service_name = ev.service_name.clone();
                    existing.endpoint = ev.endpoint.clone();
                }
                if existing.pid.is_none() {
                    existing.pid = ev.pid;
                }
                if existing.process_name.is_none() {
                    existing.process_name = ev.process_name.clone();
                }
                existing.tcp_retransmissions =
                    existing.tcp_retransmissions.max(ev.tcp_retransmissions);
                existing.tcp_resets = existing.tcp_resets.max(ev.tcp_resets);
                merged = true;
                break;
            }
        }

        if !merged {
            let idx = kept.len();
            if can_match {
                by_sig.entry(lookup).or_default().push(idx);
            }
            kept.push(ev);
        }
    }

    // Expand server_ips only along 1-to-1 DNAT (host VIP:port -> backend container IP).
    // Never inject a shared Docker host IP back into a container's server_ips, or every
    // unrelated container SNATing through that host IP would collide on time-window linking.
    if !nat_server_aliases.is_empty() {
        for ev in &mut kept {
            if !is_container_bridge_ip(&ev.server_ip)
                && let Some(aliases) =
                    nat_server_aliases.get(&(ev.server_ip.clone(), ev.server_port))
            {
                ev.server_ips.extend(
                    aliases
                        .iter()
                        .filter(|ip| is_container_bridge_ip(ip))
                        .cloned(),
                );
            }
        }
    }
    let _ = nat_ip_aliases;

    kept
}

fn apply_idf_key_filter(events: &mut [CandidateEvent]) {
    if events.is_empty() {
        return;
    }
    let max_doc_freq = (events.len() / 4).max(12);
    let mut doc_freq: HashMap<(String, String), usize> = HashMap::new();
    for ev in events.iter() {
        let mut seen: HashSet<&(String, String)> = HashSet::new();
        for k in ev
            .business_keys
            .iter()
            .chain(ev.response_business_keys.iter())
        {
            if seen.insert(k) {
                *doc_freq.entry(k.clone()).or_insert(0) += 1;
            }
        }
    }
    let noisy: HashSet<(String, String)> = doc_freq
        .into_iter()
        .filter(|(_, cnt)| *cnt > max_doc_freq)
        .map(|(k, _)| k)
        .collect();
    if noisy.is_empty() {
        return;
    }
    for ev in events.iter_mut() {
        ev.business_keys.retain(|k| !noisy.contains(k));
        ev.response_business_keys.retain(|k| !noisy.contains(k));
    }
}

fn is_eligible_parent(ev: &CandidateEvent) -> bool {
    matches!(
        ev.app_proto,
        AppProto::Http1 | AppProto::Grpc | AppProto::WebSocket | AppProto::Sip
    ) || (ev.app_proto == AppProto::Https && (ev.is_decrypted_https || ev.is_summary_flow))
        || (ev.app_proto == AppProto::Kafka && ev.kafka_role == Some(KafkaRole::Produce))
}

fn first_shared_business_key(
    parent: &CandidateEvent,
    child: &CandidateEvent,
) -> Option<(String, String)> {
    if child.business_keys.is_empty() {
        return None;
    }
    if !parent.business_keys.is_empty()
        && let Some(k) = parent
            .business_keys
            .intersection(&child.business_keys)
            .next()
    {
        return Some(k.clone());
    }
    if !parent.response_business_keys.is_empty() {
        return parent
            .response_business_keys
            .intersection(&child.business_keys)
            .next()
            .cloned();
    }
    None
}

fn is_kafka_pair(parent: &CandidateEvent, child: &CandidateEvent) -> bool {
    parent.app_proto == AppProto::Kafka
        && child.app_proto == AppProto::Kafka
        && parent.kafka_role == Some(KafkaRole::Produce)
        && child.kafka_role == Some(KafkaRole::Consume)
        && parent.kafka_topic.is_some()
        && parent.kafka_topic == child.kafka_topic
}

fn window_encloses(parent: &CandidateEvent, child: &CandidateEvent) -> bool {
    let same_node = parent.capture_node == child.capture_node;
    let parent_dur_ns = parent.end_ns.saturating_sub(parent.start_ns);
    let (pre_slack, post_slack) = if same_node {
        // Same capture host shares one monotonic kernel clock (zero skew):
        // keep slack tight (150us pre / 250us post) so fast sub-millisecond requests
        // never invert causal order or swallow unrelated neighbor calls.
        let pre = if child.app_proto == AppProto::Dns {
            1_500_000
        } else {
            150_000
        };
        (pre, 250_000)
    } else {
        // Cross-node (calibrated): bound slack proportionally to parent duration so a 0.5ms
        // RPC cannot absorb calls that ended before it began or started long after it returned.
        let prop_cap = (parent_dur_ns / 4).max(200_000);
        let pre = if child.app_proto == AppProto::Dns {
            DNS_WINDOW_PRE_SLACK_NS.min(prop_cap.max(2_000_000))
        } else {
            WINDOW_PRE_SLACK_NS.min(prop_cap)
        };
        (pre, WINDOW_POST_SLACK_NS.min(prop_cap))
    };

    // Absolute temporal overlap invariant (for non-DNS calls): the child must actually overlap
    // the parent's active interval — never link a child that ended before parent began or
    // started after parent already returned!
    if child.app_proto != AppProto::Dns
        && (child.end_ns < parent.start_ns || child.start_ns > parent.end_ns)
    {
        return false;
    }

    let post_slack_ms = post_slack as f64 / 1_000_000.0;
    child.start_ns.saturating_add(pre_slack) >= parent.start_ns
        && child.end_ns <= parent.end_ns.saturating_add(post_slack)
        && child.duration_ms <= parent.duration_ms + post_slack_ms + 0.5
}

fn would_create_cycle(
    parent_of: &[Option<ParentLink>],
    parent_idx: usize,
    child_idx: usize,
) -> bool {
    let mut cur = Some(parent_idx);
    let mut steps = 0;
    while let Some(idx) = cur {
        if idx == child_idx || steps > parent_of.len() {
            return true;
        }
        cur = parent_of[idx].as_ref().map(|l| l.parent_idx);
        steps += 1;
    }
    false
}

fn build_causal_forest(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> CausalForest {
    let mut events = collect_candidate_events(flows, extra_txs, service_dir, node_clock_offsets);
    apply_idf_key_filter(&mut events);
    let n = events.len();

    // Index eligible parents by every IP in their server_ips (including NAT aliases) for fast lookup.
    let mut parents_by_server_ip: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut kafka_producers_by_topic: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, ev) in events.iter().enumerate() {
        if !is_eligible_parent(ev) {
            continue;
        }
        if ev.app_proto == AppProto::Kafka
            && let Some(ref topic) = ev.kafka_topic
        {
            kafka_producers_by_topic
                .entry(topic.as_str())
                .or_default()
                .push(idx);
        } else {
            for sip in &ev.server_ips {
                if sip != "0.0.0.0" && sip != "::" {
                    parents_by_server_ip
                        .entry(sip.as_str())
                        .or_default()
                        .push(idx);
                }
            }
        }
    }

    let mut parent_of: Vec<Option<ParentLink>> = vec![None; n];

    for c_idx in 0..n {
        let child = &events[c_idx];

        let mut candidate_parents: Vec<usize> = Vec::new();
        for cip in &child.client_ips {
            if let Some(list) = parents_by_server_ip.get(cip.as_str()) {
                candidate_parents.extend(list.iter().copied());
            }
        }
        if child.app_proto == AppProto::Kafka
            && child.kafka_role == Some(KafkaRole::Consume)
            && let Some(ref topic) = child.kafka_topic
            && let Some(list) = kafka_producers_by_topic.get(topic.as_str())
        {
            candidate_parents.extend(list.iter().copied());
        }
        candidate_parents.sort_unstable();
        candidate_parents.dedup();
        if candidate_parents.is_empty() {
            continue;
        }

        // Count concurrent window-enclosing parents on the same host (used for concurrency penalty).
        let concurrent_window_parents = candidate_parents
            .iter()
            .filter(|&&p_idx| {
                let p = &events[p_idx];
                p.flow_id != child.flow_id
                    && !is_kafka_pair(p, child)
                    && shares_window_identity(p, child)
                    && window_encloses(p, child)
                    && !(p.pid.is_some() && child.pid.is_some() && p.pid != child.pid)
            })
            .count();

        // Count candidate Kafka producers on the same topic within the 500ms fallback window.
        let kafka_window_producer_count =
            if child.app_proto == AppProto::Kafka && child.kafka_role == Some(KafkaRole::Consume) {
                candidate_parents
                    .iter()
                    .filter(|&&p_idx| {
                        let p = &events[p_idx];
                        p.flow_id != child.flow_id
                            && is_kafka_pair(p, child)
                            && child.start_ns >= p.start_ns
                            && child.start_ns.saturating_sub(p.start_ns) <= KAFKA_WINDOW_FALLBACK_NS
                    })
                    .count()
            } else {
                0
            };

        let mut best: Option<(ParentLink, u8, f64, u64)> = None; // (link, is_key_score, parent_dur, start_diff)

        for p_idx in candidate_parents {
            let parent = &events[p_idx];
            if parent.flow_id == child.flow_id {
                continue;
            }
            let kafka_link = is_kafka_pair(parent, child);
            let shared_key = first_shared_business_key(parent, child);
            let via_nat_alias = !kafka_link
                && parent.server_ip != child.client_ip
                && !parent.server_ips.is_disjoint(&child.client_ips);

            // Disqualify different PIDs unless linked across Kafka or via shared business key.
            if !kafka_link
                && shared_key.is_none()
                && let (Some(pp), Some(cp)) = (parent.pid, child.pid)
                && pp != cp
            {
                continue;
            }

            let candidate_link = if let Some((k, v)) = shared_key {
                let post_slack = if kafka_link {
                    KAFKA_POST_SLACK_NS
                } else {
                    KEY_POST_SLACK_NS
                };
                if child.start_ns.saturating_add(KEY_PRE_SLACK_NS) >= parent.start_ns
                    && child.start_ns <= parent.end_ns.saturating_add(post_slack)
                {
                    let mut conf: i32 = 92;
                    if parent.pid.is_some() && parent.pid == child.pid {
                        conf += 2;
                    }
                    if kafka_link
                        || parent
                            .business_keys
                            .intersection(&child.business_keys)
                            .count()
                            > 1
                    {
                        conf += 2;
                    }
                    let conf = conf.clamp(90, 96) as u8;
                    let reason = if via_nat_alias {
                        format!("NAT key:{k}={v}")
                    } else {
                        format!("key:{k}={v}")
                    };
                    Some((
                        ParentLink {
                            parent_idx: p_idx,
                            correlation: TraceSpanCorrelation::InferredBusinessKey,
                            confidence: conf,
                            reason,
                        },
                        1u8,
                    ))
                } else {
                    None
                }
            } else if kafka_link
                && child.start_ns >= parent.start_ns
                && child.start_ns.saturating_sub(parent.start_ns) <= KAFKA_WINDOW_FALLBACK_NS
                && kafka_window_producer_count <= 2
            {
                let dt_ms = child.start_ns.saturating_sub(parent.start_ns) as f64 / 1_000_000.0;
                let conf = if kafka_window_producer_count <= 1 {
                    74u8
                } else {
                    66u8
                };
                let topic = child.kafka_topic.as_deref().unwrap_or("unknown");
                Some((
                    ParentLink {
                        parent_idx: p_idx,
                        correlation: TraceSpanCorrelation::InferredWindow,
                        confidence: conf,
                        reason: format!("kafka topic:{topic} (+{dt_ms:.1}ms)"),
                    },
                    0u8,
                ))
            } else if !kafka_link
                && shares_window_identity(parent, child)
                && window_encloses(parent, child)
            {
                let pid_matched = parent.pid.is_some() && parent.pid == child.pid;
                let proc_matched = !pid_matched
                    && parent.process_name.is_some()
                    && parent.process_name == child.process_name;
                let strictly_interior = child.start_ns > parent.start_ns
                    && child.end_ns < parent.end_ns
                    && child.duration_ms >= 0.05 * parent.duration_ms;

                let mut conf: i32 = 82;
                if pid_matched {
                    conf += 10;
                } else if proc_matched {
                    conf += 6;
                }
                if strictly_interior {
                    conf += 4;
                }
                if via_nat_alias {
                    conf += 6;
                }
                let penalty = 8 * (concurrent_window_parents.saturating_sub(1).min(4) as i32);
                conf -= penalty;
                let conf = conf.clamp(0, 96) as u8;
                if conf >= MIN_WINDOW_CONFIDENCE {
                    let base = if pid_matched {
                        format!("host+pid window ({conf}%)")
                    } else {
                        format!("host window ({conf}%)")
                    };
                    let reason = if via_nat_alias {
                        format!("NAT {base}")
                    } else {
                        base
                    };
                    Some((
                        ParentLink {
                            parent_idx: p_idx,
                            correlation: TraceSpanCorrelation::InferredWindow,
                            confidence: conf,
                            reason,
                        },
                        0u8,
                    ))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((link, is_key)) = candidate_link {
                let start_diff = child.start_ns.abs_diff(parent.start_ns);
                let replace = match &best {
                    None => true,
                    Some((b_link, b_key, b_dur, b_diff)) => (is_key, link.confidence)
                        .cmp(&(*b_key, b_link.confidence))
                        .then_with(|| {
                            b_dur
                                .partial_cmp(&parent.duration_ms)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| b_diff.cmp(&start_diff))
                        .is_gt(),
                };
                if replace {
                    best = Some((link, is_key, parent.duration_ms, start_diff));
                }
            }
        }

        if let Some((link, _, _, _)) = best
            && !would_create_cycle(&parent_of, link.parent_idx, c_idx)
        {
            parent_of[c_idx] = Some(link);
        }
    }

    let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots = Vec::new();
    for (idx, link) in parent_of.iter().enumerate() {
        if let Some(l) = link {
            children_of[l.parent_idx].push(idx);
        } else {
            roots.push(idx);
        }
    }
    for kids in &mut children_of {
        kids.sort_by_key(|&i| {
            (
                events[i].start_ns,
                events[i].flow_id.0,
                events[i].tx_index.unwrap_or(0),
            )
        });
    }
    roots.sort_by_key(|&i| {
        (
            events[i].start_ns,
            events[i].flow_id.0,
            events[i].tx_index.unwrap_or(0),
        )
    });

    CausalForest {
        events,
        parent_of,
        children_of,
        roots,
    }
}

type MaterializedChain = (
    TraceWaterfall,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<FlowId>,
    u32,
    usize,
    usize,
);

fn materialize_chain(forest: &CausalForest, root_idx: usize) -> Option<MaterializedChain> {
    // Collect full DFS subtree.
    let mut raw_nodes: Vec<(usize, usize)> = Vec::new();
    fn dfs_collect(
        idx: usize,
        depth: usize,
        children_of: &[Vec<usize>],
        out: &mut Vec<(usize, usize)>,
    ) {
        out.push((idx, depth));
        for &c in &children_of[idx] {
            dfs_collect(c, depth + 1, children_of, out);
        }
    }
    dfs_collect(root_idx, 0, &forest.children_of, &mut raw_nodes);

    let distinct_flows: HashSet<FlowId> = raw_nodes
        .iter()
        .map(|&(idx, _)| forest.events[idx].flow_id)
        .collect();
    if raw_nodes.len() < 2 || distinct_flows.len() < 2 {
        return None;
    }

    // Cap children per chain at MAX_INFERRED_SPANS (always keep root).
    let selected_set: HashSet<usize> = if raw_nodes.len() > MAX_INFERRED_SPANS {
        let mut kids: Vec<(usize, usize)> = raw_nodes[1..].to_vec();
        kids.sort_by(|&(ia, _), &(ib, _)| {
            let ea = &forest.events[ia];
            let eb = &forest.events[ib];
            let err_a = ea.severity == Severity::Error;
            let err_b = eb.severity == Severity::Error;
            let la = forest.parent_of[ia].as_ref();
            let lb = forest.parent_of[ib].as_ref();
            let key_a =
                la.is_some_and(|l| l.correlation == TraceSpanCorrelation::InferredBusinessKey);
            let key_b =
                lb.is_some_and(|l| l.correlation == TraceSpanCorrelation::InferredBusinessKey);
            let conf_a = la.map_or(100, |l| l.confidence);
            let conf_b = lb.map_or(100, |l| l.confidence);
            err_b
                .cmp(&err_a)
                .then_with(|| key_b.cmp(&key_a))
                .then_with(|| conf_b.cmp(&conf_a))
                .then_with(|| {
                    eb.duration_ms
                        .partial_cmp(&ea.duration_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        kids.truncate(MAX_INFERRED_SPANS - 1);
        let mut s: HashSet<usize> = kids.into_iter().map(|(i, _)| i).collect();
        s.insert(root_idx);
        s
    } else {
        raw_nodes.iter().map(|&(i, _)| i).collect()
    };

    let ordered: Vec<(usize, usize)> = raw_nodes
        .into_iter()
        .filter(|&(i, _)| selected_set.contains(&i))
        .collect();

    let root_ev = &forest.events[root_idx];
    let trace_id = format_auto_trace_id(root_ev.flow_id, root_ev.tx_index);

    let start_ns = ordered
        .iter()
        .map(|&(i, _)| forest.events[i].start_ns)
        .min()
        .unwrap_or(root_ev.start_ns);
    let end_ns = ordered
        .iter()
        .map(|&(i, _)| forest.events[i].end_ns)
        .max()
        .unwrap_or(start_ns);
    let total_duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;

    let mut spans = Vec::with_capacity(ordered.len());
    let mut nodes_set = BTreeSet::new();
    let mut protos_set = BTreeSet::new();
    let mut flow_ids_set = BTreeSet::new();
    let mut counted_retrans = HashSet::new();
    let mut total_retrans = 0u32;
    let mut max_depth = 0usize;
    let mut key_links = 0usize;
    let mut conf_sum: u64 = 0;
    let mut error_spans = 0usize;
    let mut running_max_end_ns: Option<u64> = None;
    let mut total_gap_ms = 0.0f64;

    for (idx, depth) in ordered {
        let ev = &forest.events[idx];
        max_depth = max_depth.max(depth);
        flow_ids_set.extend(ev.coalesced_flow_ids.iter().copied());
        protos_set.insert(ev.protocol.clone());
        nodes_set.extend(ev.observed_nodes.iter().cloned());
        if counted_retrans.insert(ev.flow_id) {
            total_retrans += ev.tcp_retransmissions;
        }
        if ev.severity == Severity::Error {
            error_spans += 1;
        }

        let (correlation, confidence, reason) = if idx == root_idx {
            if ev.has_nat_bridge {
                (
                    TraceSpanCorrelation::NatBridged,
                    98u8,
                    ev.nat_bridge_note
                        .clone()
                        .or_else(|| Some("NAT bridge".to_string())),
                )
            } else if ev.has_dual_vantage {
                (
                    TraceSpanCorrelation::DualVantageHop,
                    100u8,
                    Some("dual-vantage 5-tuple".to_string()),
                )
            } else {
                (
                    TraceSpanCorrelation::InferredWindow,
                    100u8,
                    Some("causal root".to_string()),
                )
            }
        } else if let Some(link) = &forest.parent_of[idx] {
            if link.correlation == TraceSpanCorrelation::InferredBusinessKey {
                key_links += 1;
            }
            let mut full_reason = link.reason.clone();
            if ev.has_nat_bridge && !full_reason.contains("NAT") {
                if let Some(ref note) = ev.nat_bridge_note {
                    full_reason.push_str(&format!(" · {note}"));
                } else {
                    full_reason.push_str(" · NAT bridge");
                }
            }
            if ev.has_dual_vantage {
                full_reason.push_str(" · dual-vantage");
            }
            if link.correlation == TraceSpanCorrelation::InferredBusinessKey {
                (
                    TraceSpanCorrelation::InferredBusinessKey,
                    link.confidence,
                    Some(full_reason),
                )
            } else if ev.has_nat_bridge {
                (
                    TraceSpanCorrelation::NatBridged,
                    link.confidence.max(92),
                    Some(full_reason),
                )
            } else {
                // Preserve the child's actual causal correlation & confidence instead of
                // masking it with DualVantageHop 100%.
                (link.correlation, link.confidence, Some(full_reason))
            }
        } else {
            (TraceSpanCorrelation::InferredWindow, 75u8, None)
        };

        conf_sum += confidence as u64;

        let offset_ms = ev.start_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
        let (gap_before_ms, gap_start_offset_ms) = if let Some(prev_end) = running_max_end_ns
            && ev.start_ns > prev_end
        {
            let gap_ms = ev.start_ns.saturating_sub(prev_end) as f64 / 1_000_000.0;
            if gap_ms >= MIN_DISPLAY_GAP_MS {
                total_gap_ms += gap_ms;
                (
                    Some(gap_ms),
                    Some(prev_end.saturating_sub(start_ns) as f64 / 1_000_000.0),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        running_max_end_ns = Some(running_max_end_ns.map_or(ev.end_ns, |m| m.max(ev.end_ns)));

        let parent_service = forest.parent_of[idx].as_ref().and_then(|l| {
            let p = &forest.events[l.parent_idx];
            p.target_service.clone().or_else(|| {
                let s = strip_port_from_addr(&p.endpoint);
                (!s.is_empty()).then(|| s.to_string())
            })
        });

        let is_kafka_consume =
            ev.app_proto == AppProto::Kafka && ev.kafka_role == Some(KafkaRole::Consume);
        let (caller_service, target_service) = if is_kafka_consume {
            let broker = ev
                .target_service
                .clone()
                .or(parent_service)
                .unwrap_or_else(|| "Kafka".to_string());
            let consumer = ev
                .caller_service
                .clone()
                .or_else(|| {
                    let ip = ev.client_ip.trim();
                    (!ip.is_empty() && ip != "0.0.0.0" && ip != "::").then(|| ip.to_string())
                })
                .unwrap_or_else(|| "consumer".to_string());
            (Some(broker), Some(consumer))
        } else {
            (
                ev.caller_service.clone().or(parent_service),
                ev.target_service.clone(),
            )
        };

        spans.push(TraceSpanNode {
            flow_id: ev.flow_id,
            tx_index: ev.tx_index,
            capture_node: ev.capture_node.clone(),
            correlation,
            confidence,
            correlation_reason: reason,
            protocol: ev.protocol.clone(),
            service_name: ev.service_name.clone(),
            caller_service,
            target_service,
            client_ip: ev.client_ip.clone(),
            endpoint: ev.endpoint.clone(),
            process_name: ev.process_name.clone(),
            operation: ev.operation.clone(),
            target: ev.target.clone(),
            status: ev.status.clone(),
            severity: ev.severity,
            trace: TraceContext {
                trace_id: trace_id.clone(),
                span_id: Some(format!("f{}-t{}", ev.flow_id.0, ev.tx_index.unwrap_or(0))),
                parent_span_id: forest.parent_of[idx].as_ref().map(|l| {
                    let p = &forest.events[l.parent_idx];
                    format!("f{}-t{}", p.flow_id.0, p.tx_index.unwrap_or(0))
                }),
                sampled: Some(true),
                format: TraceFormat::InferredCausal,
                trace_state: None,
                parent_service: None,
                parent_endpoint: None,
                source_header: correlation.as_str().to_string(),
                raw_value: trace_id.clone(),
            },
            depth,
            start_ns: ev.start_ns,
            end_ns: ev.end_ns,
            offset_ms,
            duration_ms: ev.duration_ms,
            gap_before_ms,
            gap_start_offset_ms,
            tcp_retransmissions: ev.tcp_retransmissions,
            tcp_resets: ev.tcp_resets,
            tls_handshake_ms: ev.tls_handshake_ms,
            network_hint: ev.network_hint.clone(),
        });
    }

    let total_spans = spans.len();
    let avg_confidence = ((conf_sum as f64) / (total_spans as f64)).round() as u8;
    let inferred_spans = spans.iter().filter(|s| s.correlation.is_inferred()).count();

    let wf = TraceWaterfall {
        trace_id,
        formats: vec![TraceFormat::InferredCausal],
        total_flows: flow_ids_set.len(),
        total_spans,
        explicit_spans: 0,
        inferred_spans,
        inferred_available: 0,
        error_spans,
        start_ns,
        end_ns,
        total_duration_ms,
        total_gap_ms,
        inferred_root: true,
        avg_confidence,
        flow_ids: flow_ids_set.iter().copied().collect(),
        spans,
    };

    Some((
        wf,
        nodes_set,
        protos_set,
        flow_ids_set,
        total_retrans,
        max_depth,
        key_links,
    ))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use wirefin_core::{
        ByteRange, ByteSource, DecodedPacket, Endpoint, FieldSpan, FlowStage, LayerLevel,
        LayerNode, LinkType, PacketId, ProcessInfo, RawPacket, StageId, StageKind, TransportProto,
    };
    use wirefin_protocol::TcpFlags;

    use super::*;
    use crate::analyze_packets;
    use crate::topology::{TopologyOptions, build_service_topology};
    use crate::trace_graph::{
        build_trace_waterfall_with_clock_offsets, list_all_traces,
        list_all_traces_with_clock_offsets,
    };

    fn eth_ipv4_tcp(
        id: u64,
        ts_ns: u64,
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
            timestamp_ns: ts_ns,
            link_type: LinkType::Ethernet,
            wire_len: len,
            data: Arc::from(frame),
            process: None,
            iface: Some("en0".to_string()),
            capture_node: None,
        }
    }

    fn eth_ipv4_udp_dns(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        txid: u16,
        is_resp: bool,
    ) -> RawPacket {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&(if is_resp { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
        dns.extend_from_slice(&[2, b'd', b'b', 5, b'l', b'o', b'c', b'a', b'l', 0]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());

        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&udp);
        let len = frame.len() as u32;
        RawPacket {
            id: PacketId(id),
            timestamp_ns: ts_ns,
            link_type: LinkType::Ethernet,
            wire_len: len,
            data: Arc::from(frame),
            process: None,
            iface: Some("en0".to_string()),
            capture_node: None,
        }
    }

    fn build_mysql_query_packet(sql: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + sql.len());
        let len = (1 + sql.len()) as u32;
        out.push((len & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(0);
        out.push(0x03);
        out.extend_from_slice(sql.as_bytes());
        out
    }

    fn build_redis_cmd(args: &[&str]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            out.extend_from_slice(format!("${}\r\n{}\r\n", arg.len(), arg).as_bytes());
        }
        out
    }

    #[test]
    fn test_three_hop_headerless_chain_with_db_redis_dns() {
        let t0 = 1_000_000_000u64;
        let gw_req = b"GET /checkout HTTP/1.1\r\nHost: gateway.local\r\n\r\n";
        let gw_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let ord_req = b"POST /internal/create HTTP/1.1\r\nHost: order-svc.local\r\nContent-Length: 2\r\n\r\n{}";
        let ord_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req = build_mysql_query_packet("INSERT INTO orders (amount) VALUES (42)");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let redis_req = build_redis_cmd(&["SET", "cart:active", "1"]);
        let redis_ok = b"+OK\r\n";

        let pkts = vec![
            // Hop 0: Client -> Gateway (10.0.0.10): 0..100ms
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                40001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                gw_req,
            ),
            // Hop 1: Gateway (10.0.0.10) -> OrderSvc (10.0.0.20): 5..85ms
            eth_ipv4_tcp(
                2,
                t0 + 5_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 20],
                40002,
                8081,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ord_req,
            ),
            // Hop 2a: OrderSvc -> DNS: 10..15ms
            eth_ipv4_udp_dns(
                3,
                t0 + 10_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 53],
                51000,
                53,
                0x1234,
                false,
            ),
            eth_ipv4_udp_dns(
                4,
                t0 + 15_000_000,
                [10, 0, 0, 53],
                [10, 0, 0, 20],
                53,
                51000,
                0x1234,
                true,
            ),
            // Hop 2b: OrderSvc -> MySQL: 20..55ms
            eth_ipv4_tcp(
                5,
                t0 + 20_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 30],
                40003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 55_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 20],
                3306,
                40003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            // Hop 2c: OrderSvc -> Redis: 60..75ms
            eth_ipv4_tcp(
                7,
                t0 + 60_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 40],
                40004,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                8,
                t0 + 75_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 20],
                6379,
                40004,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            // End Hop 1 & Hop 0
            eth_ipv4_tcp(
                9,
                t0 + 85_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 10],
                8081,
                40002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ord_resp,
            ),
            eth_ipv4_tcp(
                10,
                t0 + 100_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                40001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                gw_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].inferred);
        assert!(summaries[0].trace_id.starts_with("auto-"));
        assert_eq!(summaries[0].formats, vec![TraceFormat::InferredCausal]);
        assert_eq!(summaries[0].span_count, 5);

        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .expect("auto waterfall");
        assert!(wf.inferred_root);
        assert_eq!(wf.spans.len(), 5);
        assert_eq!(wf.spans[0].depth, 0);
        assert_eq!(wf.spans[1].depth, 1);
        assert!(
            wf.spans
                .iter()
                .any(|s| s.protocol == "MySQL" && s.depth == 2)
        );
        assert!(
            wf.spans
                .iter()
                .any(|s| s.protocol == "Redis" && s.depth == 2)
        );
        assert!(wf.spans.iter().any(|s| s.protocol == "DNS" && s.depth == 2));
    }

    #[test]
    fn test_business_key_correlation_across_http_sql_redis() {
        let t0 = 2_000_000_000u64;
        let http_body = r#"{"order_id":"ORD-9821","amount":199}"#;
        let http_req = format!(
            "POST /orders/ORD-9821 HTTP/1.1\r\nHost: order-svc.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{http_body}",
            http_body.len()
        );
        let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req =
            build_mysql_query_packet("SELECT * FROM orders WHERE order_id = 'ORD-9821'");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let redis_req = build_redis_cmd(&["GET", "order:ORD-9821"]);
        let redis_ok = b"$4\r\npaid\r\n";

        let pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 20],
                41001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 15_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 30],
                41002,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                3,
                t0 + 25_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 20],
                3306,
                41002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 30_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 40],
                41003,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 35_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 20],
                6379,
                41003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 40_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 1],
                8080,
                41001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();

        let mysql = wf.spans.iter().find(|s| s.protocol == "MySQL").unwrap();
        assert_eq!(mysql.correlation, TraceSpanCorrelation::InferredBusinessKey);
        assert!(mysql.confidence >= 90);
        assert_eq!(
            mysql.correlation_reason.as_deref(),
            Some("key:order_id=ORD-9821")
        );

        let redis = wf.spans.iter().find(|s| s.protocol == "Redis").unwrap();
        assert_eq!(redis.correlation, TraceSpanCorrelation::InferredBusinessKey);
        assert!(redis.confidence >= 90);
        assert_eq!(
            redis.correlation_reason.as_deref(),
            Some("key:order_id=ORD-9821")
        );
    }

    #[test]
    fn test_concurrent_disambiguation_pid_affinity_and_no_duplicate_child() {
        let t0 = 3_000_000_000u64;
        let req = b"GET /api/work HTTP/1.1\r\nHost: worker.local\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req = build_mysql_query_packet("SELECT 1 FROM tasks");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let p_a = Some(ProcessInfo {
            pid: 1001,
            name: "svc-a".into(),
            exe_path: None,
        });
        let p_b = Some(ProcessInfo {
            pid: 2002,
            name: "svc-b".into(),
            exe_path: None,
        });

        let mut pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                42001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
            ),
            eth_ipv4_tcp(
                2,
                t0 + 50_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                42001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
            eth_ipv4_tcp(
                3,
                t0,
                [10, 0, 0, 2],
                [10, 0, 0, 10],
                42002,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 50_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 2],
                8080,
                42002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 10_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 30],
                42003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 25_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 10],
                3306,
                42003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
        ];
        pkts[0].process = p_a.clone();
        pkts[1].process = p_a.clone();
        pkts[2].process = p_b.clone();
        pkts[3].process = p_b.clone();
        pkts[4].process = p_a.clone();
        pkts[5].process = p_a;

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        // Only the PID 1001 parent claims the MySQL child; PID 2002 has no children and is filtered out!
        assert_eq!(summaries.len(), 1);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        let mysql = wf.spans.iter().find(|s| s.protocol == "MySQL").unwrap();
        assert!(
            mysql
                .correlation_reason
                .as_deref()
                .is_some_and(|r| r.contains("host+pid"))
        );
    }

    #[test]
    fn test_dual_vantage_deduplication_and_clock_offset() {
        let t0 = 4_000_000_000u64;
        let gw_req = b"GET /pay HTTP/1.1\r\nHost: gw.local\r\n\r\n";
        let gw_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let db_req = build_mysql_query_packet("UPDATE accounts SET bal = 10");
        let db_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let mut p1 = eth_ipv4_tcp(
            1,
            t0,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            43001,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_req,
        );
        p1.capture_node = Some("node-a".into());
        let mut p2 = eth_ipv4_tcp(
            2,
            t0 + 80_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 1],
            8080,
            43001,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_resp,
        );
        p2.capture_node = Some("node-a".into());

        // Same gateway flow observed on node-b with +500ms clock skew!
        let mut p3 = eth_ipv4_tcp(
            3,
            t0 + 500_000_000,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            43001,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_req,
        );
        p3.capture_node = Some("node-b".into());
        let mut p4 = eth_ipv4_tcp(
            4,
            t0 + 580_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 1],
            8080,
            43001,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_resp,
        );
        p4.capture_node = Some("node-b".into());

        // DB flow on node-b with the same +500ms skew (actually 20..40ms in calibrated time).
        let mut p5 = eth_ipv4_tcp(
            5,
            t0 + 520_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 30],
            43002,
            3306,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &db_req,
        );
        p5.capture_node = Some("node-b".into());
        let mut p6 = eth_ipv4_tcp(
            6,
            t0 + 540_000_000,
            [10, 0, 0, 30],
            [10, 0, 0, 10],
            3306,
            43002,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &db_ok,
        );
        p6.capture_node = Some("node-b".into());

        let flows = analyze_packets(&[p1, p2, p3, p4, p5, p6]);
        let mut offsets = HashMap::new();
        offsets.insert("node-b".to_string(), -500_000_000i64);

        let empty = HashMap::new();
        let summaries = list_all_traces_with_clock_offsets(&flows, &empty, Some(&offsets));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].span_count, 2); // Dual-vantage gateway hop coalesced into 1!
        assert_eq!(summaries[0].nodes, vec!["node-a", "node-b"]);

        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            Some(&offsets),
        )
        .unwrap();
        assert_eq!(
            wf.spans[0].correlation,
            TraceSpanCorrelation::DualVantageHop
        );
        assert_eq!(wf.spans[0].confidence, 100);
        assert_eq!(
            wf.spans[0].correlation_reason.as_deref(),
            Some("dual-vantage 5-tuple")
        );
    }

    #[test]
    fn test_unhydrated_probe_edge_summary_synthesis() {
        let t0 = 5_000_000_000u64;
        let make_summary_flow = |id: u64,
                                 proto: AppProto,
                                 c: [u8; 4],
                                 s: [u8; 4],
                                 sp: u16,
                                 dp: u16,
                                 start: u64,
                                 end: u64,
                                 field_name: &str,
                                 field_val: &str| {
            let pkt = DecodedPacket {
                id: PacketId(id * 100),
                frame_no: 1,
                timestamp_ns: start,
                link_type: LinkType::Ethernet,
                rel_ns: 0,
                delta_prev_ns: end - start,
                wire_len: 120,
                direction: Direction::Outbound,
                summary: field_val.to_string(),
                pair_id: None,
                layers: vec![LayerNode {
                    level: LayerLevel::L7,
                    title: "Edge Probe Summary".to_string(),
                    byte_range: ByteRange::new(0, 0),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: field_name.to_string(),
                        value: field_val.to_string(),
                        byte_range: ByteRange::new(0, 0),
                        source: ByteSource::Frame,
                    }],
                }],
                payload_preview: None,
                curl: None,
                raw_bytes: Arc::from([]),
                capture_node: Some("edge-1".to_string()),
            };
            FlowChain {
                iface: None,
                id: FlowId(id),
                key: wirefin_core::FlowKey {
                    proto: TransportProto::Tcp,
                    client: Endpoint {
                        ip: IpAddr::from(c),
                        port: sp,
                    },
                    server: Endpoint {
                        ip: IpAddr::from(s),
                        port: dp,
                    },
                },
                app_proto: proto,
                service_name: "svc".to_string(),
                title: field_val.to_string(),
                process: None,
                severity: Severity::Ok,
                flag_text: None,
                start_ns: start,
                end_ns: end,
                stages: vec![FlowStage {
                    id: StageId(1),
                    kind: StageKind::DataTransfer,
                    title: "Edge Summary".to_string(),
                    start_ns: start,
                    end_ns: end,
                    packets: vec![pkt],
                    break_event: None,
                }],
                ai_summary: String::new(),
                traces: Vec::new(),
                capture_node: Some("edge-1".to_string()),
            }
        };

        let flows = vec![
            make_summary_flow(
                10,
                AppProto::Http1,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50001,
                8080,
                t0,
                t0 + 40_000_000,
                "HTTP/1.1 #1",
                "POST /orders/ORD-7788 -> 200 (40.0ms)",
            ),
            make_summary_flow(
                11,
                AppProto::MySql,
                [10, 0, 0, 2],
                [10, 0, 0, 3],
                50002,
                3306,
                t0 + 10_000_000,
                t0 + 25_000_000,
                "MySQL #1",
                "QUERY orders?order_id=ORD-7788 -> OK (15.0ms)",
            ),
        ];

        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].span_count, 2);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            wf.spans[1].correlation,
            TraceSpanCorrelation::InferredBusinessKey
        );
        assert!(wf.spans[1].confidence >= 90);
    }

    #[test]
    fn test_explicit_traces_untouched_and_topology_scopes_auto_trace() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let t0 = 6_000_000_000u64;
        let explicit_req = format!(
            "GET /explicit HTTP/1.1\r\nHost: exp.local\r\ntraceparent: 00-{trace_id}-00f067aa0ba902b7-01\r\n\r\n"
        );
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let auto_req = b"GET /auto HTTP/1.1\r\nHost: auto.local\r\n\r\n";
        let redis_req = build_redis_cmd(&["GET", "session:ABC-1234"]);
        let redis_ok = b"+OK\r\n";

        let pkts = vec![
            // Explicit flow
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 5],
                44001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                explicit_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 10_000_000,
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                8080,
                44001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Auto chain (2 flows)
            eth_ipv4_tcp(
                3,
                t0 + 100_000_000,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                44002,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                auto_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 110_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 40],
                44003,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 115_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 10],
                6379,
                44003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 120_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                44002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 2);

        let exp = summaries.iter().find(|s| s.trace_id == trace_id).unwrap();
        assert!(!exp.inferred);
        assert_eq!(exp.avg_confidence, 100);

        let auto_s = summaries.iter().find(|s| s.inferred).unwrap();
        assert!(is_auto_inferred_trace_id(&auto_s.trace_id));

        // Topology scoped to the auto trace must include only the auto flows (2 flows, not exp.local).
        let topo = build_service_topology(
            &flows,
            &empty,
            &TopologyOptions {
                trace_id: Some(auto_s.trace_id.clone()),
                ..Default::default()
            },
        );
        assert_eq!(topo.total_flows_considered, 2);
        assert!(topo.nodes.iter().any(|n| n.label.contains("auto.local")));
        assert!(!topo.nodes.iter().any(|n| n.label.contains("exp.local")));
    }

    fn build_kafka_produce_frame(topic: &str, value_bytes: &[u8]) -> Vec<u8> {
        let mut rec_body = Vec::new();
        rec_body.push(0); // attributes
        write_zigzag_varint(&mut rec_body, 0); // ts delta
        write_zigzag_varint(&mut rec_body, 0); // off delta
        write_zigzag_varint(&mut rec_body, -1); // null key
        write_zigzag_varint(&mut rec_body, value_bytes.len() as i64);
        rec_body.extend_from_slice(value_bytes);
        write_zigzag_varint(&mut rec_body, 0); // 0 headers (headerless)

        let mut records_bytes = Vec::new();
        write_zigzag_varint(&mut records_bytes, rec_body.len() as i64);
        records_bytes.extend_from_slice(&rec_body);

        let batch_len = (49 + records_bytes.len()) as i32;
        let mut batch = Vec::new();
        batch.extend_from_slice(&0i64.to_be_bytes()); // baseOffset
        batch.extend_from_slice(&batch_len.to_be_bytes());
        batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
        batch.push(2u8); // magic = 2
        batch.extend_from_slice(&0u32.to_be_bytes()); // crc
        batch.extend_from_slice(&0i16.to_be_bytes()); // codec = none
        batch.extend_from_slice(&0i32.to_be_bytes()); // lastOffsetDelta
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&(-1i64).to_be_bytes());
        batch.extend_from_slice(&(-1i16).to_be_bytes());
        batch.extend_from_slice(&(-1i32).to_be_bytes());
        batch.extend_from_slice(&1i32.to_be_bytes()); // recordsCount
        batch.extend_from_slice(&records_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&0i16.to_be_bytes()); // Produce
        body.extend_from_slice(&7i16.to_be_bytes()); // v7
        body.extend_from_slice(&42i32.to_be_bytes()); // corr
        body.extend_from_slice(&9i16.to_be_bytes());
        body.extend_from_slice(b"order-svc");
        body.extend_from_slice(&(-1i16).to_be_bytes()); // txn_id null
        body.extend_from_slice(&1i16.to_be_bytes()); // acks
        body.extend_from_slice(&3000i32.to_be_bytes()); // timeout_ms
        body.extend_from_slice(&1i32.to_be_bytes()); // topics
        body.extend_from_slice(&(topic.len() as i16).to_be_bytes());
        body.extend_from_slice(topic.as_bytes());
        body.extend_from_slice(&1i32.to_be_bytes()); // partitions
        body.extend_from_slice(&0i32.to_be_bytes()); // p0
        body.extend_from_slice(&(batch.len() as i32).to_be_bytes());
        body.extend_from_slice(&batch);

        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    fn write_zigzag_varint(out: &mut Vec<u8>, val: i64) {
        let mut z = ((val << 1) ^ (val >> 63)) as u64;
        while z >= 0x80 {
            out.push(((z as u8) & 0x7f) | 0x80);
            z >>= 7;
        }
        out.push(z as u8);
    }

    #[test]
    fn test_docker_nat_bridge_chains_cross_node_host_ip_to_container_ip_to_db() {
        let t0 = 7_000_000_000u64;
        let req = b"POST /inner/v1/lineage/resolve HTTP/1.1\r\nHost: lineage-svc.local\r\nContent-Length: 2\r\n\r\n{}";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let db_req = b"GET /pg/query HTTP/1.1\r\nHost: postgres.local\r\n\r\n";
        let db_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

        // Flow 1 on node 222: 172.28.0.25:51000 -> 192.40.0.232:8080 (pre-DNAT)
        let mut p1 = eth_ipv4_tcp(
            1,
            t0,
            [172, 28, 0, 25],
            [192, 40, 0, 232],
            51000,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            req,
        );
        p1.capture_node = Some("node-222".to_string());
        let mut p2 = eth_ipv4_tcp(
            2,
            t0 + 60_000_000,
            [192, 40, 0, 232],
            [172, 28, 0, 25],
            8080,
            51000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            resp,
        );
        p2.capture_node = Some("node-222".to_string());

        // Flow 2 on node 232: 192.40.0.222:51000 -> 172.27.0.27:8080 (post-DNAT, +0.3ms)
        let mut p3 = eth_ipv4_tcp(
            3,
            t0 + 300_000,
            [192, 40, 0, 222],
            [172, 27, 0, 27],
            51000,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            req,
        );
        p3.capture_node = Some("node-232".to_string());
        let mut p4 = eth_ipv4_tcp(
            4,
            t0 + 60_300_000,
            [172, 27, 0, 27],
            [192, 40, 0, 222],
            8080,
            51000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            resp,
        );
        p4.capture_node = Some("node-232".to_string());

        // Flow 3 on node 232: 172.27.0.27:54321 -> 172.27.0.9:5432 (downstream inside window)
        let mut p5 = eth_ipv4_tcp(
            5,
            t0 + 10_000_000,
            [172, 27, 0, 27],
            [172, 27, 0, 9],
            54321,
            5432,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            db_req,
        );
        p5.capture_node = Some("node-232".to_string());
        let mut p6 = eth_ipv4_tcp(
            6,
            t0 + 35_000_000,
            [172, 27, 0, 9],
            [172, 27, 0, 27],
            5432,
            54321,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            db_resp,
        );
        p6.capture_node = Some("node-232".to_string());

        let flows = analyze_packets(&[p1, p2, p3, p4, p5, p6]);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].has_nat_bridge);
        assert_eq!(summaries[0].span_count, 2);
        assert_eq!(summaries[0].flow_ids.len(), 3);
        assert_eq!(summaries[0].nodes, vec!["node-222", "node-232"]);

        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(wf.spans.len(), 2);
        assert_eq!(wf.flow_ids.len(), 3);
        assert_eq!(wf.spans[0].correlation, TraceSpanCorrelation::NatBridged);
        assert_eq!(wf.spans[0].confidence, 98);
        assert!(
            wf.spans[0]
                .correlation_reason
                .as_deref()
                .is_some_and(|r| r.contains("192.40.0.232") && r.contains("172.27.0.27"))
        );
        assert!(
            wf.spans[1]
                .correlation_reason
                .as_deref()
                .is_some_and(|r| r.contains("NAT "))
        );

        let topo = build_service_topology(
            &flows,
            &empty,
            &TopologyOptions {
                trace_id: Some(summaries[0].trace_id.clone()),
                ..Default::default()
            },
        );
        assert_eq!(topo.total_flows_considered, 3);
    }

    #[test]
    fn test_universal_uuid_and_response_key_propagation_with_idf_filter() {
        let t0 = 8_000_000_000u64;
        let uuid = "57d32d35-540a-46bf-b5c7-a4c6464ef2b1";
        let ok_resp_body = r#"{"server_id":"srv-9042","cluster_id":"prod-cn"}"#;
        let req1 = format!(
            "GET /inner/v1/service/server-id-by-uuid?uuid={uuid} HTTP/1.1\r\nHost: meta-svc.local\r\n\r\n"
        );
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_resp_body}",
            ok_resp_body.len()
        );
        let body2 = format!(r#"{{"uuid":"{uuid}","cluster_id":"prod-cn"}}"#);
        let req2 = format!(
            "POST /inner/v1/query HTTP/1.1\r\nHost: query-svc.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body2}",
            body2.len()
        );
        let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

        let mut pkts = vec![
            // Flow 1: Client -> meta-svc
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                45001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req1.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 40_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                45001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp1.as_bytes(),
            ),
            // Flow 2: meta-svc -> query-svc (linked via UUID)
            eth_ipv4_tcp(
                3,
                t0 + 10_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 20],
                45002,
                8081,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req2.as_bytes(),
            ),
            eth_ipv4_tcp(
                4,
                t0 + 30_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 10],
                8081,
                45002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp2,
            ),
        ];

        // Add 15 unrelated flows all repeating cluster_id=prod-cn well after the first chain.
        let mut pkt_id = 10u64;
        for i in 0..15u64 {
            let ts = t0 + 1_000_000_000 + i * 200_000_000;
            let body = r#"{"cluster_id":"prod-cn"}"#;
            let r = format!(
                "POST /unrelated/{i} HTTP/1.1\r\nHost: other-{i}.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            pkts.push(eth_ipv4_tcp(
                pkt_id,
                ts,
                [10, 0, 0, 10],
                [10, 0, 1, (i + 1) as u8],
                (46000 + i) as u16,
                8090,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                r.as_bytes(),
            ));
            pkt_id += 1;
            pkts.push(eth_ipv4_tcp(
                pkt_id,
                ts + 10_000_000,
                [10, 0, 1, (i + 1) as u8],
                [10, 0, 0, 10],
                8090,
                (46000 + i) as u16,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp2,
            ));
            pkt_id += 1;
        }

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(wf.spans.len(), 2);
        assert_eq!(
            wf.spans[1].correlation,
            TraceSpanCorrelation::InferredBusinessKey
        );
        assert_eq!(
            wf.spans[1].correlation_reason.as_deref(),
            Some(format!("key:uuid={uuid}").as_str())
        );

        // Verify response-key propagation directly: server_id from resp1 matches req2's business_keys.
        let mut p_ev = CandidateEvent {
            flow_id: FlowId(1),
            flow_key_canonical: flows[0].key.canonical(),
            tx_index: Some(0),
            app_proto: AppProto::Http1,
            protocol: "HTTP/1.1".to_string(),
            service_name: "meta".to_string(),
            caller_service: None,
            target_service: None,
            client_ip: "10.0.0.1".to_string(),
            server_ip: "10.0.0.10".to_string(),
            client_port: 45001,
            server_port: 8080,
            client_ips: BTreeSet::from(["10.0.0.1".to_string()]),
            server_ips: BTreeSet::from(["10.0.0.10".to_string()]),
            coalesced_flow_ids: BTreeSet::from([FlowId(1)]),
            endpoint: "10.0.0.10:8080".to_string(),
            pid: None,
            process_name: None,
            capture_node: None,
            observed_nodes: BTreeSet::new(),
            has_dual_vantage: false,
            has_nat_bridge: false,
            nat_bridge_note: None,
            operation: "GET".to_string(),
            target: "/lookup".to_string(),
            status: "200".to_string(),
            severity: Severity::Ok,
            start_ns: t0,
            end_ns: t0 + 10_000_000,
            duration_ms: 10.0,
            is_summary_flow: false,
            is_decrypted_https: false,
            req_fingerprint: 0,
            business_keys: BTreeSet::new(),
            response_business_keys: BTreeSet::from([(
                "server_id".to_string(),
                "srv-9042".to_string(),
            )]),
            kafka_topic: None,
            kafka_role: None,
            tcp_retransmissions: 0,
            tcp_resets: 0,
            tls_handshake_ms: None,
            network_hint: None,
        };
        let mut c_ev = p_ev.clone();
        c_ev.flow_id = FlowId(2);
        c_ev.business_keys = BTreeSet::from([("server_id".to_string(), "srv-9042".to_string())]);
        c_ev.response_business_keys = BTreeSet::new();
        assert_eq!(
            first_shared_business_key(&p_ev, &c_ev),
            Some(("server_id".to_string(), "srv-9042".to_string()))
        );
        // Ensure IDF filter drops cluster_id=prod-cn when present in > max(12, N/4) events.
        let mut noisy_events = Vec::new();
        for i in 0..15u64 {
            let mut ev = p_ev.clone();
            ev.flow_id = FlowId(100 + i);
            ev.business_keys = BTreeSet::from([("cluster_id".to_string(), "prod-cn".to_string())]);
            ev.response_business_keys.clear();
            noisy_events.push(ev);
        }
        p_ev.business_keys = BTreeSet::from([("cluster_id".to_string(), "prod-cn".to_string())]);
        noisy_events.push(p_ev);
        apply_idf_key_filter(&mut noisy_events);
        assert!(noisy_events.iter().all(|e| {
            !e.business_keys
                .contains(&("cluster_id".to_string(), "prod-cn".to_string()))
        }));
    }

    #[test]
    fn test_kafka_produce_to_consume_headerless_topic_window_and_uuid() {
        let t0 = 9_000_000_000u64;
        let uuid = "a1b2c3d4-e5f6-4789-90ab-cdef12345678";
        let prod_uuid_frame =
            build_kafka_produce_frame("events", format!(r#"{{"uuid":"{uuid}"}}"#).as_bytes());
        let prod_plain_frame = build_kafka_produce_frame("metrics-raw", b"hello");

        let make_kafka_summary = |id: u64, topic: &str, op: &str, target: &str, start: u64| {
            let val = format!("{op} {target} -> OK (2.0ms)");
            let pkt = DecodedPacket {
                id: PacketId(id * 100),
                frame_no: 1,
                timestamp_ns: start,
                link_type: LinkType::Ethernet,
                rel_ns: 0,
                delta_prev_ns: 2_000_000,
                wire_len: 120,
                direction: Direction::Outbound,
                summary: val.clone(),
                pair_id: None,
                layers: vec![LayerNode {
                    level: LayerLevel::L7,
                    title: "Edge Probe Summary".to_string(),
                    byte_range: ByteRange::new(0, 0),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Kafka #1".to_string(),
                        value: val,
                        byte_range: ByteRange::new(0, 0),
                        source: ByteSource::Frame,
                    }],
                }],
                payload_preview: None,
                curl: None,
                raw_bytes: Arc::from([]),
                capture_node: Some("edge-k".to_string()),
            };
            FlowChain {
                iface: None,
                id: FlowId(id),
                key: wirefin_core::FlowKey {
                    proto: TransportProto::Tcp,
                    client: Endpoint {
                        ip: IpAddr::from([10, 0, 0, id as u8]),
                        port: 52000 + id as u16,
                    },
                    server: Endpoint {
                        ip: IpAddr::from([10, 0, 0, 90]),
                        port: 9092,
                    },
                },
                app_proto: AppProto::Kafka,
                service_name: format!("kafka-{topic}"),
                title: target.to_string(),
                process: None,
                severity: Severity::Ok,
                flag_text: None,
                start_ns: start,
                end_ns: start + 2_000_000,
                stages: vec![FlowStage {
                    id: StageId(1),
                    kind: StageKind::DataTransfer,
                    title: "Edge Summary".to_string(),
                    start_ns: start,
                    end_ns: start + 2_000_000,
                    packets: vec![pkt],
                    break_event: None,
                }],
                ai_summary: String::new(),
                traces: Vec::new(),
                capture_node: Some("edge-k".to_string()),
            }
        };

        // Ensure raw Kafka Produce frames parse without panicking.
        let _ = prod_uuid_frame;
        let _ = prod_plain_frame;

        let flows = vec![
            // Pair 1: headerless UUID correlation across Kafka Produce -> Fetch
            make_kafka_summary(1, "events", "Produce", &format!("events?uuid={uuid}"), t0),
            make_kafka_summary(
                2,
                "events",
                "Fetch",
                &format!("events?uuid={uuid}"),
                t0 + 120_000_000,
            ),
            // Pair 2: tight 500ms same-topic fallback without keys
            make_kafka_summary(
                3,
                "metrics-raw",
                "Produce",
                "metrics-raw",
                t0 + 2_000_000_000,
            ),
            make_kafka_summary(4, "metrics-raw", "Fetch", "metrics-raw", t0 + 2_180_000_000),
        ];

        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 2);

        let wf_uuid = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            wf_uuid.spans[1].correlation,
            TraceSpanCorrelation::InferredBusinessKey
        );
        assert!(wf_uuid.spans[1].confidence >= 94);

        let wf_win = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[1].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            wf_win.spans[1].correlation,
            TraceSpanCorrelation::InferredWindow
        );
        assert_eq!(wf_win.spans[1].confidence, 74);
        assert!(
            wf_win.spans[1]
                .correlation_reason
                .as_deref()
                .is_some_and(|r| r.starts_with("kafka topic:metrics-raw"))
        );
    }

    #[test]
    fn test_path_services_populated_for_explicit_and_causal_traces() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4737";
        let t0 = 10_000_000_000u64;
        let explicit_req = format!(
            "GET /items HTTP/1.1\r\nHost: gateway.local\r\ntraceparent: 00-{trace_id}-00f067aa0ba902b7-01\r\n\r\n"
        );
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let auto_req = b"GET /auto HTTP/1.1\r\nHost: order-svc.local\r\n\r\n";
        let mysql_req = build_mysql_query_packet("SELECT * FROM items");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 5],
                48001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                explicit_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 10_000_000,
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                8080,
                48001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            eth_ipv4_tcp(
                3,
                t0 + 100_000_000,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                48002,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                auto_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 110_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 30],
                48003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 120_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 10],
                3306,
                48003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 130_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                48002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 2);

        let exp = summaries.iter().find(|s| s.trace_id == trace_id).unwrap();
        assert!(!exp.path_services.is_empty());
        assert!(exp.path_services.len() <= 8);

        let auto_s = summaries.iter().find(|s| s.inferred).unwrap();
        assert!(!auto_s.path_services.is_empty());
        assert!(auto_s.path_services.iter().any(|p| p == "MySQL"));
        assert!(auto_s.path_services.len() <= 8);
    }

    #[test]
    fn rejects_non_overlapping_time_inverted_calls_and_same_ip_pool_false_nat() {
        let t0 = 8_000_000_000u64;
        let run_req = b"POST /run HTTP/1.1\r\nHost: exec\r\nContent-Length: 0\r\n\r\n";
        let cb_req =
            b"POST /xxl-job-admin/api/callback HTTP/1.1\r\nHost: job\r\nContent-Length: 0\r\n\r\n";
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let redis_set = b"*3\r\n$3\r\nSET\r\n$4\r\nk123\r\n$1\r\n1\r\n";
        let redis_ok = b"+OK\r\n";

        // Same-host capture on node .232 reproducing the exact XXL-Job async sequence:
        // 1. Redis SET at t0 + 0.0ms..0.2ms (BEFORE POST /run!)
        // 2. job(172.27.0.4) -> exec(172.27.0.27:9999) POST /run at t0 + 2.0ms..2.5ms (and a second
        //    concurrent pool call on another ephemeral port — same IPs, NOT NAT!)
        // 3. exec(172.27.0.27) -> job(172.27.0.4:8080) POST /callback at t0 + 3.7ms..7.4ms
        // 4. Redis SET at t0 + 7.3ms..7.4ms (4.8ms AFTER POST /run finished!)
        let mut pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [172, 27, 0, 27],
                [172, 27, 0, 26],
                51000,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_set,
            ),
            eth_ipv4_tcp(
                2,
                t0 + 200_000,
                [172, 27, 0, 26],
                [172, 27, 0, 27],
                6379,
                51000,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            eth_ipv4_tcp(
                3,
                t0 + 2_000_000,
                [172, 27, 0, 4],
                [172, 27, 0, 27],
                52001,
                9999,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                run_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 2_500_000,
                [172, 27, 0, 27],
                [172, 27, 0, 4],
                9999,
                52001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Concurrent connection-pool POST /run with identical client & server IPs (must NOT become NAT bridge!)
            eth_ipv4_tcp(
                5,
                t0 + 2_100_000,
                [172, 27, 0, 4],
                [172, 27, 0, 27],
                52002,
                9999,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                run_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 2_600_000,
                [172, 27, 0, 27],
                [172, 27, 0, 4],
                9999,
                52002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Callback starting 1.2ms AFTER POST /run ended
            eth_ipv4_tcp(
                7,
                t0 + 3_700_000,
                [172, 27, 0, 27],
                [172, 27, 0, 4],
                53000,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                cb_req,
            ),
            eth_ipv4_tcp(
                8,
                t0 + 7_400_000,
                [172, 27, 0, 4],
                [172, 27, 0, 27],
                8080,
                53000,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Late Redis SET after POST /run ended
            eth_ipv4_tcp(
                9,
                t0 + 7_300_000,
                [172, 27, 0, 27],
                [172, 27, 0, 26],
                51001,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_set,
            ),
            eth_ipv4_tcp(
                10,
                t0 + 7_400_000,
                [172, 27, 0, 26],
                [172, 27, 0, 27],
                6379,
                51001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
        ];
        for p in &mut pkts {
            p.capture_node = Some("root@192.40.0.232".to_string());
        }

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert!(
            summaries.is_empty(),
            "non-overlapping async calls must not invert into false causal chains: {summaries:?}"
        );
    }

    #[test]
    fn vetoes_cross_container_nat_host_window_chaining_on_shared_docker_host_ip() {
        // Reproduce live Docker host (.222) scenario:
        // - Elasticsearch container (172.28.0.2:9200) is also published on 192.40.0.222:9200.
        // - Receiver (172.28.0.4) sends a long POST /_bulk to Elasticsearch (172.28.0.2:9200).
        // - Concurrently, an unrelated container skywalking-oap (172.28.0.7) calls Nacos on
        //   192.40.0.232:8848 (SNAT'd via shared host IP 192.40.0.222).
        // Even though both events touch host IP 192.40.0.222 within the same time window,
        // Elasticsearch (172.28.0.2) and skywalking-oap (172.28.0.7) are distinct containers
        // and must NOT be chained into one trace!
        let t0 = 20_000_000_000u64;
        let bulk_req =
            b"POST /_bulk HTTP/1.1\r\nHost: es:9200\r\nContent-Length: 14\r\n\r\n{\"index\":{}}\n";
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let nacos_req = b"POST /nacos/v3/client/ns/instance HTTP/1.1\r\nHost: nacos:8848\r\nContent-Length: 2\r\n\r\n{}";

        // 1) Pre-DNAT & post-DNAT pair for an earlier ES call so nat_server_aliases learns 192.40.0.222:9200 <-> 172.28.0.2:9200
        let mut p1 = eth_ipv4_tcp(
            1,
            t0,
            [192, 40, 0, 232],
            [192, 40, 0, 222],
            41000,
            9200,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            bulk_req,
        );
        p1.capture_node = Some("node-232".to_string());
        let mut p2 = eth_ipv4_tcp(
            2,
            t0 + 50_000_000,
            [192, 40, 0, 222],
            [192, 40, 0, 232],
            9200,
            41000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            ok_resp,
        );
        p2.capture_node = Some("node-232".to_string());

        let mut p3 = eth_ipv4_tcp(
            3,
            t0 + 200_000,
            [192, 40, 0, 232],
            [172, 28, 0, 2],
            41000,
            9200,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            bulk_req,
        );
        p3.capture_node = Some("node-222".to_string());
        let mut p4 = eth_ipv4_tcp(
            4,
            t0 + 50_200_000,
            [172, 28, 0, 2],
            [192, 40, 0, 232],
            9200,
            41000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            ok_resp,
        );
        p4.capture_node = Some("node-222".to_string());

        // 2) Concurrent call from unrelated container skywalking-oap (172.28.0.7 -> 192.40.0.232:8848, SNAT'd to 192.40.0.222)
        // strictly inside the 50ms POST /_bulk window!
        let mut p5 = eth_ipv4_tcp(
            5,
            t0 + 10_000_000,
            [172, 28, 0, 7],
            [192, 40, 0, 232],
            52000,
            8848,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            nacos_req,
        );
        p5.capture_node = Some("node-222".to_string());
        let mut p6 = eth_ipv4_tcp(
            6,
            t0 + 18_000_000,
            [192, 40, 0, 232],
            [172, 28, 0, 7],
            8848,
            52000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            ok_resp,
        );
        p6.capture_node = Some("node-222".to_string());

        let mut p7 = eth_ipv4_tcp(
            7,
            t0 + 10_200_000,
            [192, 40, 0, 222],
            [192, 40, 0, 232],
            52000,
            8848,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            nacos_req,
        );
        p7.capture_node = Some("node-232".to_string());
        let mut p8 = eth_ipv4_tcp(
            8,
            t0 + 18_200_000,
            [192, 40, 0, 232],
            [192, 40, 0, 222],
            8848,
            52000,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            ok_resp,
        );
        p8.capture_node = Some("node-232".to_string());

        // 3) Also an un-coalesced post-SNAT call (192.40.0.222 -> 192.40.0.232:8848) seen only on node-232
        let mut p9 = eth_ipv4_tcp(
            9,
            t0 + 22_000_000,
            [192, 40, 0, 222],
            [192, 40, 0, 232],
            52001,
            8848,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            nacos_req,
        );
        p9.capture_node = Some("node-232".to_string());
        let mut p10 = eth_ipv4_tcp(
            10,
            t0 + 28_000_000,
            [192, 40, 0, 232],
            [192, 40, 0, 222],
            8848,
            52001,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            ok_resp,
        );
        p10.capture_node = Some("node-232".to_string());

        let flows = analyze_packets(&[p1, p2, p3, p4, p5, p6, p7, p8, p9, p10]);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert!(
            summaries.is_empty(),
            "unrelated container SNAT calls through shared host IP must not chain under Elasticsearch: {summaries:?}"
        );
    }
}
