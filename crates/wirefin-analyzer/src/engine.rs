//! Flow aggregation, stage slicing, request/response pairing, and break-event diagnostics.

use std::collections::{HashMap, HashSet, VecDeque};

use wirefin_core::{
    AppProto, BreakEvent, BreakKind, ByteSource, Direction, Endpoint, FieldSpan, FlowChain, FlowId,
    FlowKey, FlowStage, LayerLevel, RawPacket, Severity, StageId, StageKind, TransportProto,
};
use wirefin_protocol::{
    CaptureDedupKey, IntraNodeDedupWindow, ParsedPacket, SdpMediaEndpoint, dissect_rtp_or_rtcp,
    extract_tcp_segment_info, extract_udp_payload_range, is_valid_rtp_v2_header, parse_packet,
};

const TIMEOUT_THRESHOLD_NS: u64 = 1_500_000_000; // 1.5s

struct AnnouncedMedia {
    iface: Option<String>,
    sip_flow_id: FlowId,
    capture_node: Option<String>,
    endpoint: SdpMediaEndpoint,
}

/// `(capture_node, iface, canonical 5-tuple)`.
type FlowBucketKey = (Option<String>, Option<String>, FlowKey);

struct FlowBuilder {
    id: FlowId,
    key: FlowKey,
    capture_node: Option<String>,
    /// Endpoint that originated the first packet in the flow (treated as local client).
    client: Endpoint,
    packets: Vec<ParsedPacket>,
    process: Option<wirefin_core::ProcessInfo>,
}

/// Applies a signed nanosecond clock offset to a raw Unix timestamp without underflow.
pub fn apply_clock_offset_ns(ts_ns: u64, offset_ns: i64) -> u64 {
    if offset_ns >= 0 {
        ts_ns.saturating_add(offset_ns as u64)
    } else {
        ts_ns.saturating_sub(offset_ns.unsigned_abs())
    }
}

/// Estimates relative clock offsets (nanoseconds) across distinct capture nodes by matching
/// identical TCP 5-tuple handshakes (`SYN` + `SYN-ACK`) observed from two vantage points.
///
/// The alphabetically first node acts as the reference anchor (`offset = 0`).
/// Positive offset means `node`'s clock is behind the reference (`calibrated = raw + offset`).
pub fn estimate_dual_vantage_clock_offsets(flows: &[FlowChain]) -> HashMap<String, i64> {
    #[derive(Clone, Copy)]
    struct SynSample {
        syn_ns: u64,
        syn_ack_ns: u64,
    }

    let mut samples_by_key: HashMap<FlowKey, Vec<(String, SynSample)>> = HashMap::new();
    let mut nodes: Vec<String> = Vec::new();

    for flow in flows {
        let Some(ref node) = flow.capture_node else {
            continue;
        };
        if !nodes.contains(node) {
            nodes.push(node.clone());
        }
        if flow.key.proto != TransportProto::Tcp {
            continue;
        }
        let mut syn_ns = None;
        let mut syn_ack_ns = None;
        for stage in &flow.stages {
            for pkt in &stage.packets {
                if syn_ns.is_none()
                    && pkt.direction == Direction::Outbound
                    && pkt.summary.contains("[SYN]")
                    && !pkt.summary.contains("ACK")
                {
                    syn_ns = Some(pkt.timestamp_ns);
                } else if syn_ack_ns.is_none()
                    && pkt.direction == Direction::Inbound
                    && pkt.summary.contains("SYN")
                    && pkt.summary.contains("ACK")
                {
                    syn_ack_ns = Some(pkt.timestamp_ns);
                }
            }
        }
        if let (Some(syn_ns), Some(syn_ack_ns)) = (syn_ns, syn_ack_ns) {
            samples_by_key
                .entry(flow.key.canonical())
                .or_default()
                .push((node.clone(), SynSample { syn_ns, syn_ack_ns }));
        }
    }

    if nodes.len() < 2 {
        return HashMap::new();
    }
    nodes.sort();
    let anchor = nodes[0].clone();

    // For a TCP connection observed at both nodes A and B:
    // midpoint_A = (syn_A + syn_ack_A) / 2, midpoint_B = (syn_B + syn_ack_B) / 2
    // Under symmetric transit delay, midpoint_A ≈ midpoint_B + skew(A - B).
    let mut pair_diffs: HashMap<(String, String), Vec<i64>> = HashMap::new();
    for entries in samples_by_key.values() {
        if entries.len() < 2 {
            continue;
        }
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                let (ref na, sa) = entries[i];
                let (ref nb, sb) = entries[j];
                if na == nb {
                    continue;
                }
                let mid_a = ((sa.syn_ns as u128 + sa.syn_ack_ns as u128) / 2) as i128;
                let mid_b = ((sb.syn_ns as u128 + sb.syn_ack_ns as u128) / 2) as i128;
                // Offset to bring B into A's clock: raw_b + (mid_a - mid_b) ≈ raw_a
                let diff_ab = (mid_a - mid_b).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                // Guard against unrelated reused ephemeral ports far apart in time (> 60s).
                if diff_ab.unsigned_abs() <= 60_000_000_000 {
                    pair_diffs
                        .entry((na.clone(), nb.clone()))
                        .or_default()
                        .push(diff_ab);
                    pair_diffs
                        .entry((nb.clone(), na.clone()))
                        .or_default()
                        .push(diff_ab.saturating_neg());
                }
            }
        }
    }

    let mut offsets: HashMap<String, i64> = HashMap::new();
    offsets.insert(anchor.clone(), 0);
    // BFS propagation from anchor across observed node pairs.
    let mut queue: VecDeque<String> = VecDeque::from([anchor]);
    while let Some(cur) = queue.pop_front() {
        let cur_offset = offsets[&cur];
        for next in &nodes {
            if offsets.contains_key(next) {
                continue;
            }
            if let Some(diffs) = pair_diffs.get(&(cur.clone(), next.clone()))
                && !diffs.is_empty()
            {
                let mut sorted = diffs.clone();
                sorted.sort_unstable();
                let median = sorted[sorted.len() / 2];
                offsets.insert(next.clone(), cur_offset.saturating_add(median));
                queue.push_back(next.clone());
            }
        }
    }

    offsets
}

/// Groups raw packets into reconstructed `FlowChain` timelines with stages, pairings,
/// TCP derived analysis, L7 RTT linkage, SDP -> RTP correlation, and break-event diagnostics.
///
/// Flows are partitioned by `(capture_node, iface, FlowKey)` so dual-vantage multi-node captures of
/// the same 5-tuple never collide or produce false TCP retransmission/out-of-order alerts.
pub fn analyze_packets(packets: &[RawPacket]) -> Vec<FlowChain> {
    let mut order: Vec<FlowBucketKey> = Vec::new();
    let mut builders: HashMap<FlowBucketKey, FlowBuilder> = HashMap::new();
    let mut next_flow_id = 1u64;
    let mut announced_media: Vec<AnnouncedMedia> = Vec::new();

    for (idx, raw) in packets.iter().enumerate() {
        let Ok(parsed) = parse_packet(raw, (idx + 1) as u64, 0, 0) else {
            continue;
        };
        let (Some(src), Some(dst), Some(proto)) = (parsed.src, parsed.dst, parsed.transport) else {
            continue;
        };
        let canonical = FlowKey {
            proto,
            client: src,
            server: dst,
        }
        .canonical();
        let bucket_key: FlowBucketKey = (raw.capture_node.clone(), raw.iface.clone(), canonical);

        let builder = builders.entry(bucket_key.clone()).or_insert_with(|| {
            let id = FlowId(next_flow_id);
            next_flow_id += 1;
            order.push(bucket_key);
            let is_syn_only = parsed.tcp_flags.is_some_and(|f| f.syn() && !f.ack());
            // Mid-stream captures may start on a server reply; prefer explicit SIP roles or lower port as server.
            let (client, server) = if parsed.app_proto == AppProto::Sip {
                if parsed.l7_meta.sip_method.is_some() {
                    (src, dst)
                } else if parsed.l7_meta.sip_status.is_some() {
                    (dst, src)
                } else if src.port < dst.port {
                    (dst, src)
                } else {
                    (src, dst)
                }
            } else if !is_syn_only && src.port < dst.port {
                (dst, src)
            } else {
                (src, dst)
            };
            FlowBuilder {
                id,
                key: FlowKey {
                    proto,
                    client,
                    server,
                },
                capture_node: raw.capture_node.clone(),
                client,
                packets: Vec::new(),
                process: None,
            }
        });

        if !parsed.l7_meta.sip_sdp_media.is_empty() {
            let sip_flow_id = builder.id;
            let sip_node = builder.capture_node.clone();
            for ep in &parsed.l7_meta.sip_sdp_media {
                announced_media.push(AnnouncedMedia {
                    iface: raw.iface.clone(),
                    sip_flow_id,
                    capture_node: sip_node.clone(),
                    endpoint: ep.clone(),
                });
            }
        }

        if builder.process.is_none() && raw.process.is_some() {
            builder.process = raw.process.clone();
        }
        builder.packets.push(parsed);
    }

    let mut next_stage_id = 1u64;
    let mut flows = Vec::with_capacity(order.len());
    for key in order {
        if let Some(builder) = builders.remove(&key) {
            let mut flow = finalize_flow(builder, &mut next_stage_id);
            flow.iface = key.1;
            flows.push(flow);
        }
    }

    correlate_rtp_flows(&mut flows, &announced_media);

    flows.sort_by_key(|f| f.start_ns);
    flows
}

fn dedup_intra_node_captures(packets: &mut Vec<ParsedPacket>) {
    let mut win = IntraNodeDedupWindow::new();
    packets.retain(|p| {
        let Some(key) = CaptureDedupKey::from_packet(&p.decoded.raw_bytes, p.decoded.link_type)
        else {
            return true;
        };
        !win.check_and_record(p.decoded.timestamp_ns, key)
    });
}

fn finalize_flow(mut builder: FlowBuilder, next_stage_id: &mut u64) -> FlowChain {
    builder.packets.sort_by_key(|p| p.decoded.timestamp_ns);
    dedup_intra_node_captures(&mut builder.packets);
    let start_ns = builder
        .packets
        .first()
        .map(|p| p.decoded.timestamp_ns)
        .unwrap_or(0);
    let end_ns = builder
        .packets
        .last()
        .map(|p| p.decoded.timestamp_ns)
        .unwrap_or(start_ns);

    let mut prev_ns = start_ns;
    let mut next_pair_id = 1u64;
    let mut handshake_pair: Option<u64> = None;
    let mut tls_handshake_pair: Option<u64> = None;
    let mut dns_pending: HashMap<u16, u64> = HashMap::new();
    let mut http_pending: VecDeque<u64> = VecDeque::new();
    let mut sip_pending: HashMap<(String, u32, String), (u64, u32)> = HashMap::new();
    let mut seen_sip_msgs: HashSet<(bool, String, String, u32, String, Option<u16>)> =
        HashSet::new();
    let mut seen_tcp_segs: HashSet<(bool, u32, usize)> = HashSet::new();

    // Per-flow TCP derived analysis state
    let mut client_isn: Option<u32> = None;
    let mut server_isn: Option<u32> = None;
    let mut client_wscale: Option<u8> = None;
    let mut server_wscale: Option<u8> = None;
    let mut syn_ts: Option<u64> = None;
    let mut syn_ack_ts: Option<u64> = None;
    let mut irtt_ns: Option<u64> = None;
    let mut max_end_seq_client: Option<u32> = None;
    let mut max_end_seq_server: Option<u32> = None;
    let mut last_ack_by_client: Option<u32> = None;
    let mut last_ack_by_server: Option<u32> = None;
    let mut end_seq_to_frame: HashMap<(bool, u32), u64> = HashMap::new();
    let mut first_seg_frame: HashMap<(bool, u32, usize), u64> = HashMap::new();

    // Per-flow L7 request/response frame & RTT linkage
    let mut pair_first_frame: HashMap<u64, (u64, u64)> = HashMap::new();

    let mut stages: Vec<FlowStage> = Vec::new();
    let mut http_index = 0u32;
    let mut sip_index = 0u32;
    let mut saw_syn = false;
    let mut handshake_complete = false;
    let mut saw_fin = false;
    let mut in_tls_handshake = false;
    let mut saw_tls_server_hello = false;
    let mut awaiting_http_response = false;
    let mut retrans_count = 0u32;
    let mut break_flag: Option<String> = None;
    let mut has_error = false;
    let mut has_warn = false;
    let mut detected_service: Option<String> = None;
    let mut detected_app: Option<AppProto> = None;
    let mut is_ssh_flow = builder.key.proto == TransportProto::Tcp
        && (builder.key.client.port == 22 || builder.key.server.port == 22);
    let mut title_hint: Option<String> = None;
    let mut packet_traces: Vec<wirefin_core::TraceContext> = Vec::new();

    for mut pkt in builder.packets {
        if !is_ssh_flow
            && builder.key.proto == TransportProto::Tcp
            && let Some((_, range)) = extract_tcp_segment_info(&pkt.decoded)
            && let Some(payload) = pkt.decoded.raw_bytes.get(range.start..range.end)
            && wirefin_protocol::looks_like_ssh_banner(payload)
        {
            is_ssh_flow = true;
            // Clear any speculative L7 label that may have collided before the SSH banner arrived.
            detected_app = None;
            title_hint = None;
        }
        if !pkt.l7_meta.traces.is_empty() {
            packet_traces.extend(pkt.l7_meta.traces.iter().cloned());
        }
        let ts = pkt.decoded.timestamp_ns;
        pkt.decoded.rel_ns = ts.saturating_sub(start_ns);
        pkt.decoded.delta_prev_ns = ts.saturating_sub(prev_ns);
        prev_ns = ts;

        let is_client = pkt.src == Some(builder.client);
        let mut direction = if is_client {
            Direction::Outbound
        } else {
            Direction::Inbound
        };

        // Track metadata for flow summary & service attribution (skip speculative L7 on SSH sessions)
        if !is_ssh_flow {
            if let Some(ref sni) = pkt.l7_meta.tls_sni {
                detected_service = Some(sni.clone());
                detected_app = Some(AppProto::Https);
            }
            if let Some(ref host) = pkt.l7_meta.http_host
                && detected_service.is_none()
            {
                detected_service = Some(host.clone());
            }
            if let Some(ref domain) = pkt.l7_meta.dns_domain
                && detected_service.is_none()
            {
                detected_service = Some(domain.clone());
                detected_app = Some(AppProto::Dns);
            }
            if pkt.app_proto == AppProto::Sip {
                detected_app = Some(AppProto::Sip);
                if let Some(ref host) = pkt.l7_meta.sip_host
                    && detected_service.is_none()
                {
                    detected_service = Some(host.clone());
                }
            }
            if matches!(
                pkt.app_proto,
                AppProto::Redis
                    | AppProto::MySql
                    | AppProto::Postgres
                    | AppProto::Kafka
                    | AppProto::Oracle
                    | AppProto::Bgp
                    | AppProto::Bfd
            ) && detected_app.is_none()
            {
                detected_app = Some(pkt.app_proto);
            } else if pkt.app_proto == AppProto::WebSocket {
                detected_app = Some(AppProto::WebSocket);
            } else if pkt.app_proto == AppProto::Grpc {
                detected_app = Some(AppProto::Grpc);
            } else if pkt.app_proto == AppProto::Http1 && detected_app.is_none() {
                detected_app = Some(AppProto::Http1);
            } else if pkt.app_proto == AppProto::Tls && detected_app.is_none() {
                detected_app = Some(AppProto::Tls);
            }
        }
        if let Some(ref svc) = pkt.l2_service_name
            && detected_service.is_none()
        {
            detected_service = Some(svc.clone());
        }
        if title_hint.is_none() && !is_ssh_flow {
            if let (Some(method), Some(path)) = (&pkt.l7_meta.http_method, &pkt.l7_meta.http_path) {
                title_hint = Some(format!("{method} {path}"));
            } else if let (Some(method), Some(uri)) =
                (&pkt.l7_meta.sip_method, &pkt.l7_meta.sip_uri)
            {
                title_hint = Some(format!("{method} {uri}"));
            } else if let Some(status) = pkt.l7_meta.sip_status {
                let reason = pkt.l7_meta.sip_reason.as_deref().unwrap_or("");
                title_hint = Some(format!("SIP {status} {reason}").trim().to_string());
            } else if let Some(ref domain) = pkt.l7_meta.dns_domain {
                title_hint = Some(format!("DNS {domain}"));
            } else if matches!(
                pkt.app_proto,
                AppProto::Redis
                    | AppProto::MySql
                    | AppProto::Postgres
                    | AppProto::Kafka
                    | AppProto::Oracle
                    | AppProto::Grpc
                    | AppProto::Ospf
                    | AppProto::Bgp
                    | AppProto::Isis
                    | AppProto::Bfd
                    | AppProto::Vrrp
                    | AppProto::Eigrp
                    | AppProto::Gre
                    | AppProto::Ipsec
                    | AppProto::Pim
                    | AppProto::Lldp
                    | AppProto::Stp
            ) {
                title_hint = Some(pkt.decoded.summary.clone());
            }
        }

        // Duplicate TCP segment detection (retransmission / retry) using exact byte-level TCP payload length
        let payload_len = extract_tcp_segment_info(&pkt.decoded)
            .map(|(_, r)| r.len())
            .unwrap_or_else(|| {
                pkt.decoded
                    .payload_preview
                    .as_ref()
                    .map(|s| s.len())
                    .unwrap_or(0)
            });
        let mut is_tcp_retrans = false;
        let mut retrans_orig_frame: Option<u64> = None;
        let mut is_tcp_ooo = false;
        if let (Some(seq), Some(flags)) = (pkt.tcp_seq, pkt.tcp_flags) {
            if flags.syn() && !flags.ack() {
                if client_isn.is_none() {
                    client_isn = Some(seq);
                }
                if client_wscale.is_none() {
                    client_wscale = pkt.tcp_wscale;
                }
                if syn_ts.is_none() {
                    syn_ts = Some(ts);
                }
            } else if flags.syn() && flags.ack() {
                if server_isn.is_none() {
                    server_isn = Some(seq);
                }
                if server_wscale.is_none() {
                    server_wscale = pkt.tcp_wscale;
                }
                if syn_ack_ts.is_none() {
                    syn_ack_ts = Some(ts);
                }
            } else {
                if is_client && client_wscale.is_none() && pkt.tcp_wscale.is_some() {
                    client_wscale = pkt.tcp_wscale;
                }
                if !is_client && server_wscale.is_none() && pkt.tcp_wscale.is_some() {
                    server_wscale = pkt.tcp_wscale;
                }
                if is_client
                    && irtt_ns.is_none()
                    && flags.ack()
                    && syn_ts.is_some()
                    && syn_ack_ts.is_some()
                    && !handshake_complete
                {
                    irtt_ns = Some(ts.saturating_sub(syn_ts.unwrap()));
                }
            }

            if flags.syn() || flags.fin() || payload_len > 0 {
                if !seen_tcp_segs.insert((is_client, seq, payload_len)) {
                    direction = Direction::Retransmission;
                    retrans_count += 1;
                    is_tcp_retrans = true;
                    retrans_orig_frame =
                        first_seg_frame.get(&(is_client, seq, payload_len)).copied();
                } else {
                    if first_seg_frame.len() < 4096 {
                        first_seg_frame.insert((is_client, seq, payload_len), pkt.decoded.frame_no);
                    }
                    let max_end_slot = if is_client {
                        &mut max_end_seq_client
                    } else {
                        &mut max_end_seq_server
                    };
                    if let Some(prev_max) = *max_end_slot
                        && (seq.wrapping_sub(prev_max) as i32) < 0
                    {
                        is_tcp_ooo = true;
                    }
                }
            }
        }

        if pkt.tcp_flags.is_some_and(|f| f.rst())
            || pkt.l7_meta.tls_alert_fatal.is_some()
            || pkt.l7_meta.sip_status.is_some_and(|s| s >= 500 || s == 408)
        {
            direction = Direction::Error;
            has_error = true;
        }
        if let Some(ref alert) = pkt.routing_alert {
            if alert.starts_with("BGP NOTIFICATION") {
                direction = Direction::Error;
                has_error = true;
                if break_flag.is_none() {
                    break_flag = Some("BGP NOTIF".to_string());
                }
            } else if alert.starts_with("BFD Down") {
                direction = Direction::Error;
                has_error = true;
                if break_flag.is_none() {
                    break_flag = Some("BFD DOWN".to_string());
                }
            } else {
                has_warn = true;
            }
        }
        pkt.decoded.direction = direction;

        // Enrich L4 TCP layer with Wireshark-grade derived analysis fields.
        if let (Some(seq), Some(flags)) = (pkt.tcp_seq, pkt.tcp_flags) {
            let my_isn = if is_client { client_isn } else { server_isn };
            let peer_isn = if is_client { server_isn } else { client_isn };
            let my_wscale = if is_client {
                client_wscale
            } else {
                server_wscale
            };
            let seg_consume = payload_len as u32 + u32::from(flags.syn()) + u32::from(flags.fin());
            let end_seq = seq.wrapping_add(seg_consume);
            let mut analysis_notes: Vec<String> = Vec::new();
            let mut derived_fields: Vec<FieldSpan> = Vec::new();

            if let Some(l4) = pkt
                .decoded
                .layers
                .iter()
                .find(|l| l.level == LayerLevel::L4 && l.title.starts_with("TCP"))
            {
                let seq_range = l4
                    .fields
                    .iter()
                    .find(|f| f.name == "Sequence")
                    .map(|f| f.byte_range)
                    .unwrap_or(l4.byte_range);
                let ack_range = l4
                    .fields
                    .iter()
                    .find(|f| f.name == "Ack")
                    .map(|f| f.byte_range)
                    .unwrap_or(l4.byte_range);
                let win_range = l4
                    .fields
                    .iter()
                    .find(|f| f.name == "Window")
                    .map(|f| f.byte_range)
                    .unwrap_or(l4.byte_range);
                let raw_win = l4
                    .fields
                    .iter()
                    .find(|f| f.name == "Window")
                    .and_then(|f| f.value.parse::<u16>().ok());

                if let Some(isn) = my_isn {
                    let rel_seq = seq.wrapping_sub(isn);
                    derived_fields.push(FieldSpan {
                        name: "Relative Seq".to_string(),
                        value: rel_seq.to_string(),
                        byte_range: seq_range,
                        source: ByteSource::Frame,
                    });
                    if seg_consume > 0 {
                        let next_rel = rel_seq.wrapping_add(seg_consume);
                        derived_fields.push(FieldSpan {
                            name: "Next Seq".to_string(),
                            value: next_rel.to_string(),
                            byte_range: seq_range,
                            source: ByteSource::Frame,
                        });
                    }
                }
                if flags.ack()
                    && let Some(ack_num) = pkt.tcp_ack
                {
                    if let Some(pisn) = peer_isn {
                        let rel_ack = ack_num.wrapping_sub(pisn);
                        derived_fields.push(FieldSpan {
                            name: "Relative Ack".to_string(),
                            value: rel_ack.to_string(),
                            byte_range: ack_range,
                            source: ByteSource::Frame,
                        });
                    }
                    if let Some(&acked_frame) = end_seq_to_frame.get(&(!is_client, ack_num)) {
                        analysis_notes.push(format!("ACKs Frame #{acked_frame}"));
                    }
                }
                if let Some(w) = raw_win {
                    if w == 0 {
                        derived_fields.push(FieldSpan {
                            name: "Calculated Window".to_string(),
                            value: "0 (Zero Window)".to_string(),
                            byte_range: win_range,
                            source: ByteSource::Frame,
                        });
                        analysis_notes.push("Zero Window".to_string());
                    } else if let Some(shift) = my_wscale {
                        let calc = (w as u64).checked_shl(shift as u32).unwrap_or(w as u64);
                        let mult = 1u64.checked_shl(shift as u32).unwrap_or(1);
                        derived_fields.push(FieldSpan {
                            name: "Calculated Window".to_string(),
                            value: format!("{calc} (raw {w} × {mult})"),
                            byte_range: win_range,
                            source: ByteSource::Frame,
                        });
                    }
                }
                if is_tcp_retrans {
                    if let Some(orig) = retrans_orig_frame {
                        analysis_notes.push(format!("Retransmission of Frame #{orig}"));
                    } else {
                        analysis_notes.push("Retransmission".to_string());
                    }
                } else if is_tcp_ooo {
                    analysis_notes.push("Out-of-Order".to_string());
                }

                if let Some(irtt) = irtt_ns
                    && is_client
                    && flags.ack()
                    && !flags.syn()
                    && !handshake_complete
                    && syn_ack_ts.is_some()
                {
                    derived_fields.push(FieldSpan {
                        name: "Initial RTT (iRTT)".to_string(),
                        value: format!("{:.2}ms", irtt as f64 / 1_000_000.0),
                        byte_range: l4.byte_range,
                        source: ByteSource::Frame,
                    });
                }

                if !analysis_notes.is_empty() {
                    derived_fields.push(FieldSpan {
                        name: "TCP Analysis".to_string(),
                        value: analysis_notes.join(" · "),
                        byte_range: l4.byte_range,
                        source: ByteSource::Frame,
                    });
                }
            }

            if flags.ack()
                && let Some(ack_num) = pkt.tcp_ack
            {
                let ack_slot = if is_client {
                    &mut last_ack_by_client
                } else {
                    &mut last_ack_by_server
                };
                match *ack_slot {
                    None => *ack_slot = Some(ack_num),
                    Some(prev) if (ack_num.wrapping_sub(prev) as i32) > 0 => {
                        *ack_slot = Some(ack_num);
                    }
                    _ => {}
                }
            }

            if seg_consume > 0 {
                let max_end_slot = if is_client {
                    &mut max_end_seq_client
                } else {
                    &mut max_end_seq_server
                };
                match *max_end_slot {
                    None => *max_end_slot = Some(end_seq),
                    Some(prev) if (end_seq.wrapping_sub(prev) as i32) > 0 => {
                        *max_end_slot = Some(end_seq);
                    }
                    _ => {}
                }
                if end_seq_to_frame.len() < 4096 {
                    end_seq_to_frame.insert((is_client, end_seq), pkt.decoded.frame_no);
                }
            }

            // Compute Bytes in Flight from highest sent end-seq minus peer's latest ACK (when known).
            if payload_len > 0
                && let Some(my_max) = if is_client {
                    max_end_seq_client
                } else {
                    max_end_seq_server
                }
                && let Some(l4) = pkt
                    .decoded
                    .layers
                    .iter_mut()
                    .find(|l| l.level == LayerLevel::L4 && l.title.starts_with("TCP"))
            {
                let base_ack = if is_client {
                    last_ack_by_server
                } else {
                    last_ack_by_client
                }
                .unwrap_or(seq);
                let bif = my_max.wrapping_sub(base_ack) as i32;
                if bif > 0 {
                    derived_fields.push(FieldSpan {
                        name: "Bytes in Flight".to_string(),
                        value: format!("{bif} B"),
                        byte_range: l4.byte_range,
                        source: ByteSource::Frame,
                    });
                }
                l4.fields.extend(derived_fields);
            } else if !derived_fields.is_empty()
                && let Some(l4) = pkt
                    .decoded
                    .layers
                    .iter_mut()
                    .find(|l| l.level == LayerLevel::L4 && l.title.starts_with("TCP"))
            {
                l4.fields.extend(derived_fields);
            }
        }

        // Assign pairing ID & classify stage kind
        let mut break_event: Option<BreakEvent> = None;
        let stage_kind = if pkt.app_proto == AppProto::Dns {
            if let Some(txid) = pkt.l7_meta.dns_txid {
                if !pkt.l7_meta.dns_is_response {
                    if let Some(&pid) = dns_pending.get(&txid) {
                        pkt.decoded.direction = Direction::Retransmission;
                        pkt.decoded.pair_id = Some(pid);
                        retrans_count += 1;
                    } else {
                        let pid = next_pair_id;
                        next_pair_id += 1;
                        dns_pending.insert(txid, pid);
                        pkt.decoded.pair_id = Some(pid);
                    }
                } else if let Some(pid) = dns_pending.remove(&txid) {
                    pkt.decoded.pair_id = Some(pid);
                }
            }
            StageKind::DnsLookup
        } else if pkt.app_proto == AppProto::Sip {
            let call_id = pkt.l7_meta.sip_call_id.clone().unwrap_or_default();
            let cseq_num = pkt.l7_meta.sip_cseq_num.unwrap_or(0);
            let cseq_method = pkt
                .l7_meta
                .sip_cseq_method
                .clone()
                .or_else(|| pkt.l7_meta.sip_method.clone())
                .unwrap_or_default()
                .to_ascii_uppercase();
            let branch = pkt.l7_meta.sip_via_branch.clone().unwrap_or_default();
            let corr_key = (call_id.clone(), cseq_num, cseq_method.clone());

            if pkt.l7_meta.sip_method.is_some() {
                let dedup_key = (
                    is_client,
                    branch,
                    call_id,
                    cseq_num,
                    cseq_method.clone(),
                    None,
                );
                let is_retrans = !seen_sip_msgs.insert(dedup_key);
                if is_retrans {
                    pkt.decoded.direction = Direction::Retransmission;
                    retrans_count += 1;
                    if let Some(&(pid, idx)) = sip_pending.get(&corr_key) {
                        pkt.decoded.pair_id = Some(pid);
                        StageKind::SipExchange { index: idx }
                    } else {
                        StageKind::SipExchange {
                            index: sip_index.max(1),
                        }
                    }
                } else {
                    let pid = next_pair_id;
                    next_pair_id += 1;
                    sip_index += 1;
                    pkt.decoded.pair_id = Some(pid);
                    if !cseq_method.eq_ignore_ascii_case("ACK") {
                        sip_pending.insert(corr_key, (pid, sip_index));
                    }
                    StageKind::SipExchange { index: sip_index }
                }
            } else if let Some(status) = pkt.l7_meta.sip_status {
                let reason = pkt.l7_meta.sip_reason.clone().unwrap_or_default();
                let dedup_key = (
                    is_client,
                    branch,
                    call_id,
                    cseq_num,
                    cseq_method,
                    Some(status),
                );
                if !seen_sip_msgs.insert(dedup_key) {
                    pkt.decoded.direction = Direction::Retransmission;
                    retrans_count += 1;
                }
                let matched = if status >= 200 {
                    sip_pending.remove(&corr_key)
                } else {
                    sip_pending.get(&corr_key).copied()
                };
                if let Some((pid, _)) = matched {
                    pkt.decoded.pair_id = Some(pid);
                }
                if status >= 500 || status == 408 {
                    pkt.decoded.direction = Direction::Error;
                    has_error = true;
                    break_flag = Some(format!("SIP {status}"));
                    break_event = Some(BreakEvent {
                        kind: BreakKind::SipError {
                            status,
                            reason: reason.clone(),
                        },
                        summary: format!("SIP {status} {reason}").trim().to_string(),
                        timestamp_ns: ts,
                        rel_ns: pkt.decoded.rel_ns,
                    });
                } else if (400..500).contains(&status) && status != 401 && status != 407 {
                    has_warn = true;
                    if break_flag.is_none() {
                        break_flag = Some(format!("SIP {status}"));
                    }
                }
                let idx = matched.map(|(_, i)| i).unwrap_or_else(|| sip_index.max(1));
                StageKind::SipExchange { index: idx }
            } else {
                StageKind::SipExchange {
                    index: sip_index.max(1),
                }
            }
        } else if let Some(flags) = pkt.tcp_flags {
            if flags.syn() && !flags.ack() {
                saw_syn = true;
                let pid = *handshake_pair.get_or_insert_with(|| {
                    let id = next_pair_id;
                    next_pair_id += 1;
                    id
                });
                pkt.decoded.pair_id = Some(pid);
                StageKind::TcpHandshake
            } else if flags.syn() && flags.ack() {
                let pid = *handshake_pair.get_or_insert_with(|| {
                    let id = next_pair_id;
                    next_pair_id += 1;
                    id
                });
                pkt.decoded.pair_id = Some(pid);
                StageKind::TcpHandshake
            } else if flags.rst() {
                if saw_syn && !handshake_complete {
                    break_flag = Some("RST".to_string());
                    break_event = Some(BreakEvent {
                        kind: BreakKind::TcpRejected,
                        summary: "TCP connection rejected (RST during handshake)".to_string(),
                        timestamp_ns: ts,
                        rel_ns: pkt.decoded.rel_ns,
                    });
                    StageKind::TcpHandshake
                } else if awaiting_http_response {
                    break_flag = Some("RST".to_string());
                    break_event = Some(BreakEvent {
                        kind: BreakKind::ResetDuringTransfer,
                        summary: "Connection reset before HTTP response completed".to_string(),
                        timestamp_ns: ts,
                        rel_ns: pkt.decoded.rel_ns,
                    });
                    StageKind::HttpExchange {
                        index: http_index.max(1),
                    }
                } else {
                    StageKind::ConnectionClose
                }
            } else {
                if saw_syn && !handshake_complete && payload_len > 0 {
                    handshake_complete = true;
                }
                if flags.fin() {
                    saw_fin = true;
                    in_tls_handshake = false;
                    StageKind::ConnectionClose
                } else if saw_fin
                    && pkt.app_proto != AppProto::Http1
                    && pkt.app_proto != AppProto::Tls
                {
                    // Keep trailing FIN ACKs inside ConnectionClose instead of falling back into HTTP #N
                    StageKind::ConnectionClose
                } else if pkt.app_proto == AppProto::Tls {
                    if let Some((code, ref desc)) = pkt.l7_meta.tls_alert_fatal {
                        in_tls_handshake = false;
                        break_flag = Some(format!("TLS {code}"));
                        break_event = Some(BreakEvent {
                            kind: BreakKind::TlsFatalAlert {
                                code,
                                description: desc.clone(),
                            },
                            summary: format!("TLS fatal alert {code}: {desc}"),
                            timestamp_ns: ts,
                            rel_ns: pkt.decoded.rel_ns,
                        });
                        StageKind::TlsHandshake
                    } else if pkt.decoded.summary.starts_with("TLS Application Data")
                        || pkt.decoded.summary.starts_with("TLCP Application Data")
                    {
                        in_tls_handshake = false;
                        if saw_syn {
                            handshake_complete = true;
                        }
                        StageKind::DataTransfer
                    } else {
                        in_tls_handshake = true;
                        if pkt.decoded.summary.contains("ServerHello") {
                            saw_tls_server_hello = true;
                        }
                        let pid = *tls_handshake_pair.get_or_insert_with(|| {
                            let id = next_pair_id;
                            next_pair_id += 1;
                            id
                        });
                        pkt.decoded.pair_id = Some(pid);
                        StageKind::TlsHandshake
                    }
                } else if !is_ssh_flow && pkt.app_proto == AppProto::Http1 {
                    in_tls_handshake = false;
                    if pkt.l7_meta.http_method.is_some() {
                        http_index += 1;
                        awaiting_http_response = true;
                        let pid = next_pair_id;
                        next_pair_id += 1;
                        http_pending.push_back(pid);
                        pkt.decoded.pair_id = Some(pid);
                        StageKind::HttpExchange { index: http_index }
                    } else {
                        if let Some(pid) = http_pending.pop_front() {
                            pkt.decoded.pair_id = Some(pid);
                        }
                        awaiting_http_response = !http_pending.is_empty();
                        StageKind::HttpExchange {
                            index: http_index.max(1),
                        }
                    }
                } else if saw_syn && !handshake_complete && flags.ack() && payload_len == 0 {
                    handshake_complete = true;
                    pkt.decoded.pair_id = handshake_pair;
                    StageKind::TcpHandshake
                } else if in_tls_handshake {
                    // Keep ClientHello continuation fragments, handshake ACKs, and server handshake
                    // flight continuations inside the single TLS Handshake stage; exit once client
                    // starts sending post-ServerHello bulk payload data.
                    if !saw_tls_server_hello || !is_client || payload_len == 0 {
                        StageKind::TlsHandshake
                    } else {
                        in_tls_handshake = false;
                        StageKind::DataTransfer
                    }
                } else if http_index > 0 {
                    // Keep HTTP body continuation segments and accompanying pure TCP ACKs inside
                    // the owning HTTP exchange instead of splitting it with `Data Transfer` blocks.
                    StageKind::HttpExchange { index: http_index }
                } else {
                    StageKind::DataTransfer
                }
            }
        } else {
            StageKind::DataTransfer
        };

        // L7 Request in Frame & Response Time linkage across DNS / HTTP / SIP.
        if matches!(
            pkt.app_proto,
            AppProto::Dns | AppProto::Http1 | AppProto::Sip
        ) && let Some(pid) = pkt.decoded.pair_id
        {
            if let Some(&(req_frame, req_ts)) = pair_first_frame.get(&pid) {
                let is_resp = pkt.l7_meta.dns_is_response
                    || pkt.l7_meta.http_status.is_some()
                    || pkt.l7_meta.sip_status.is_some();
                if is_resp
                    && req_frame != pkt.decoded.frame_no
                    && let Some(l7) = pkt
                        .decoded
                        .layers
                        .iter_mut()
                        .find(|l| l.level == LayerLevel::L7)
                {
                    let rtt_ms = ts.saturating_sub(req_ts) as f64 / 1_000_000.0;
                    l7.fields.push(FieldSpan {
                        name: "Request in Frame".to_string(),
                        value: format!("#{req_frame}"),
                        byte_range: l7.byte_range,
                        source: ByteSource::Frame,
                    });
                    l7.fields.push(FieldSpan {
                        name: "Response Time".to_string(),
                        value: format!("{rtt_ms:.2}ms"),
                        byte_range: l7.byte_range,
                        source: ByteSource::Frame,
                    });
                }
            } else {
                pair_first_frame.insert(pid, (pkt.decoded.frame_no, ts));
            }
        }

        let should_push_new = stages.last().map(|s| s.kind != stage_kind).unwrap_or(true);
        if should_push_new {
            let sid = StageId(*next_stage_id);
            *next_stage_id += 1;
            let title = stage_title(&stage_kind);
            stages.push(FlowStage {
                id: sid,
                kind: stage_kind,
                title,
                start_ns: ts,
                end_ns: ts,
                packets: Vec::new(),
                break_event: None,
            });
        }

        if let Some(stage) = stages.last_mut() {
            stage.end_ns = ts;
            if let StageKind::HttpExchange { index } = stage.kind {
                if let (Some(method), Some(path)) =
                    (&pkt.l7_meta.http_method, &pkt.l7_meta.http_path)
                {
                    let short_path = truncate_stage_path(path, 52);
                    stage.title = format!("HTTP #{index} · {method} {short_path}");
                } else if let Some(status) = pkt.l7_meta.http_status {
                    let badge = format!("[{status}]");
                    if !stage.title.contains(&badge) {
                        stage.title = format!("{}  {badge}", stage.title);
                    }
                }
            } else if let StageKind::SipExchange { index } = stage.kind {
                if let (Some(method), Some(uri)) = (&pkt.l7_meta.sip_method, &pkt.l7_meta.sip_uri) {
                    let short_uri = truncate_stage_path(uri, 48);
                    stage.title = format!("SIP #{index} · {method} {short_uri}");
                } else if let Some(status) = pkt.l7_meta.sip_status {
                    let badge = format!("[{status}]");
                    if !stage.title.contains(&badge) {
                        stage.title = format!("{}  {badge}", stage.title);
                    }
                }
            }
            if let Some(ev) = break_event {
                stage.break_event = Some(ev);
            }
            stage.packets.push(pkt.decoded);
        }
    }

    // Timeout break check for unanswered DNS/SIP/SYN retries spanning >= 1.5s.
    let duration_ns = end_ns.saturating_sub(start_ns);
    if (!dns_pending.is_empty()
        || !sip_pending.is_empty()
        || (saw_syn && !handshake_complete && !has_error))
        && retrans_count > 0
        && duration_ns >= TIMEOUT_THRESHOLD_NS
        && let Some(last_stage) = stages.last_mut()
        && last_stage.break_event.is_none()
    {
        let elapsed_ms = duration_ns / 1_000_000;
        has_error = true;
        break_flag = Some("TIMEOUT".to_string());
        last_stage.break_event = Some(BreakEvent {
            kind: BreakKind::Timeout {
                retries: retrans_count,
                elapsed_ms,
            },
            summary: format!("No response after {retrans_count} retries ({elapsed_ms}ms)"),
            timestamp_ns: end_ns,
            rel_ns: duration_ns,
        });
    }

    let app_proto = detected_app.unwrap_or(match builder.key.proto {
        TransportProto::Tcp => AppProto::Tcp,
        TransportProto::Udp => AppProto::Udp,
        TransportProto::Icmp => {
            if builder.key.client.ip.is_ipv6() || builder.key.server.ip.is_ipv6() {
                AppProto::Icmpv6
            } else {
                AppProto::Icmp
            }
        }
        TransportProto::Arp => AppProto::Arp,
        TransportProto::Isis => AppProto::Isis,
        TransportProto::L2(0x88CC) => AppProto::Lldp,
        TransportProto::L2(0x0042) => AppProto::Stp,
        TransportProto::L2(_) => AppProto::Unknown,
        TransportProto::Other(2) => AppProto::Igmp,
        TransportProto::Other(47) => AppProto::Gre,
        TransportProto::Other(50 | 51) => AppProto::Ipsec,
        TransportProto::Other(88) => AppProto::Eigrp,
        TransportProto::Other(89) => AppProto::Ospf,
        TransportProto::Other(103) => AppProto::Pim,
        TransportProto::Other(112) => AppProto::Vrrp,
        TransportProto::Other(_) => AppProto::Unknown,
    });
    let service_name = detected_service.unwrap_or_else(|| builder.key.server.ip.to_string());
    let title = title_hint.unwrap_or_else(|| {
        if matches!(
            app_proto,
            AppProto::Icmp | AppProto::Icmpv6 | AppProto::Igmp | AppProto::Arp
        ) && let Some(first_summary) = stages
            .iter()
            .flat_map(|s| &s.packets)
            .map(|p| p.summary.as_str())
            .find(|s| !s.is_empty())
        {
            first_summary.to_string()
        } else {
            format!("{} {}", app_proto.label(), service_name)
        }
    });
    let severity = if has_error {
        Severity::Error
    } else if has_warn || retrans_count > 0 {
        Severity::Warn
    } else {
        Severity::Ok
    };

    let total_packets: usize = stages.iter().map(|s| s.packets.len()).sum();
    let ai_summary = if let Some(ref flag) = break_flag {
        format!(
            "{title} ({total_packets} pkts, {:.1}ms) ended with {flag}",
            duration_ns as f64 / 1_000_000.0
        )
    } else {
        format!(
            "{title} ({total_packets} pkts, {:.1}ms)",
            duration_ns as f64 / 1_000_000.0
        )
    };

    let mut flow = FlowChain {
        iface: None,
        id: builder.id,
        key: builder.key,
        app_proto,
        service_name,
        title,
        process: builder.process,
        severity,
        flag_text: break_flag,
        start_ns,
        end_ns,
        stages,
        ai_summary,
        traces: packet_traces,
        capture_node: builder.capture_node,
    };

    if total_packets > 0
        && matches!(
            app_proto,
            AppProto::Http1
                | AppProto::Grpc
                | AppProto::Kafka
                | AppProto::MySql
                | AppProto::Postgres
                | AppProto::Sip
        )
    {
        let streams = wirefin_protocol::reassemble_flow_streams(&flow);
        let scheme = if app_proto == AppProto::Sip {
            "sip"
        } else {
            "http"
        };
        let hint_h2 = app_proto == AppProto::Grpc;
        let out = wirefin_protocol::dissect_protocol_streams(
            &streams.outbound,
            &streams.inbound,
            scheme,
            hint_h2,
        );
        for tx in out.transactions {
            flow.traces.extend(tx.traces);
        }
    }
    wirefin_protocol::dedup_traces(&mut flow.traces);
    flow
}

fn stage_title(kind: &StageKind) -> String {
    match kind {
        StageKind::DnsLookup => "DNS Lookup".to_string(),
        StageKind::TcpHandshake => "TCP Handshake".to_string(),
        StageKind::TlsHandshake => "TLS Handshake".to_string(),
        StageKind::HttpExchange { index } => format!("HTTP #{index}"),
        StageKind::SipExchange { index } => format!("SIP #{index}"),
        StageKind::DataTransfer => "Data Transfer".to_string(),
        StageKind::ConnectionClose => "Connection Close".to_string(),
    }
}

fn truncate_stage_path(path: &str, max_chars: usize) -> String {
    if path.chars().count() <= max_chars {
        return path.to_string();
    }
    let mut out: String = path.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[derive(Default)]
struct RtpSeqStats {
    total_packets: u64,
    last_seq: Option<u16>,
    lost_packets: u64,
    out_of_order: u64,
    prev_arrival_ns: Option<u64>,
    prev_transit_ms: Option<f64>,
    jitter_ms: f64,
    max_jitter_ms: f64,
    codec: Option<String>,
    ssrc: Option<u32>,
}

impl RtpSeqStats {
    fn observe(
        &mut self,
        seq: u16,
        ts_ns: u64,
        rtp_ts: Option<u32>,
        codec: &str,
        ssrc: Option<u32>,
    ) {
        self.total_packets += 1;
        if self.codec.is_none() && !codec.is_empty() {
            self.codec = Some(codec.to_string());
        }
        if self.ssrc.is_none() {
            self.ssrc = ssrc;
        }
        if let Some(prev) = self.last_seq {
            let delta = seq.wrapping_sub(prev) as i16;
            if delta == 1 {
                self.last_seq = Some(seq);
            } else if delta > 1 {
                self.lost_packets += (delta - 1) as u64;
                self.last_seq = Some(seq);
            } else if delta < 0 {
                self.out_of_order += 1;
            }
        } else {
            self.last_seq = Some(seq);
        }

        // RFC 3550 interarrival jitter approximation in milliseconds.
        let clock_hz = if let Some(ref c) = self.codec
            && let Some((_, rate_s)) = c.split_once('/')
            && let Ok(rate) = rate_s.parse::<f64>()
            && rate > 0.0
        {
            rate
        } else {
            90_000.0
        };
        if let (Some(prev_arr), Some(cur_rtp)) = (self.prev_arrival_ns, rtp_ts) {
            let arrival_ms = ts_ns.saturating_sub(prev_arr) as f64 / 1_000_000.0;
            let rtp_ms = cur_rtp as f64 / (clock_hz / 1000.0);
            let transit = arrival_ms - rtp_ms;
            if let Some(prev_t) = self.prev_transit_ms {
                let d = (transit - prev_t).abs();
                // Clamp absurd jumps across wrapped/reset timestamps.
                if d < 5_000.0 {
                    self.jitter_ms += (d - self.jitter_ms) / 16.0;
                    if self.jitter_ms > self.max_jitter_ms {
                        self.max_jitter_ms = self.jitter_ms;
                    }
                }
            }
            self.prev_transit_ms = Some(transit);
        }
        self.prev_arrival_ns = Some(ts_ns);
    }

    fn loss_pct(&self) -> f64 {
        let expected = self.total_packets + self.lost_packets;
        if expected == 0 {
            0.0
        } else {
            (self.lost_packets as f64 / expected as f64) * 100.0
        }
    }
}

fn find_matching_sdp_media<'a>(
    flow: &FlowChain,
    announced: &'a [AnnouncedMedia],
) -> Option<&'a AnnouncedMedia> {
    let is_tcp = match flow.key.proto {
        TransportProto::Tcp => true,
        TransportProto::Udp => false,
        _ => return None,
    };
    let c = flow.key.client;
    let s = flow.key.server;
    // Prefer the same interface on the same node, then same-node exact (ip, port, is_tcp)
    // match, then cross-node exact match, then port-only fallback.
    let exact = |m: &&AnnouncedMedia| {
        m.capture_node == flow.capture_node
            && m.endpoint.is_tcp == is_tcp
            && m.endpoint.port > 0
            && m.endpoint.ip.is_some_and(|ip| {
                (ip == c.ip && m.endpoint.port == c.port)
                    || (ip == s.ip && m.endpoint.port == s.port)
            })
    };
    announced
        .iter()
        .find(|m| m.iface == flow.iface && exact(m))
        .or_else(|| announced.iter().find(exact))
        .or_else(|| {
            announced.iter().find(|m| {
                m.endpoint.is_tcp == is_tcp
                    && m.endpoint.port > 0
                    && m.endpoint.ip.is_some_and(|ip| {
                        (ip == c.ip && m.endpoint.port == c.port)
                            || (ip == s.ip && m.endpoint.port == s.port)
                    })
            })
        })
        .or_else(|| {
            announced.iter().find(|m| {
                m.endpoint.is_tcp == is_tcp
                    && m.endpoint.port > 0
                    && m.endpoint.ip.is_none()
                    && (m.endpoint.port == c.port || m.endpoint.port == s.port)
            })
        })
}

fn matches_udp_rtp_heuristic(flow: &FlowChain) -> bool {
    if flow.key.proto != TransportProto::Udp {
        return false;
    }
    let mut ssrc_seqs: HashMap<u32, Vec<u16>> = HashMap::new();
    for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
        let Some(range) = extract_udp_payload_range(pkt) else {
            continue;
        };
        let payload = &pkt.raw_bytes[range.start..range.end];
        if let Some((seq, ssrc, _pt)) = is_valid_rtp_v2_header(payload) {
            ssrc_seqs.entry(ssrc).or_default().push(seq);
        }
    }
    for seqs in ssrc_seqs.values() {
        if seqs.len() >= 3 {
            let mut monotonic = 0usize;
            for w in seqs.windows(2) {
                let d = w[1].wrapping_sub(w[0]) as i16;
                if d > 0 && d <= 32 {
                    monotonic += 1;
                }
            }
            if monotonic >= 2 {
                return true;
            }
        }
    }
    false
}

fn correlate_rtp_flows(flows: &mut [FlowChain], announced: &[AnnouncedMedia]) {
    for flow in flows.iter_mut() {
        if !matches!(flow.app_proto, AppProto::Udp | AppProto::Tcp) {
            continue;
        }
        let is_tcp = flow.key.proto == TransportProto::Tcp;
        let matched = find_matching_sdp_media(flow, announced);
        if matched.is_none() && !matches_udp_rtp_heuristic(flow) {
            continue;
        }

        let hint = matched.map(|m| &m.endpoint);
        let sip_flow_id = matched.map(|m| m.sip_flow_id);
        let mut stats_map: HashMap<(bool, u32), RtpSeqStats> = HashMap::new();
        let mut any_rtp_or_rtcp = false;
        let mut first_codec: Option<String> = None;
        let mut first_ssrc: Option<u32> = None;

        for stage in &mut flow.stages {
            for pkt in &mut stage.packets {
                let range = if is_tcp {
                    extract_tcp_segment_info(pkt).map(|(_, r)| r)
                } else {
                    extract_udp_payload_range(pkt)
                };
                let Some(range) = range else {
                    continue;
                };
                if range.is_empty() || range.end > pkt.raw_bytes.len() {
                    continue;
                }
                let payload = &pkt.raw_bytes[range.start..range.end];
                let Some(mut parsed) = dissect_rtp_or_rtcp(payload, range.start, is_tcp, hint)
                else {
                    continue;
                };
                any_rtp_or_rtcp = true;
                let is_out = matches!(pkt.direction, Direction::Outbound);

                if !parsed.is_rtcp
                    && let Some(seq) = parsed.seq
                    && let Some(ssrc) = parsed.ssrc
                {
                    if first_codec.is_none() {
                        first_codec = Some(parsed.codec.clone());
                    }
                    if first_ssrc.is_none() {
                        first_ssrc = Some(ssrc);
                    }
                    stats_map.entry((is_out, ssrc)).or_default().observe(
                        seq,
                        pkt.timestamp_ns,
                        parsed.timestamp,
                        &parsed.codec,
                        Some(ssrc),
                    );
                }

                if let Some(sfid) = sip_flow_id {
                    parsed.layer.fields.push(FieldSpan {
                        name: "SIP Signaling Flow".to_string(),
                        value: format!("#{}", sfid.0),
                        byte_range: parsed.layer.byte_range,
                        source: ByteSource::Frame,
                    });
                }
                if let Some(cid) = hint.and_then(|h| h.call_id.as_deref()) {
                    parsed.layer.fields.push(FieldSpan {
                        name: "SIP Call-ID".to_string(),
                        value: cid.to_string(),
                        byte_range: parsed.layer.byte_range,
                        source: ByteSource::Frame,
                    });
                }

                pkt.summary = parsed.summary;
                // Update L1 Protocols in Frame to append rtp/rtcp if not already present.
                let proto_tag = if parsed.is_rtcp { "rtcp" } else { "rtp" };
                if let Some(l1) = pkt.layers.iter_mut().find(|l| l.level == LayerLevel::L1)
                    && let Some(pf) = l1
                        .fields
                        .iter_mut()
                        .find(|f| f.name == "Protocols in Frame")
                    && !pf.value.split(':').any(|p| p == proto_tag)
                {
                    pf.value.push(':');
                    pf.value.push_str(proto_tag);
                }
                // Prepend L7 RTP/RTCP layer at top (strictly L7 -> L4 -> L3 -> L2 -> L1).
                pkt.layers.insert(0, parsed.layer);
            }
        }

        if !any_rtp_or_rtcp {
            continue;
        }

        // Compute aggregate loss/jitter and attach RTP Stream Stats onto each RTP L7 layer.
        let mut worst_loss = 0.0f64;
        let mut total_pkts = 0u64;
        let mut total_lost = 0u64;
        let mut max_jitter = 0.0f64;
        for st in stats_map.values() {
            total_pkts += st.total_packets;
            total_lost += st.lost_packets;
            let lp = st.loss_pct();
            if lp > worst_loss {
                worst_loss = lp;
            }
            if st.max_jitter_ms > max_jitter {
                max_jitter = st.max_jitter_ms;
            }
        }

        if total_pkts > 0 {
            let stats_line = format!(
                "{total_pkts} pkts · {total_lost} lost ({worst_loss:.1}%) · jitter {max_jitter:.2}ms"
            );
            for stage in &mut flow.stages {
                for pkt in &mut stage.packets {
                    if let Some(l7) = pkt.layers.iter_mut().find(|l| {
                        l.level == LayerLevel::L7
                            && (l.title.starts_with("RTP") || l.title.starts_with("TCP/RTP"))
                    }) {
                        l7.fields.push(FieldSpan {
                            name: "RTP Stream Stats".to_string(),
                            value: stats_line.clone(),
                            byte_range: l7.byte_range,
                            source: ByteSource::Frame,
                        });
                    }
                }
            }
        }

        flow.app_proto = AppProto::Rtp;
        let media_kind = hint.map(|h| h.media.as_str()).unwrap_or("media");
        let codec_label = first_codec.as_deref().unwrap_or("RTP");
        let ssrc_label = if let Some(gb) = hint.and_then(|h| h.gb_ssrc) {
            format!(" (SSRC {gb:010})")
        } else if let Some(ssrc) = first_ssrc {
            format!(" (SSRC 0x{ssrc:08x})")
        } else {
            String::new()
        };
        flow.title = format!("RTP {media_kind} {codec_label}{ssrc_label}");
        if worst_loss > 5.0 {
            flow.severity = Severity::Error;
            flow.flag_text = Some("RTP LOSS".to_string());
        } else if worst_loss > 1.0 && flow.severity == Severity::Ok {
            flow.severity = Severity::Warn;
        }
        let duration_ms = flow.duration_ns() as f64 / 1_000_000.0;
        let pcount = flow.packet_count();
        flow.ai_summary = if total_lost > 0 {
            format!(
                "{} ({pcount} pkts, {duration_ms:.1}ms, loss {worst_loss:.1}%, jitter {max_jitter:.2}ms)",
                flow.title
            )
        } else {
            format!("{} ({pcount} pkts, {duration_ms:.1}ms)", flow.title)
        };
    }
}
