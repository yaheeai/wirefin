//! Flow aggregation, stage slicing, request/response pairing, and break-event diagnostics.

use std::collections::{HashMap, HashSet, VecDeque};

use wirefin_core::{
    AppProto, BreakEvent, BreakKind, Direction, Endpoint, FlowChain, FlowId, FlowKey, FlowStage,
    RawPacket, Severity, StageId, StageKind, TransportProto,
};
use wirefin_protocol::{ParsedPacket, extract_tcp_segment_info, parse_packet};

const TIMEOUT_THRESHOLD_NS: u64 = 1_500_000_000; // 1.5s

struct FlowBuilder {
    id: FlowId,
    key: FlowKey,
    /// Endpoint that originated the first packet in the flow (treated as local client).
    client: Endpoint,
    packets: Vec<ParsedPacket>,
    process: Option<wirefin_core::ProcessInfo>,
}

/// Groups raw packets into reconstructed `FlowChain` timelines with stages, pairings,
/// and automatic break-event diagnostics.
pub fn analyze_packets(packets: &[RawPacket]) -> Vec<FlowChain> {
    let mut order: Vec<FlowKey> = Vec::new();
    let mut builders: HashMap<FlowKey, FlowBuilder> = HashMap::new();
    let mut next_flow_id = 1u64;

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

        let builder = builders.entry(canonical).or_insert_with(|| {
            let id = FlowId(next_flow_id);
            next_flow_id += 1;
            order.push(canonical);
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
                client,
                packets: Vec::new(),
                process: None,
            }
        });

        if builder.process.is_none() && raw.process.is_some() {
            builder.process = raw.process.clone();
        }
        builder.packets.push(parsed);
    }

    let mut next_stage_id = 1u64;
    let mut flows = Vec::with_capacity(order.len());
    for key in order {
        if let Some(builder) = builders.remove(&key) {
            flows.push(finalize_flow(builder, &mut next_stage_id));
        }
    }

    flows.sort_by_key(|f| f.start_ns);
    flows
}

fn finalize_flow(mut builder: FlowBuilder, next_stage_id: &mut u64) -> FlowChain {
    builder.packets.sort_by_key(|p| p.decoded.timestamp_ns);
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
    let mut title_hint: Option<String> = None;

    for mut pkt in builder.packets {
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

        // Track metadata for flow summary & service attribution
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
        if pkt.app_proto == AppProto::WebSocket {
            detected_app = Some(AppProto::WebSocket);
        } else if pkt.app_proto == AppProto::Grpc {
            detected_app = Some(AppProto::Grpc);
        } else if matches!(
            pkt.app_proto,
            AppProto::Redis
                | AppProto::MySql
                | AppProto::Postgres
                | AppProto::Kafka
                | AppProto::Oracle
        ) && detected_app.is_none()
        {
            detected_app = Some(pkt.app_proto);
        } else if pkt.app_proto == AppProto::Http1 && detected_app.is_none() {
            detected_app = Some(AppProto::Http1);
        } else if pkt.app_proto == AppProto::Tls && detected_app.is_none() {
            detected_app = Some(AppProto::Tls);
        }
        if title_hint.is_none() {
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
        if let (Some(seq), Some(flags)) = (pkt.tcp_seq, pkt.tcp_flags)
            && (flags.syn() || flags.fin() || payload_len > 0)
            && !seen_tcp_segs.insert((is_client, seq, payload_len))
        {
            direction = Direction::Retransmission;
            retrans_count += 1;
        }

        if pkt.tcp_flags.is_some_and(|f| f.rst())
            || pkt.l7_meta.tls_alert_fatal.is_some()
            || pkt.l7_meta.sip_status.is_some_and(|s| s >= 500 || s == 408)
        {
            direction = Direction::Error;
            has_error = true;
        }
        pkt.decoded.direction = direction;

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
                } else if pkt.app_proto == AppProto::Http1 {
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
        _ => AppProto::Unknown,
    });
    let service_name = detected_service.unwrap_or_else(|| builder.key.server.ip.to_string());
    let title = title_hint.unwrap_or_else(|| format!("{} {}", app_proto.label(), service_name));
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

    FlowChain {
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
    }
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
