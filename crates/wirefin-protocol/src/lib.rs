//! Zero-copy L1-L7 protocol dissection outputting top-down `L7 -> L4 -> L3 -> L2 -> L1` layers.

pub mod grpc;
pub mod hpack;
pub mod http1_stream;
pub mod http2;
pub mod kafka;
pub mod l2_l4;
pub mod l7;
pub mod mysql;
pub mod oracle;
pub mod payload;
pub mod postgres;
pub mod protobuf;
pub mod reassembly;
pub mod redis;
pub mod routing;
pub mod rtp;
pub mod sip;
pub mod trace;
pub mod transaction;
pub mod websocket;

use std::sync::Arc;

use wirefin_core::{
    AppProto, CoreError, DecodedPacket, Direction, Endpoint, RawPacket, TransportProto,
};

pub use grpc::{decode_grpc_frames, grpc_status_name, is_grpc_http_tx, upgrade_http_to_grpc_tx};
pub use hpack::{HpackDecoder, huffman_decode, huffman_encode};
pub use http1_stream::{dissect_http1_streams, looks_like_http1, parse_http1_messages};
pub use http2::{
    H2FlowAnalysis, H2FrameSummary, HTTP2_CLIENT_PREFACE, dissect_http2_streams, looks_like_http2,
    looks_like_http2_packet,
};
pub use kafka::{
    dissect_kafka_streams, kafka_api_name, kafka_error_name, looks_like_kafka,
    looks_like_kafka_packet,
};
pub use l2_l4::{FastFlowTuple, LowerLayers, TcpFlags, dissect_lower_layers, extract_flow_tuple};
pub use l7::{
    DissectContext, DnsDissector, Http1Dissector, L7Meta, L7Output, ProtocolDissector,
    TlsDissector, dissect_builtin_l7, looks_like_ssh_banner,
};
pub use mysql::{dissect_mysql_streams, looks_like_mysql, looks_like_mysql_packet};
pub use oracle::{
    dissect_oracle_streams, looks_like_oracle, looks_like_oracle_packet, parse_tns_descriptor,
    tns_packet_type_name,
};
pub use payload::{
    DecodedPayload, HttpMessage, HttpTransaction, HttpVersion, MAX_DECOMPRESSED_BYTES,
    MultipartPart, ReassembledStream, StreamSegment, decode_payload, decode_query_params,
    decompress_body, parse_urlencoded_pairs,
};
pub use postgres::{dissect_postgres_streams, looks_like_postgres, looks_like_postgres_packet};
pub use protobuf::{decode_protobuf_payload, decode_protobuf_to_json};
pub use reassembly::{
    MAX_REASSEMBLED_STREAM_BYTES, TcpFlowStreams, TcpSegmentInput, extract_tcp_segment_info,
    extract_udp_payload_range, reassemble_directional_tcp, reassemble_flow_streams,
    reassemble_tcp_flow, reassemble_udp_flow,
};
pub use redis::{dissect_redis_streams, looks_like_redis, looks_like_redis_packet};
pub use routing::{
    BfdDissector, BgpDissector, RoutingLayerOutput, dissect_eigrp, dissect_gre, dissect_ipsec,
    dissect_isis, dissect_lldp, dissect_ospf, dissect_pim, dissect_stp, dissect_vrrp,
};
pub use rtp::{
    RtpParsed, SdpMediaEndpoint, dissect_rtp_or_rtcp, is_valid_rtp_v2_header, resolve_rtp_codec,
};
pub use sip::{
    SdpMedia, SdpSession, SipDissector, dissect_sip_streams, looks_like_sip, looks_like_sip_packet,
    parse_sdp,
};
pub use trace::{
    dedup_traces, extract_caller_service_from_headers, extract_otlp_service_names,
    extract_traces_from_headers, extract_traces_from_sql, is_otlp_export_target,
    trace_from_sip_call_id,
};
pub use transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};
pub use websocket::{
    dissect_websocket_streams, looks_like_raw_websocket, looks_like_websocket_upgrade,
};

/// Unified output of bidirectional L7 stream dissection shared across Desktop UI, MCP, CLI & AI.
#[derive(Debug, Clone, Default)]
pub struct StreamDissectOutput {
    pub detected_protocol: Option<ProtocolKind>,
    pub transactions: Vec<ProtocolTransaction>,
    pub http_transactions: Vec<HttpTransaction>,
    pub h2_frames: Vec<H2FrameSummary>,
}

/// Automatically detects and dissects bidirectional L7 streams (cleartext TCP or decrypted TLS/TLCP)
/// across HTTP/2, gRPC/Protobuf, HTTP/1.1, WebSocket, MySQL, PostgreSQL, Redis, Oracle TNS, and Kafka.
pub fn dissect_protocol_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    default_scheme: &str,
    hint_h2: bool,
) -> StreamDissectOutput {
    // SSH streams are encrypted binary after their RFC 4253 banner; avoid speculative L7 collisions.
    if looks_like_ssh_banner(&outbound.bytes) || looks_like_ssh_banner(&inbound.bytes) {
        return StreamDissectOutput::default();
    }

    // 1. HTTP/2 + gRPC (with Protobuf & trailer grpc-status upgrade)
    if looks_like_http2(&outbound.bytes)
        || looks_like_http2(&inbound.bytes)
        || (hint_h2 && !looks_like_http1(&outbound.bytes) && !looks_like_http1(&inbound.bytes))
    {
        let h2 = dissect_http2_streams(outbound, inbound, default_scheme);
        if !h2.transactions.is_empty() || !h2.frames.is_empty() {
            let mut any_grpc = false;
            let transactions: Vec<ProtocolTransaction> = h2
                .transactions
                .iter()
                .map(|tx| {
                    if is_grpc_http_tx(tx) {
                        any_grpc = true;
                        upgrade_http_to_grpc_tx(tx, default_scheme)
                    } else {
                        ProtocolTransaction::from_http(tx, default_scheme)
                    }
                })
                .collect();
            return StreamDissectOutput {
                detected_protocol: Some(if any_grpc {
                    ProtocolKind::Grpc
                } else {
                    ProtocolKind::Http2
                }),
                transactions,
                http_transactions: h2.transactions,
                h2_frames: h2.frames,
            };
        }
    }

    // 2. HTTP/1.1 (including HTTP 101 Upgrade -> WebSocket framed messages)
    if looks_like_http1(&outbound.bytes) || looks_like_http1(&inbound.bytes) {
        if let Some((out_off, in_off)) =
            looks_like_websocket_upgrade(&outbound.bytes, &inbound.bytes)
        {
            let ws_txs = dissect_websocket_streams(outbound, inbound, out_off, in_off);
            let http_txs = dissect_http1_streams(outbound, inbound, default_scheme);
            let mut all_txs: Vec<ProtocolTransaction> = http_txs
                .iter()
                .take(1)
                .map(|tx| ProtocolTransaction::from_http(tx, default_scheme))
                .collect();
            for mut ws in ws_txs {
                ws.index = all_txs.len();
                all_txs.push(ws);
            }
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::WebSocket),
                transactions: all_txs,
                http_transactions: http_txs,
                h2_frames: Vec::new(),
            };
        }

        let http_txs = dissect_http1_streams(outbound, inbound, default_scheme);
        let transactions = http_txs
            .iter()
            .map(|tx| ProtocolTransaction::from_http(tx, default_scheme))
            .collect();
        return StreamDissectOutput {
            detected_protocol: Some(ProtocolKind::Http1),
            transactions,
            http_transactions: http_txs,
            h2_frames: Vec::new(),
        };
    }

    // 3. SIP (RFC 3261 + SDP RFC 4566 / GB/T 28181) — works over UDP datagrams and TCP/TLS streams
    if looks_like_sip(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_sip_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::Sip),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 4. MySQL Wire Protocol
    if looks_like_mysql(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_mysql_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::MySql),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 4. PostgreSQL Wire Protocol v3
    if looks_like_postgres(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_postgres_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::Postgres),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 5. Redis RESP2 / RESP3
    if looks_like_redis(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_redis_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::Redis),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 6. Oracle TNS / SQL*Net
    if looks_like_oracle(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_oracle_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::Oracle),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 7. Apache Kafka Binary Wire Protocol
    if looks_like_kafka(&outbound.bytes, &inbound.bytes) {
        let transactions = dissect_kafka_streams(outbound, inbound);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::Kafka),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    // 8. Mid-stream standalone WebSocket (no HTTP 101 captured)
    if looks_like_raw_websocket(&outbound.bytes) || looks_like_raw_websocket(&inbound.bytes) {
        let transactions = dissect_websocket_streams(outbound, inbound, 0, 0);
        if !transactions.is_empty() {
            return StreamDissectOutput {
                detected_protocol: Some(ProtocolKind::WebSocket),
                transactions,
                http_transactions: Vec::new(),
                h2_frames: Vec::new(),
            };
        }
    }

    StreamDissectOutput::default()
}

/// Combined output consumed by `wirefin-analyzer` without reparsing packet bytes.
#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub decoded: DecodedPacket,
    pub src: Option<Endpoint>,
    pub dst: Option<Endpoint>,
    pub transport: Option<TransportProto>,
    pub app_proto: AppProto,
    pub tcp_flags: Option<TcpFlags>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub tcp_wscale: Option<u8>,
    pub tcp_mss: Option<u16>,
    pub l2_service_name: Option<String>,
    pub routing_alert: Option<String>,
    pub l7_meta: L7Meta,
}

/// Parses a single `RawPacket` and returns layers ordered strictly top-down:
/// `L7 -> L4 -> L3 -> L2 -> L1`.
pub fn parse_packet(
    raw: &RawPacket,
    frame_no: u64,
    rel_ns: u64,
    delta_prev_ns: u64,
) -> Result<ParsedPacket, CoreError> {
    let mut lower = dissect_lower_layers(&raw.data, raw.link_type, raw.wire_len)?;

    let (l7_out, app_proto) = match (lower.transport, lower.src, lower.dst) {
        (Some(transport), Some(src), Some(dst)) => {
            let ctx = DissectContext {
                frame: &raw.data,
                payload_range: lower.l4_payload_range,
                transport,
                src_port: src.port,
                dst_port: dst.port,
                timestamp_ns: raw.timestamp_ns,
            };
            let out = dissect_builtin_l7(&ctx);
            let proto = out
                .as_ref()
                .map(|o| o.proto)
                .unwrap_or_else(|| match transport {
                    TransportProto::Tcp => AppProto::Tcp,
                    TransportProto::Udp => AppProto::Udp,
                    TransportProto::Icmp => {
                        if src.ip.is_ipv6() || dst.ip.is_ipv6() {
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
            (out, proto)
        }
        _ => (None, AppProto::Unknown),
    };

    let (summary, payload_preview, curl, l7_meta) = if let Some(out) = l7_out {
        lower.layers_bottom_up.push(out.layer);
        for extra in out.extra_layers {
            lower.layers_bottom_up.push(extra);
        }
        (out.summary, out.payload_preview, out.curl, out.meta)
    } else {
        let s = match (lower.transport, lower.tcp_flags, lower.src, lower.dst) {
            (Some(TransportProto::Tcp), Some(flags), Some(src), Some(dst)) => {
                format!(
                    "TCP {} -> {} [{}]",
                    src.port,
                    dst.port,
                    flags.format_short()
                )
            }
            (Some(TransportProto::Udp), _, Some(src), Some(dst)) => {
                format!(
                    "UDP {} -> {} ({}B)",
                    src.port,
                    dst.port,
                    lower.l4_payload_range.len()
                )
            }
            (
                Some(
                    TransportProto::Icmp
                    | TransportProto::Other(2 | 47 | 50 | 51 | 88 | 89 | 103 | 112),
                ),
                _,
                _,
                _,
            ) => lower
                .layers_bottom_up
                .iter()
                .rev()
                .find(|l| l.level == wirefin_core::LayerLevel::L4)
                .map(|l| l.title.clone())
                .unwrap_or_else(|| format!("{} ({}B)", app_proto.label(), raw.data.len())),
            (Some(TransportProto::Arp | TransportProto::Isis | TransportProto::L2(_)), _, _, _) => {
                lower
                    .layers_bottom_up
                    .iter()
                    .rev()
                    .find(|l| l.level == wirefin_core::LayerLevel::L3)
                    .map(|l| l.title.clone())
                    .unwrap_or_else(|| format!("{} ({}B)", app_proto.label(), raw.data.len()))
            }
            _ => format!("{} ({}B)", app_proto.label(), raw.data.len()),
        };
        (s, None, None, L7Meta::default())
    };

    // Enrich L1 Frame layer with Frame Number, Protocols in Frame, Interface, and Process.
    let proto_chain = build_protocols_in_frame(&lower.layers_bottom_up, raw.link_type);
    if let Some(frame_layer) = lower
        .layers_bottom_up
        .iter_mut()
        .find(|l| l.level == wirefin_core::LayerLevel::L1)
    {
        let full_range = frame_layer.byte_range;
        frame_layer.fields.insert(
            0,
            wirefin_core::FieldSpan {
                name: "Frame Number".to_string(),
                value: frame_no.to_string(),
                byte_range: full_range,
                source: wirefin_core::ByteSource::Frame,
            },
        );
        if !proto_chain.is_empty() {
            frame_layer.fields.push(wirefin_core::FieldSpan {
                name: "Protocols in Frame".to_string(),
                value: proto_chain,
                byte_range: full_range,
                source: wirefin_core::ByteSource::Frame,
            });
        }
        if let Some(ref iface) = raw.iface {
            frame_layer.fields.push(wirefin_core::FieldSpan {
                name: "Interface".to_string(),
                value: iface.clone(),
                byte_range: full_range,
                source: wirefin_core::ByteSource::Frame,
            });
        }
        if let Some(ref proc_info) = raw.process {
            frame_layer.fields.push(wirefin_core::FieldSpan {
                name: "Process".to_string(),
                value: format!("{} (PID {})", proc_info.name, proc_info.pid),
                byte_range: full_range,
                source: wirefin_core::ByteSource::Frame,
            });
        }
    }

    // Flip outer-to-inner dissection into strictly top-down `L7 -> L4 -> L3 -> L2 -> L1`.
    lower.layers_bottom_up.reverse();

    let routing_alert = l7_meta.routing_alert.clone().or(lower.routing_alert);

    let is_fatal_routing = routing_alert
        .as_deref()
        .is_some_and(|a| a.starts_with("BGP NOTIFICATION") || a.starts_with("BFD Down"));

    let direction = if lower.tcp_flags.is_some_and(|f| f.rst())
        || l7_meta.tls_alert_fatal.is_some()
        || l7_meta.sip_status.is_some_and(|s| s >= 500 || s == 408)
        || is_fatal_routing
    {
        Direction::Error
    } else {
        Direction::Outbound
    };

    Ok(ParsedPacket {
        decoded: DecodedPacket {
            id: raw.id,
            frame_no,
            timestamp_ns: raw.timestamp_ns,
            link_type: raw.link_type,
            rel_ns,
            delta_prev_ns,
            wire_len: raw.wire_len,
            direction,
            summary,
            pair_id: None,
            layers: lower.layers_bottom_up.into(),
            payload_preview,
            curl,
            raw_bytes: Arc::clone(&raw.data),
            capture_node: raw.capture_node.clone(),
        },
        src: lower.src,
        dst: lower.dst,
        transport: lower.transport,
        app_proto,
        tcp_flags: lower.tcp_flags,
        tcp_seq: lower.tcp_seq,
        tcp_ack: lower.tcp_ack,
        tcp_wscale: lower.tcp_wscale,
        tcp_mss: lower.tcp_mss,
        l2_service_name: lower.l2_service_name,
        routing_alert,
        l7_meta,
    })
}

fn build_protocols_in_frame(
    layers_bottom_up: &[wirefin_core::LayerNode],
    link_type: wirefin_core::LinkType,
) -> String {
    let mut parts: Vec<&'static str> = Vec::new();
    for layer in layers_bottom_up {
        let t = layer.title.as_str();
        match layer.level {
            wirefin_core::LayerLevel::L1 => {}
            wirefin_core::LayerLevel::L2 => {
                match link_type {
                    wirefin_core::LinkType::Ethernet => parts.push("eth"),
                    wirefin_core::LinkType::NullLoopback | wirefin_core::LinkType::Loop => {
                        parts.push("null")
                    }
                    wirefin_core::LinkType::LinuxSll | wirefin_core::LinkType::LinuxSll2 => {
                        parts.push("sll")
                    }
                    wirefin_core::LinkType::RawIp => parts.push("raw"),
                    wirefin_core::LinkType::Unknown(_) => parts.push("l2"),
                }
                if layer.fields.iter().any(|f| f.name.starts_with("VLAN ID")) {
                    parts.push("vlan");
                }
                if t.starts_with("IEEE 802.2 LLC") {
                    parts.push("llc");
                }
            }
            wirefin_core::LayerLevel::L3 => {
                if t.starts_with("IPv4") {
                    parts.push("ip");
                } else if t.starts_with("IPv6") {
                    parts.push("ipv6");
                } else if t.starts_with("ARP") {
                    parts.push("arp");
                } else if t.starts_with("IS-IS") {
                    parts.push("isis");
                } else if t.starts_with("LLDP") {
                    parts.push("lldp");
                } else if t.starts_with("STP") || t.starts_with("RSTP") || t.starts_with("MSTP") {
                    parts.push("stp");
                }
            }
            wirefin_core::LayerLevel::L4 => {
                if t.starts_with("TCP") {
                    parts.push("tcp");
                } else if t.starts_with("UDP") {
                    parts.push("udp");
                } else if t.starts_with("ICMPv6") {
                    parts.push("icmpv6");
                } else if t.starts_with("ICMP") {
                    parts.push("icmp");
                } else if t.starts_with("OSPF") {
                    parts.push("ospf");
                } else if t.starts_with("VRRP") {
                    parts.push("vrrp");
                } else if t.starts_with("EIGRP") {
                    parts.push("eigrp");
                } else if t.starts_with("GRE") {
                    parts.push("gre");
                } else if t.starts_with("IPsec ESP") {
                    parts.push("esp");
                } else if t.starts_with("IPsec AH") {
                    parts.push("ah");
                } else if t.starts_with("PIM") {
                    parts.push("pim");
                }
            }
            wirefin_core::LayerLevel::L7 => {
                if t.starts_with("DNS") {
                    parts.push("dns");
                } else if t.starts_with("TLS") || t.starts_with("TLCP") {
                    parts.push("tls");
                } else if t.starts_with("HTTP/2") {
                    parts.push("http2");
                } else if t.starts_with("gRPC") {
                    parts.push("grpc");
                } else if t.starts_with("HTTP") {
                    parts.push("http");
                } else if t.starts_with("SIP") {
                    parts.push("sip");
                } else if t.starts_with("SDP") {
                    parts.push("sdp");
                } else if t.starts_with("RTCP") {
                    parts.push("rtcp");
                } else if t.starts_with("TCP/RTP") || t.starts_with("RTP") {
                    parts.push("rtp");
                } else if t.starts_with("BGP") {
                    parts.push("bgp");
                } else if t.starts_with("BFD") {
                    parts.push("bfd");
                } else if t.starts_with("MySQL") {
                    parts.push("mysql");
                } else if t.starts_with("PostgreSQL") {
                    parts.push("pgsql");
                } else if t.starts_with("Redis") {
                    parts.push("redis");
                } else if t.starts_with("Oracle") {
                    parts.push("tns");
                } else if t.starts_with("Kafka") {
                    parts.push("kafka");
                }
            }
        }
    }
    parts.join(":")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wirefin_core::{LayerLevel, LinkType, PacketId, RawPacket};

    use super::*;

    fn build_ipv4_frame(
        link: LinkType,
        proto: u8,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        l4: &[u8],
    ) -> RawPacket {
        let mut frame = Vec::new();
        match link {
            LinkType::Ethernet => {
                frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
                frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
                frame.extend_from_slice(&0x0800u16.to_be_bytes());
            }
            LinkType::NullLoopback => {
                frame.extend_from_slice(&2u32.to_le_bytes()); // AF_INET on macOS lo0
            }
            _ => {}
        }
        let total_len = (20 + l4.len()) as u16;
        frame.push(0x45); // IPv4, IHL=5
        frame.push(0x00);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // ID, flags/frag
        frame.push(64); // TTL
        frame.push(proto);
        frame.extend_from_slice(&[0x00, 0x00]); // checksum
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(l4);

        let len = frame.len() as u32;
        RawPacket {
            id: PacketId(1),
            timestamp_ns: 1_700_000_000_000_000_000,
            link_type: link,
            wire_len: len,
            data: Arc::from(frame),
            process: None,
            iface: Some("lo0".to_string()),
            capture_node: None,
        }
    }

    fn build_tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&sport.to_be_bytes());
        b.extend_from_slice(&dport.to_be_bytes());
        b.extend_from_slice(&100u32.to_be_bytes()); // seq
        b.extend_from_slice(&200u32.to_be_bytes()); // ack
        b.push(0x50); // data offset = 5 (20 bytes)
        b.push(flags);
        b.extend_from_slice(&65535u16.to_be_bytes()); // window
        b.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn parses_loopback_http1_top_down_with_curl_and_hex_linkage() {
        let http = b"GET /health HTTP/1.1\r\nHost: api.example.com\r\nX-Test: 1\r\n\r\n";
        let tcp = build_tcp(59210, 8080, TcpFlags::PSH | TcpFlags::ACK, http);
        let raw = build_ipv4_frame(
            LinkType::NullLoopback,
            6,
            [127, 0, 0, 1],
            [127, 0, 0, 1],
            &tcp,
        );

        let parsed = parse_packet(&raw, 1, 0, 0).expect("should parse");
        assert_eq!(parsed.app_proto, AppProto::Http1);
        assert_eq!(
            parsed
                .decoded
                .layers
                .iter()
                .map(|l| l.level)
                .collect::<Vec<_>>(),
            vec![
                LayerLevel::L7,
                LayerLevel::L4,
                LayerLevel::L3,
                LayerLevel::L2,
                LayerLevel::L1
            ]
        );
        assert_eq!(parsed.l7_meta.http_host.as_deref(), Some("api.example.com"));
        assert!(
            parsed
                .decoded
                .curl
                .as_deref()
                .unwrap()
                .contains("http://api.example.com/health")
        );

        // Offset 44..47 points at "GET" inside the HTTP payload (4 + 20 + 20 = 44).
        let hit = parsed
            .decoded
            .resolve_hex_offset(45)
            .expect("should hit GET");
        assert_eq!(hit.level, LayerLevel::L7);
        assert_eq!(hit.field_name.as_deref(), Some("Method"));
        assert_eq!(hit.field_value.as_deref(), Some("GET"));

        // Offset 0 hits L2 Null/Loopback header.
        let l2_hit = parsed.decoded.resolve_hex_offset(0).expect("should hit L2");
        assert_eq!(l2_hit.level, LayerLevel::L2);
    }

    #[test]
    fn parses_dns_response_with_compression_pointer() {
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes()); // txid
        dns.extend_from_slice(&0x8180u16.to_be_bytes()); // response, no error
        dns.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        dns.extend_from_slice(&1u16.to_be_bytes()); // ancount
        dns.extend_from_slice(&[0, 0, 0, 0]);
        // Query: api.example.com
        dns.extend_from_slice(&[
            3, b'a', b'p', b'i', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ]);
        dns.extend_from_slice(&1u16.to_be_bytes()); // A
        dns.extend_from_slice(&1u16.to_be_bytes()); // IN
        // Answer pointing to offset 12 (0xc00c)
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&1u16.to_be_bytes()); // A
        dns.extend_from_slice(&1u16.to_be_bytes()); // IN
        dns.extend_from_slice(&60u32.to_be_bytes()); // TTL
        dns.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        dns.extend_from_slice(&[93, 184, 216, 34]);

        let mut udp = Vec::new();
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&54321u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let raw = build_ipv4_frame(LinkType::Ethernet, 17, [1, 1, 1, 1], [192, 168, 1, 2], &udp);
        let parsed = parse_packet(&raw, 2, 0, 0).expect("should parse DNS");
        assert_eq!(parsed.app_proto, AppProto::Dns);
        assert_eq!(parsed.l7_meta.dns_txid, Some(0x1234));
        assert!(parsed.l7_meta.dns_is_response);
        assert_eq!(
            parsed.l7_meta.dns_domain.as_deref(),
            Some("api.example.com")
        );
        assert_eq!(parsed.l7_meta.dns_answers, vec!["93.184.216.34"]);
    }

    #[test]
    fn parses_tls_fatal_alert_40() {
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
        let tcp = build_tcp(443, 51234, TcpFlags::PSH | TcpFlags::ACK, &alert);
        let raw = build_ipv4_frame(
            LinkType::Ethernet,
            6,
            [93, 184, 216, 34],
            [192, 168, 1, 2],
            &tcp,
        );
        let parsed = parse_packet(&raw, 3, 0, 0).expect("should parse TLS alert");
        assert_eq!(parsed.app_proto, AppProto::Tls);
        assert_eq!(parsed.decoded.direction, Direction::Error);
        assert_eq!(
            parsed.l7_meta.tls_alert_fatal,
            Some((40, "handshake_failure".to_string()))
        );
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        let host = b"api.example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&[0, 0, 0]); // length placeholder
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hs.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        hs.push(1); // compression len
        hs.push(0); // null compression
        hs.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&sni_ext);
        let body_len = hs.len() - 4;
        hs[1] = ((body_len >> 16) & 0xff) as u8;
        hs[2] = ((body_len >> 8) & 0xff) as u8;
        hs[3] = (body_len & 0xff) as u8;

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let tcp = build_tcp(51234, 443, TcpFlags::PSH | TcpFlags::ACK, &rec);
        let raw = build_ipv4_frame(
            LinkType::Ethernet,
            6,
            [192, 168, 1, 2],
            [93, 184, 216, 34],
            &tcp,
        );
        let parsed = parse_packet(&raw, 4, 0, 0).expect("should parse ClientHello");
        assert_eq!(parsed.app_proto, AppProto::Tls);
        assert_eq!(parsed.l7_meta.tls_sni.as_deref(), Some("api.example.com"));
        assert!(parsed.decoded.summary.contains("SNI=api.example.com"));

        // Verify L1 Protocols in Frame, Frame Number, Interface
        let l1 = parsed
            .decoded
            .layers
            .iter()
            .find(|l| l.level == LayerLevel::L1)
            .unwrap();
        assert!(
            l1.fields
                .iter()
                .any(|f| f.name == "Frame Number" && f.value == "4")
        );
        assert!(
            l1.fields
                .iter()
                .any(|f| f.name == "Protocols in Frame" && f.value == "eth:ip:tcp:tls")
        );
        assert!(
            l1.fields
                .iter()
                .any(|f| f.name == "Interface" && f.value == "lo0")
        );
    }

    #[test]
    fn parses_dns_srv_naptr_cname_txt_and_edns0_opt_with_rcode() {
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x5678u16.to_be_bytes());
        dns.extend_from_slice(&0x8183u16.to_be_bytes()); // Response, RD, RA, NXDOMAIN (3)
        dns.extend_from_slice(&1u16.to_be_bytes()); // qd
        dns.extend_from_slice(&4u16.to_be_bytes()); // an
        dns.extend_from_slice(&0u16.to_be_bytes()); // ns
        dns.extend_from_slice(&1u16.to_be_bytes()); // ar (OPT)
        // Question: _sip._udp.example.com SRV
        dns.extend_from_slice(&[
            4, b'_', b's', b'i', b'p', 4, b'_', b'u', b'd', b'p', 7, b'e', b'x', b'a', b'm', b'p',
            b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        dns.extend_from_slice(&33u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        // Answer 1: CNAME -> sip.example.com
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&5u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&300u32.to_be_bytes());
        let cname_target = [3, b's', b'i', b'p', 0xc0, 0x16];
        dns.extend_from_slice(&(cname_target.len() as u16).to_be_bytes());
        dns.extend_from_slice(&cname_target);
        // Answer 2: TXT "v=spf1"
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&16u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&60u32.to_be_bytes());
        dns.extend_from_slice(&7u16.to_be_bytes());
        dns.extend_from_slice(&[6, b'v', b'=', b's', b'p', b'f', b'1']);
        // Answer 3: SRV prio=10 weight=20 port=5060 target=sip.example.com
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&33u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&120u32.to_be_bytes());
        let srv_rdlen = 6 + cname_target.len();
        dns.extend_from_slice(&(srv_rdlen as u16).to_be_bytes());
        dns.extend_from_slice(&10u16.to_be_bytes());
        dns.extend_from_slice(&20u16.to_be_bytes());
        dns.extend_from_slice(&5060u16.to_be_bytes());
        dns.extend_from_slice(&cname_target);
        // Answer 4: NAPTR order=100 pref=50 flags="S" service="SIP+D2U" regexp="" repl=sip.example.com
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&35u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&120u32.to_be_bytes());
        let mut naptr = Vec::new();
        naptr.extend_from_slice(&100u16.to_be_bytes());
        naptr.extend_from_slice(&50u16.to_be_bytes());
        naptr.extend_from_slice(&[1, b'S']);
        naptr.extend_from_slice(&[7, b'S', b'I', b'P', b'+', b'D', b'2', b'U']);
        naptr.push(0); // empty regexp
        naptr.extend_from_slice(&cname_target);
        dns.extend_from_slice(&(naptr.len() as u16).to_be_bytes());
        dns.extend_from_slice(&naptr);
        // Additional: EDNS0 OPT (41), UDP payload 4096, DO=1
        dns.push(0);
        dns.extend_from_slice(&41u16.to_be_bytes());
        dns.extend_from_slice(&4096u16.to_be_bytes());
        dns.extend_from_slice(&0x0000_8000_u32.to_be_bytes()); // DO=1
        dns.extend_from_slice(&0u16.to_be_bytes());

        let mut udp = Vec::new();
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&54322u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let raw = build_ipv4_frame(LinkType::Ethernet, 17, [8, 8, 8, 8], [192, 168, 1, 2], &udp);
        let parsed = parse_packet(&raw, 5, 0, 0).expect("should parse DNS");
        let l7 = parsed
            .decoded
            .layers
            .iter()
            .find(|l| l.level == LayerLevel::L7)
            .unwrap();
        assert!(
            l7.fields
                .iter()
                .any(|f| f.name == "Response Code" && f.value == "3 (NXDOMAIN)")
        );
        assert!(l7.fields.iter().any(|f| f.name == "Flags"
            && f.value.contains("RD")
            && f.value.contains("RA")
            && f.value.contains("NXDOMAIN")));
        assert!(
            l7.fields
                .iter()
                .any(|f| f.name.contains("CNAME") && f.value == "sip.example.com")
        );
        assert!(
            l7.fields
                .iter()
                .any(|f| f.name.contains("TXT") && f.value == "v=spf1")
        );
        assert!(l7.fields.iter().any(|f| {
            f.name.contains("SRV")
                && f.value
                    .contains("prio=10 weight=20 port=5060 target=sip.example.com")
        }));
        assert!(l7.fields.iter().any(|f| {
            f.name.contains("NAPTR")
                && f.value
                    .contains("order=100 pref=50 flags=\"S\" service=\"SIP+D2U\"")
        }));
        assert!(
            l7.fields
                .iter()
                .any(|f| f.name.contains("OPT (EDNS0)")
                    && f.value.contains("UDP Payload=4096, DO=1"))
        );
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    #[test]
    fn parses_tls_ja3_excluding_grease_and_x509_server_cert_summary() {
        // 1. ClientHello with GREASE cipher/ext/group
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0a0au16.to_be_bytes()); // GREASE ext
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&0x000au16.to_be_bytes()); // supported_groups
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&0x2a2au16.to_be_bytes()); // GREASE group
        exts.extend_from_slice(&0x001du16.to_be_bytes()); // x25519 (29)
        exts.extend_from_slice(&0x000bu16.to_be_bytes()); // ec_point_formats
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.push(1);
        exts.push(0);

        let mut hs = vec![0x01, 0, 0, 0, 0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&4u16.to_be_bytes());
        hs.extend_from_slice(&0x1a1au16.to_be_bytes()); // GREASE cipher
        hs.extend_from_slice(&0x1301u16.to_be_bytes()); // 4865
        hs.push(1);
        hs.push(0);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);
        let blen = hs.len() - 4;
        hs[1..4].copy_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let tcp = build_tcp(51000, 443, TcpFlags::PSH | TcpFlags::ACK, &rec);
        let raw = build_ipv4_frame(LinkType::Ethernet, 6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
        let p = parse_packet(&raw, 1, 0, 0).unwrap();
        let l7 = p
            .decoded
            .layers
            .iter()
            .find(|l| l.level == LayerLevel::L7)
            .unwrap();
        let ja3_full = &l7
            .fields
            .iter()
            .find(|f| f.name == "JA3 Fullstring")
            .unwrap()
            .value;
        assert_eq!(ja3_full, "771,4865,10-11,29,0");
        let ja3_hash = &l7
            .fields
            .iter()
            .find(|f| f.name == "JA3 Fingerprint")
            .unwrap()
            .value;
        assert_eq!(ja3_hash.len(), 32);

        // 2. TLS 1.2 ServerHello + Certificate (multi-handshake record) with expired cert
        let cn_atv = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0c, b"api.expired.test"),
            ]
            .concat(),
        );
        let name_seq = der_tlv(0x30, &der_tlv(0x31, &cn_atv));
        let issuer_atv = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0c, b"Test Root CA"),
            ]
            .concat(),
        );
        let issuer_seq = der_tlv(0x30, &der_tlv(0x31, &issuer_atv));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"220101000000Z"),
                der_tlv(0x17, b"230101000000Z"),
            ]
            .concat(),
        );
        let san_seq = der_tlv(0x30, &der_tlv(0x82, b"*.expired.test"));
        let san_ext = der_tlv(
            0x30,
            &[der_tlv(0x06, &[0x55, 0x1d, 0x11]), der_tlv(0x04, &san_seq)].concat(),
        );
        let exts_wrap = der_tlv(0xa3, &der_tlv(0x30, &san_ext));
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2]))); // v3
        tbs_body.extend_from_slice(&der_tlv(0x02, &[1])); // serial
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // sig alg
        tbs_body.extend_from_slice(&issuer_seq);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&name_seq);
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // spki
        tbs_body.extend_from_slice(&exts_wrap);
        let cert_der = der_tlv(0x30, &der_tlv(0x30, &tbs_body));

        let mut cert_hs_body = Vec::new();
        let list_len = 3 + cert_der.len();
        cert_hs_body.extend_from_slice(&[
            (list_len >> 16) as u8,
            (list_len >> 8) as u8,
            list_len as u8,
        ]);
        cert_hs_body.extend_from_slice(&[
            (cert_der.len() >> 16) as u8,
            (cert_der.len() >> 8) as u8,
            cert_der.len() as u8,
        ]);
        cert_hs_body.extend_from_slice(&cert_der);

        let mut sh_and_cert = vec![0x02, 0, 0, 38, 0x03, 0x03];
        sh_and_cert.extend_from_slice(&[0u8; 32]);
        sh_and_cert.push(0); // sid len
        sh_and_cert.extend_from_slice(&0xc02fu16.to_be_bytes());
        sh_and_cert.push(0);
        // Append Certificate handshake
        sh_and_cert.push(0x0b);
        sh_and_cert.extend_from_slice(&[
            (cert_hs_body.len() >> 16) as u8,
            (cert_hs_body.len() >> 8) as u8,
            cert_hs_body.len() as u8,
        ]);
        sh_and_cert.extend_from_slice(&cert_hs_body);

        let mut crec = vec![0x16, 0x03, 0x03];
        crec.extend_from_slice(&(sh_and_cert.len() as u16).to_be_bytes());
        crec.extend_from_slice(&sh_and_cert);
        let ctcp = build_tcp(443, 51000, TcpFlags::PSH | TcpFlags::ACK, &crec);
        let mut craw = build_ipv4_frame(LinkType::Ethernet, 6, [10, 0, 0, 2], [10, 0, 0, 1], &ctcp);
        craw.timestamp_ns = 1_735_689_600_000_000_000; // 2025-01-01 (> 2023-01-01)
        let cp = parse_packet(&craw, 2, 0, 0).unwrap();
        let cl7 = cp
            .decoded
            .layers
            .iter()
            .find(|l| l.level == LayerLevel::L7)
            .unwrap();
        assert!(
            cl7.fields
                .iter()
                .any(|f| f.name == "Certificate Subject" && f.value == "CN=api.expired.test")
        );
        assert!(
            cl7.fields
                .iter()
                .any(|f| f.name == "Certificate Issuer" && f.value == "CN=Test Root CA")
        );
        assert!(
            cl7.fields
                .iter()
                .any(|f| f.name == "Certificate SAN" && f.value == "*.expired.test")
        );
        assert!(
            cl7.fields.iter().any(|f| f.name == "Certificate Validity"
                && f.value == "2022-01-01 ~ 2023-01-01 (Expired)")
        );
    }
}
