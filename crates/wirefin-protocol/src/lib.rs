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
pub mod sip;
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
};
pub use kafka::{
    dissect_kafka_streams, kafka_api_name, kafka_error_name, looks_like_kafka,
    looks_like_kafka_packet,
};
pub use l2_l4::{LowerLayers, TcpFlags, dissect_lower_layers};
pub use l7::{
    DissectContext, DnsDissector, Http1Dissector, L7Meta, L7Output, ProtocolDissector,
    TlsDissector, dissect_builtin_l7,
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
pub use sip::{
    SdpMedia, SdpSession, SipDissector, dissect_sip_streams, looks_like_sip, looks_like_sip_packet,
    parse_sdp,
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
            };
            let out = dissect_builtin_l7(&ctx);
            let proto = out
                .as_ref()
                .map(|o| o.proto)
                .unwrap_or_else(|| match transport {
                    TransportProto::Tcp => AppProto::Tcp,
                    TransportProto::Udp => AppProto::Udp,
                    _ => AppProto::Unknown,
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
            _ => format!("{} ({}B)", app_proto.label(), raw.data.len()),
        };
        (s, None, None, L7Meta::default())
    };

    // Flip outer-to-inner dissection into strictly top-down `L7 -> L4 -> L3 -> L2 -> L1`.
    lower.layers_bottom_up.reverse();

    let direction = if lower.tcp_flags.is_some_and(|f| f.rst())
        || l7_meta.tls_alert_fatal.is_some()
        || l7_meta.sip_status.is_some_and(|s| s >= 500 || s == 408)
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
            layers: lower.layers_bottom_up,
            payload_preview,
            curl,
            raw_bytes: Arc::clone(&raw.data),
        },
        src: lower.src,
        dst: lower.dst,
        transport: lower.transport,
        app_proto,
        tcp_flags: lower.tcp_flags,
        tcp_seq: lower.tcp_seq,
        tcp_ack: lower.tcp_ack,
        l7_meta,
    })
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
    }
}
