//! Flow-level deep dissection bridge: combines TCP stream reassembly, TLS/TLCP decryption,
//! recursive HTTP/1.1 & HTTP/2 (HPACK) parsing, and structured payload inspection for the UI & AI.

use std::collections::HashMap;

use wirefin_ai::SecretRedactor;
use wirefin_core::{
    ByteRange, ByteSource, DecodedPacket, Direction, FieldSpan, FlowChain, LayerLevel, LayerNode,
    PacketId,
};
use wirefin_protocol::{
    DecodedPayload, H2FrameSummary, HttpMessage, HttpTransaction, HttpVersion, ReassembledStream,
    StreamSegment, decode_payload, dissect_http1_streams, dissect_http2_streams, looks_like_http1,
    looks_like_http2, reassemble_tcp_flow,
};

use crate::tls_decrypt::TlsDecryptResult;

/// Rich structured payload view derived for a selected packet in the Packet Inspector.
#[derive(Debug, Clone)]
pub struct PacketPayloadInspect {
    /// Human-readable title (e.g. `"HTTP/2 · Stream #1 · Response 200"` or `"Decrypted Payload"`).
    pub title: String,
    /// Protocol/encoding metadata chips (e.g. `["已解密 · TLS_AES_128_GCM_SHA256", "chunked", "gzip 1.2KB → 5.4KB"]`).
    pub badges: Vec<String>,
    /// HTTP headers (request or response), if applicable.
    pub headers: Vec<(String, String)>,
    /// Decoded URL query parameters, if applicable.
    pub query_params: Vec<(String, String)>,
    /// Structured decoded body (JSON / Form / Multipart / Text / Binary / Empty).
    pub payload: DecodedPayload,
    /// Raw UTF-8 text view of the decoded body (for "原始文本" tab).
    pub raw_text: Option<String>,
    /// Complete paired HTTP Request + Response formatted as clean JSON (for "完整事务 JSON" tab).
    pub transaction_json: Option<String>,
    /// Optional decompression warning (e.g. unsupported `br` encoding).
    pub note: Option<String>,
    /// Enhanced cURL command (including `-d` body when available).
    pub curl: Option<String>,
}

/// Complete deep-dissection output for a single `FlowChain`.
#[derive(Debug, Clone, Default)]
pub struct FlowDeepAnalysis {
    pub decrypted_cipher: Option<&'static str>,
    pub is_decrypted_stream: bool,
    pub outbound_stream: ReassembledStream,
    pub inbound_stream: ReassembledStream,
    pub transactions: Vec<HttpTransaction>,
    pub h2_frames: Vec<H2FrameSummary>,
    pub decrypted_by_packet: HashMap<PacketId, Vec<u8>>,
}

impl FlowDeepAnalysis {
    /// Finds the HTTP transaction and specific message (Request or Response) associated with `pid`.
    pub fn message_for_packet(&self, pid: PacketId) -> Option<(&HttpTransaction, &HttpMessage)> {
        for tx in &self.transactions {
            if let Some(ref req) = tx.request
                && req.packet_ids.contains(&pid)
            {
                return Some((tx, req));
            }
            if let Some(ref resp) = tx.response
                && resp.packet_ids.contains(&pid)
            {
                return Some((tx, resp));
            }
        }
        None
    }

    /// Returns the reassembled or decrypted bytes relevant to `pid` for the Hex multi-source tabs.
    pub fn reassembled_bytes_for_packet(&self, pkt: &DecodedPacket) -> Option<(&[u8], String)> {
        if let Some((_tx, msg)) = self.message_for_packet(pkt.id) {
            let stream = if msg.is_request {
                &self.outbound_stream
            } else {
                &self.inbound_stream
            };
            let (s, e) = msg.stream_range;
            if e > s && e <= stream.bytes.len() {
                let label = format!(
                    "{} ({} B · {} 段)",
                    msg.summary_line(),
                    e - s,
                    msg.packet_ids.len()
                );
                return Some((&stream.bytes[s..e], label));
            }
        }
        let stream = match pkt.direction {
            Direction::Inbound => &self.inbound_stream,
            _ => &self.outbound_stream,
        };
        if stream.segments.len() > 1 && !stream.bytes.is_empty() {
            let label = format!(
                "{} 重组流 ({} B · {} 段)",
                if pkt.direction == Direction::Inbound {
                    "S→C"
                } else {
                    "C→S"
                },
                stream.bytes.len(),
                stream.segments.len()
            );
            return Some((&stream.bytes, label));
        }
        None
    }

    /// Builds synthetic L7 layers (decrypted HTTP/2, decrypted/reassembled HTTP/1.1, H2 frames)
    /// to display above the outer TLS/TCP layers in the Packet Inspector.
    pub fn extra_layers_for_packet(&self, pid: PacketId) -> Vec<LayerNode> {
        let mut layers = Vec::new();
        let source = if self.is_decrypted_stream {
            ByteSource::Decrypted {
                stream_id: 0,
                offset: 0,
            }
        } else {
            ByteSource::Reassembled {
                stream_id: 0,
                offset: 0,
            }
        };

        // 1. If decrypted or multi-segment HTTP/1.1 or HTTP/2 message involves this packet:
        if let Some((_tx, msg)) = self.message_for_packet(pid) {
            let is_multi_or_decrypted =
                self.is_decrypted_stream || matches!(msg.version, HttpVersion::Http2 { .. }) || msg.packet_ids.len() > 1 || msg.was_chunked || msg.content_encoding.is_some();
            if is_multi_or_decrypted {
                let tag = if self.is_decrypted_stream {
                    "已解密"
                } else {
                    "已重组"
                };
                let role = if msg.is_request { "Request" } else { "Response" };
                let title = format!("{} {} ({tag})", msg.version.label(), role);
                let mut fields = Vec::new();
                let (s, e) = msg.stream_range;
                let range = ByteRange::new(s, e);

                if msg.is_request {
                    if let Some(ref m) = msg.method {
                        fields.push(FieldSpan {
                            name: "Method".to_string(),
                            value: m.clone(),
                            byte_range: range,
                            source,
                        });
                    }
                    if let Some(ref p) = msg.path {
                        fields.push(FieldSpan {
                            name: "Path".to_string(),
                            value: p.clone(),
                            byte_range: range,
                            source,
                        });
                    }
                    if let Some(ref auth) = msg.authority {
                        fields.push(FieldSpan {
                            name: "Authority".to_string(),
                            value: auth.clone(),
                            byte_range: range,
                            source,
                        });
                    }
                } else if let Some(status) = msg.status {
                    fields.push(FieldSpan {
                        name: "Status".to_string(),
                        value: msg.summary_line(),
                        byte_range: range,
                        source,
                    });
                    let _ = status;
                }

                for (qk, qv) in msg.query_params.iter().take(6) {
                    fields.push(FieldSpan {
                        name: format!("Query · {qk}"),
                        value: qv.clone(),
                        byte_range: range,
                        source,
                    });
                }

                for (hk, hv) in msg.headers.iter().take(12) {
                    if hk.starts_with(':') {
                        continue;
                    }
                    fields.push(FieldSpan {
                        name: hk.clone(),
                        value: hv.clone(),
                        byte_range: range,
                        source,
                    });
                }

                if msg.raw_body_len > 0 || !msg.decoded_body_bytes.is_empty() {
                    let mut desc = format!(
                        "{} · {} B",
                        msg.payload.kind_label(),
                        msg.decoded_body_bytes.len()
                    );
                    if msg.was_chunked {
                        desc.push_str(" (chunked)");
                    }
                    if let Some(ref enc) = msg.content_encoding {
                        desc.push_str(&format!(" [{enc} {} B → {} B]", msg.raw_body_len, msg.decoded_body_bytes.len()));
                    }
                    fields.push(FieldSpan {
                        name: "Decoded Body".to_string(),
                        value: desc,
                        byte_range: range,
                        source,
                    });
                }

                layers.push(LayerNode {
                    level: LayerLevel::L7,
                    title,
                    byte_range: range,
                    source,
                    fields,
                });
            }
        }

        // 2. HTTP/2 frame details for this packet (SETTINGS, WINDOW_UPDATE, RST_STREAM, GOAWAY, DATA...)
        let pkt_frames: Vec<&H2FrameSummary> = self
            .h2_frames
            .iter()
            .filter(|f| f.packet_ids.contains(&pid))
            .collect();
        if !pkt_frames.is_empty() {
            let fields: Vec<FieldSpan> = pkt_frames
                .iter()
                .take(12)
                .map(|f| FieldSpan {
                    name: format!("{} [Stream #{}]", f.frame_type_name, f.stream_id),
                    value: if f.detail.is_empty() {
                        format!("{} B (flags=0x{:02x})", f.payload_len, f.flags)
                    } else {
                        f.detail.clone()
                    },
                    byte_range: ByteRange::new(f.stream_range.0, f.stream_range.1),
                    source,
                })
                .collect();
            let first = pkt_frames[0].stream_range.0;
            let last = pkt_frames.last().map(|f| f.stream_range.1).unwrap_or(first);
            layers.push(LayerNode {
                level: LayerLevel::L7,
                title: format!("HTTP/2 Frames ({})", pkt_frames.len()),
                byte_range: ByteRange::new(first, last),
                source,
                fields,
            });
        }

        layers
    }

    /// Builds the structured [`PacketPayloadInspect`] card data for the selected packet.
    pub fn packet_payload_for(&self, pkt: &DecodedPacket) -> Option<PacketPayloadInspect> {
        if let Some((tx, msg)) = self.message_for_packet(pkt.id) {
            let mut badges = Vec::new();
            if let Some(cipher) = self.decrypted_cipher {
                badges.push(format!("已解密 · {cipher}"));
            }
            badges.push(msg.version.label());
            if msg.packet_ids.len() > 1 {
                badges.push(format!("重组 {} 段", msg.packet_ids.len()));
            }
            if msg.was_chunked {
                badges.push("chunked".to_string());
            }
            if let Some(ref enc) = msg.content_encoding {
                badges.push(format!(
                    "{enc} {} → {}",
                    format_byte_size(msg.raw_body_len),
                    format_byte_size(msg.decoded_body_bytes.len())
                ));
            }
            if msg.payload != DecodedPayload::Empty {
                badges.push(msg.payload.kind_label().to_string());
            }

            let raw_text = if !msg.decoded_body_bytes.is_empty() {
                Some(String::from_utf8_lossy(&msg.decoded_body_bytes).into_owned())
            } else {
                None
            };
            let default_scheme = if self.is_decrypted_stream { "https" } else { "http" };
            let curl = tx
                .request
                .as_ref()
                .and_then(|r| r.to_curl(default_scheme));

            return Some(PacketPayloadInspect {
                title: format!(
                    "{} · {}",
                    if msg.is_request { "Request" } else { "Response" },
                    msg.summary_line()
                ),
                badges,
                headers: msg.headers.clone(),
                query_params: msg.query_params.clone(),
                payload: msg.payload.clone(),
                raw_text,
                transaction_json: Some(tx.to_pretty_json()),
                note: msg.decompression_error.clone(),
                curl,
            });
        }

        // Non-HTTP decrypted TLS/TLCP payload (e.g. raw JSON/text/binary over TLS)
        if let Some(plain) = self.decrypted_by_packet.get(&pkt.id)
            && !plain.is_empty()
        {
            let payload = decode_payload(plain, None);
            let mut badges = Vec::new();
            if let Some(cipher) = self.decrypted_cipher {
                badges.push(format!("已解密 · {cipher}"));
            }
            badges.push(payload.kind_label().to_string());
            badges.push(format_byte_size(plain.len()));
            return Some(PacketPayloadInspect {
                title: "已解密应用载荷 (Decrypted Payload)".to_string(),
                badges,
                headers: Vec::new(),
                query_params: Vec::new(),
                payload,
                raw_text: Some(String::from_utf8_lossy(plain).into_owned()),
                transaction_json: None,
                note: None,
                curl: None,
            });
        }

        // Fallback: cleartext non-HTTP L7 payload inside a single frame (e.g. raw JSON/text TCP/UDP)
        let l7 = pkt.layers.iter().find(|l| l.level == LayerLevel::L7)?;
        let start = l7.byte_range.start;
        let end = l7.byte_range.end.min(pkt.raw_bytes.len());
        if start >= end {
            return None;
        }
        let slice = &pkt.raw_bytes[start..end];
        let payload = decode_payload(slice, None);
        if matches!(payload, DecodedPayload::Empty | DecodedPayload::Binary { .. }) {
            return None;
        }
        Some(PacketPayloadInspect {
            title: format!("载荷解析 ({})", l7.title),
            badges: vec![
                payload.kind_label().to_string(),
                format_byte_size(slice.len()),
            ],
            headers: Vec::new(),
            query_params: Vec::new(),
            payload,
            raw_text: std::str::from_utf8(slice).ok().map(str::to_string),
            transaction_json: None,
            note: None,
            curl: pkt.curl.clone(),
        })
    }

    /// Formats a compact, redacted HTTP/payload summary for the AI troubleshooting assistant.
    pub fn ai_transactions_digest(&self, redactor: &SecretRedactor, max_txs: usize) -> String {
        if self.transactions.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for tx in self.transactions.iter().take(max_txs) {
            out.push_str(&format!(
                "  [{} #{}: {}]\n",
                tx.version.label(),
                tx.index + 1,
                redactor.redact_text(&tx.title())
            ));
            if let Some(ref req) = tx.request {
                if let Some(body) = req.payload.formatted_text() {
                    let clipped = clip_chars(&redactor.redact_text(&body), 600);
                    out.push_str(&format!("    req_body({}): {clipped}\n", req.payload.kind_label()));
                }
            }
            if let Some(ref resp) = tx.response {
                if let Some(body) = resp.payload.formatted_text() {
                    let clipped = clip_chars(&redactor.redact_text(&body), 800);
                    out.push_str(&format!("    resp_body({}): {clipped}\n", resp.payload.kind_label()));
                }
            }
        }
        out
    }
}

/// Runs TCP stream reassembly + TLS/TLCP recursive L7 dissection (`HTTP/2` / `HTTP/1.1` / payload)
/// for the given `flow` and optional `tls_decrypted` result.
pub fn analyze_flow_deep(
    flow: &FlowChain,
    tls_decrypted: Option<&TlsDecryptResult>,
) -> FlowDeepAnalysis {
    let has_decrypted = tls_decrypted.is_some_and(|r| r.decrypted_count > 0);
    if has_decrypted && let Some(dec) = tls_decrypted {
        let mut outbound = ReassembledStream {
            direction: Some(Direction::Outbound),
            ..ReassembledStream::default()
        };
        let mut inbound = ReassembledStream {
            direction: Some(Direction::Inbound),
            ..ReassembledStream::default()
        };
        let mut alpn_h2 = false;

        for st in &flow.stages {
            for pkt in &st.packets {
                if !alpn_h2 {
                    alpn_h2 = packet_mentions_h2_alpn(pkt);
                }
                let Some(plain) = dec.by_packet.get(&pkt.id) else {
                    continue;
                };
                if plain.is_empty() {
                    continue;
                }
                let target = if pkt.direction == Direction::Inbound {
                    &mut inbound
                } else {
                    &mut outbound
                };
                let start = target.bytes.len();
                target.bytes.extend_from_slice(plain);
                let end = target.bytes.len();
                target.segments.push(StreamSegment {
                    packet_id: pkt.id,
                    frame_no: pkt.frame_no,
                    timestamp_ns: pkt.timestamp_ns,
                    stream_start: start,
                    stream_end: end,
                    frame_offset: 0,
                });
            }
        }

        let (transactions, h2_frames) =
            dissect_http_pair(&outbound, &inbound, "https", alpn_h2);

        return FlowDeepAnalysis {
            decrypted_cipher: Some(dec.cipher_name),
            is_decrypted_stream: true,
            outbound_stream: outbound,
            inbound_stream: inbound,
            transactions,
            h2_frames,
            decrypted_by_packet: dec.by_packet.clone(),
        };
    }

    // Cleartext TCP stream reassembly + HTTP/2 (h2c) / HTTP/1.1 dissection
    let tcp_streams = reassemble_tcp_flow(flow);
    let (transactions, h2_frames) =
        dissect_http_pair(&tcp_streams.outbound, &tcp_streams.inbound, "http", false);

    FlowDeepAnalysis {
        decrypted_cipher: None,
        is_decrypted_stream: false,
        outbound_stream: tcp_streams.outbound,
        inbound_stream: tcp_streams.inbound,
        transactions,
        h2_frames,
        decrypted_by_packet: HashMap::new(),
    }
}

fn dissect_http_pair(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    default_scheme: &str,
    hint_h2: bool,
) -> (Vec<HttpTransaction>, Vec<H2FrameSummary>) {
    if looks_like_http2(&outbound.bytes)
        || looks_like_http2(&inbound.bytes)
        || (hint_h2 && !looks_like_http1(&outbound.bytes) && !looks_like_http1(&inbound.bytes))
    {
        let h2 = dissect_http2_streams(outbound, inbound, default_scheme);
        if !h2.transactions.is_empty() || !h2.frames.is_empty() {
            return (h2.transactions, h2.frames);
        }
    }
    if looks_like_http1(&outbound.bytes) || looks_like_http1(&inbound.bytes) {
        let txs = dissect_http1_streams(outbound, inbound, default_scheme);
        return (txs, Vec::new());
    }
    (Vec::new(), Vec::new())
}

fn packet_mentions_h2_alpn(pkt: &DecodedPacket) -> bool {
    pkt.layers.iter().any(|l| {
        l.level == LayerLevel::L7
            && l.fields.iter().any(|f| {
                f.name.eq_ignore_ascii_case("ALPN")
                    && f.value
                        .split(',')
                        .any(|item| item.trim().eq_ignore_ascii_case("h2"))
            })
    })
}

fn format_byte_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use wirefin_core::{
        AppProto, Endpoint, FlowId, FlowKey, FlowStage, Severity, StageId, StageKind,
        TransportProto,
    };
    use wirefin_protocol::{HTTP2_CLIENT_PREFACE, huffman_encode};

    use super::*;

    fn make_flow_packet(
        id: u64,
        dir: Direction,
        seq: u32,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> DecodedPacket {
        // Minimal synthetic frame: 54-byte dummy L2-L4 + payload
        let mut raw = vec![0u8; 54];
        raw.extend_from_slice(payload);
        DecodedPacket {
            id: PacketId(id),
            frame_no: id,
            timestamp_ns: id * 10_000_000,
            rel_ns: id * 10_000_000,
            delta_prev_ns: 10_000_000,
            wire_len: raw.len() as u32,
            direction: dir,
            summary: String::new(),
            pair_id: None,
            layers: vec![LayerNode {
                level: LayerLevel::L4,
                title: "TCP".to_string(),
                byte_range: ByteRange::new(34, 54),
                source: ByteSource::Frame,
                fields: vec![
                    FieldSpan {
                        name: "Source Port".to_string(),
                        value: sport.to_string(),
                        byte_range: ByteRange::new(34, 36),
                        source: ByteSource::Frame,
                    },
                    FieldSpan {
                        name: "Destination Port".to_string(),
                        value: dport.to_string(),
                        byte_range: ByteRange::new(36, 38),
                        source: ByteSource::Frame,
                    },
                    FieldSpan {
                        name: "Sequence".to_string(),
                        value: seq.to_string(),
                        byte_range: ByteRange::new(38, 42),
                        source: ByteSource::Frame,
                    },
                ],
            }],
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from(raw),
        }
    }

    fn wrap_flow(app_proto: AppProto, packets: Vec<DecodedPacket>) -> FlowChain {
        FlowChain {
            id: FlowId(1),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    port: 54321,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port: 443,
                },
            },
            app_proto,
            service_name: "api.example.com".to_string(),
            title: "api.example.com".to_string(),
            process: None,
            severity: Severity::Ok,
            flag_text: None,
            start_ns: 0,
            end_ns: 100_000_000,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::DataTransfer,
                title: "Data".to_string(),
                start_ns: 0,
                end_ns: 100_000_000,
                packets,
                break_event: None,
            }],
            ai_summary: String::new(),
        }
    }

    #[test]
    fn reassembles_cleartext_chunked_gzip_http1_and_exports_json() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"ok":true,"latency_ms":18}"#).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let req = b"POST /v1/check?env=prod HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"service\":\"pay\"}";
        let resp_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n{:x}\r\n",
            gz_bytes.len()
        );
        let mut resp_full = resp_hdr.into_bytes();
        resp_full.extend_from_slice(&gz_bytes);
        resp_full.extend_from_slice(b"\r\n0\r\n\r\n");

        // Split response across two TCP segments to verify cross-packet reassembly
        let mid = resp_full.len() / 2;
        let flow = wrap_flow(
            AppProto::Http1,
            vec![
                make_flow_packet(1, Direction::Outbound, 1000, 54321, 80, req),
                make_flow_packet(2, Direction::Inbound, 5000, 80, 54321, &resp_full[..mid]),
                make_flow_packet(
                    3,
                    Direction::Inbound,
                    5000 + mid as u32,
                    80,
                    54321,
                    &resp_full[mid..],
                ),
            ],
        );

        let deep = analyze_flow_deep(&flow, None);
        assert_eq!(deep.transactions.len(), 1);
        let inspect = deep
            .packet_payload_for(&flow.stages[0].packets[2])
            .expect("response payload inspect");
        assert!(matches!(inspect.payload, DecodedPayload::Json { .. }));
        let tx_json = inspect.transaction_json.expect("tx json");
        assert!(tx_json.contains("\"latency_ms\": 18"));
        assert!(tx_json.contains("\"service\": \"pay\""));
        assert!(inspect.curl.as_deref().unwrap().contains("--data-raw"));
    }

    #[test]
    fn recursively_dissects_decrypted_tls_into_http2_json() {
        let mut h2_req = Vec::from(HTTP2_CLIENT_PREFACE);
        // HEADERS frame on stream 1: :method GET (0x82), :scheme https (0x87), :path / (0x84)
        let req_hpack = vec![0x82, 0x87, 0x84];
        h2_req.extend_from_slice(&[0, 0, req_hpack.len() as u8, 0x01, 0x05, 0, 0, 0, 1]);
        h2_req.extend_from_slice(&req_hpack);

        // Server HEADERS on stream 1: :status 200 (0x88) + content-type: application/json
        let mut resp_hpack = vec![0x88];
        let ct_huff = huffman_encode(b"application/json");
        resp_hpack.push(0x0f); // literal without indexing, index 31 (content-type)
        resp_hpack.push(31 - 15);
        resp_hpack.push(0x80 | (ct_huff.len() as u8));
        resp_hpack.extend_from_slice(&ct_huff);

        let body = br#"{"status":"healthy","nodes":3}"#;
        let mut h2_resp = Vec::new();
        h2_resp.extend_from_slice(&[0, 0, resp_hpack.len() as u8, 0x01, 0x04, 0, 0, 0, 1]);
        h2_resp.extend_from_slice(&resp_hpack);
        h2_resp.extend_from_slice(&[0, 0, body.len() as u8, 0x00, 0x01, 0, 0, 0, 1]);
        h2_resp.extend_from_slice(body);

        let p1 = make_flow_packet(1, Direction::Outbound, 100, 54321, 443, b"encrypted-req");
        let p2 = make_flow_packet(2, Direction::Inbound, 200, 443, 54321, b"encrypted-resp");
        let flow = wrap_flow(AppProto::Https, vec![p1, p2]);

        let mut by_packet = HashMap::new();
        by_packet.insert(PacketId(1), h2_req);
        by_packet.insert(PacketId(2), h2_resp);
        let dec = TlsDecryptResult {
            client_random: "aa".repeat(32),
            cipher_name: "TLS_AES_128_GCM_SHA256",
            decrypted_count: 2,
            failed_count: 0,
            by_packet,
        };

        let deep = analyze_flow_deep(&flow, Some(&dec));
        assert!(deep.is_decrypted_stream);
        assert_eq!(deep.transactions.len(), 1);
        assert_eq!(
            deep.transactions[0].version,
            HttpVersion::Http2 { stream_id: 1 }
        );
        let extra = deep.extra_layers_for_packet(PacketId(2));
        assert!(extra.iter().any(|l| l.title.contains("HTTP/2")));
        let inspect = deep
            .packet_payload_for(&flow.stages[0].packets[1])
            .expect("h2 payload");
        assert!(matches!(inspect.payload, DecodedPayload::Json { .. }));
        assert!(
            inspect
                .transaction_json
                .as_deref()
                .unwrap()
                .contains("\"nodes\": 3")
        );
    }
}
