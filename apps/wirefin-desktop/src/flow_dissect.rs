//! Flow-level deep dissection bridge: combines TCP stream reassembly, TLS/TLCP decryption,
//! recursive HTTP/1.1 & HTTP/2 (HPACK) parsing, and structured payload inspection for the UI & AI.

use std::collections::HashMap;

use wirefin_ai::SecretRedactor;
use wirefin_core::{
    AppProto, ByteRange, ByteSource, DecodedPacket, Direction, Endpoint, FieldSpan, FlowChain,
    FlowId, LayerLevel, LayerNode, PacketId, StageKind,
};
use wirefin_protocol::{
    DecodedPayload, H2FrameSummary, HttpMessage, HttpTransaction, ProtocolKind,
    ProtocolMessageSide, ProtocolTransaction, ReassembledStream, StreamSegment, TxSeverity,
    decode_payload, dissect_protocol_streams, extract_tcp_segment_info, reassemble_flow_streams,
};

use crate::tls_decrypt::TlsDecryptResult;

/// Semantic role of a packet inside an HTTP/1.1 or HTTP/2 transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketTxRole {
    RequestHead { tx_index: usize },
    RequestCont { tx_index: usize },
    ResponseHead { tx_index: usize },
    ResponseCont { tx_index: usize },
}

/// Lightweight flow-level summary for the left-hand Flows list badges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowListMeta {
    pub http_req_count: usize,
    pub worst_http_status: Option<u16>,
}

/// Rich structured payload view derived for a selected packet or transaction in the Packet Inspector.
#[derive(Debug, Clone)]
pub struct PacketPayloadInspect {
    /// Human-readable title (e.g. `"Request · POST /api/orders"` or `"Response · HTTP/1.1 200 OK"`).
    pub title: String,
    /// Protocol/encoding metadata chips (e.g. `["已解密 · TLS_AES_128_GCM_SHA256", "HTTP/1.1", "gzip 1.2KB → 5.4KB", "JSON"]`).
    pub badges: Vec<String>,
    /// HTTP headers (request or response), if applicable.
    pub headers: Vec<(String, String)>,
    /// Decoded URL query parameters, if applicable.
    pub query_params: Vec<(String, String)>,
    /// Structured decoded body (JSON / Form / Multipart / Text / Binary / Empty).
    pub payload: DecodedPayload,
    /// Raw UTF-8 text view of the decoded body (for "原始文本" tab).
    pub raw_text: Option<String>,
    /// Complete paired HTTP Request + Response formatted as clean JSON (for "事务 JSON" tab).
    pub transaction_json: Option<String>,
    /// Optional decompression warning (e.g. unsupported `br` encoding).
    pub note: Option<String>,
    /// Enhanced cURL command (including `-d` body when available).
    pub curl: Option<String>,
    /// Owning transaction index in `FlowDeepAnalysis::transactions`, if HTTP.
    pub tx_index: Option<usize>,
    /// Whether this view currently displays the Request (`Some(true)`) or Response (`Some(false)`) side.
    pub is_request_side: Option<bool>,
    /// Whether the owning transaction has a Request side.
    pub has_request: bool,
    /// Whether the owning transaction has a Response side.
    pub has_response: bool,
    /// HTTP status code of the owning transaction's response, if present.
    pub tx_status: Option<u16>,
    /// Protocol-agnostic status/outcome label (e.g. `"200"`, `"0 OK"`, `"13 INTERNAL"`, `"ERR 1062"`, `"ORA-00942"`).
    pub tx_status_label: Option<String>,
    /// Total duration of the owning transaction in nanoseconds, if known.
    pub tx_duration_ns: Option<u64>,
    /// First packet ID of the Request side (for jumping in timeline).
    pub req_first_pkt: Option<PacketId>,
    /// First packet ID of the Response side (for jumping in timeline).
    pub resp_first_pkt: Option<PacketId>,
}

/// Complete deep-dissection output for a single `FlowChain`.
#[derive(Debug, Clone, Default)]
pub struct FlowDeepAnalysis {
    pub decrypted_cipher: Option<&'static str>,
    pub is_decrypted_stream: bool,
    pub detected_protocol: Option<ProtocolKind>,
    pub outbound_stream: ReassembledStream,
    pub inbound_stream: ReassembledStream,
    /// Unified decoded transactions across HTTP/1.1, HTTP/2, gRPC, WebSocket, Redis, MySQL, PostgreSQL, Kafka, and Oracle.
    pub protocol_txs: Vec<ProtocolTransaction>,
    /// Native HTTP/1.1 & HTTP/2 transactions (preserved for HTTP-specific layer & test compatibility).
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

    /// Finds the unified [`ProtocolTransaction`] and directional side (`is_request`) matching `pid`.
    pub fn protocol_side_for_packet(
        &self,
        pid: PacketId,
    ) -> Option<(&ProtocolTransaction, &ProtocolMessageSide, bool)> {
        for tx in &self.protocol_txs {
            if let Some(ref req) = tx.request
                && req.packet_ids.contains(&pid)
            {
                return Some((tx, req, true));
            }
            if let Some(ref resp) = tx.response
                && resp.packet_ids.contains(&pid)
            {
                return Some((tx, resp, false));
            }
        }
        None
    }

    /// Returns the semantic role of `pid` inside its L7 transaction (head vs body continuation).
    pub fn packet_tx_role(&self, pid: PacketId) -> Option<PacketTxRole> {
        for tx in &self.protocol_txs {
            if let Some(ref req) = tx.request
                && let Some(pos) = req.packet_ids.iter().position(|&id| id == pid)
            {
                return Some(if pos == 0 {
                    PacketTxRole::RequestHead { tx_index: tx.index }
                } else {
                    PacketTxRole::RequestCont { tx_index: tx.index }
                });
            }
            if let Some(ref resp) = tx.response
                && let Some(pos) = resp.packet_ids.iter().position(|&id| id == pid)
            {
                return Some(if pos == 0 {
                    PacketTxRole::ResponseHead { tx_index: tx.index }
                } else {
                    PacketTxRole::ResponseCont { tx_index: tx.index }
                });
            }
        }
        None
    }

    /// Returns the reassembled or decrypted bytes relevant to `pid` for the Hex multi-source tabs.
    pub fn reassembled_bytes_for_packet(&self, pkt: &DecodedPacket) -> Option<(&[u8], String)> {
        if let Some((_tx, side, is_req)) = self.protocol_side_for_packet(pkt.id) {
            let stream = if self
                .outbound_stream
                .segments
                .iter()
                .any(|seg| seg.packet_id == pkt.id)
            {
                &self.outbound_stream
            } else if self
                .inbound_stream
                .segments
                .iter()
                .any(|seg| seg.packet_id == pkt.id)
            {
                &self.inbound_stream
            } else if is_req {
                &self.outbound_stream
            } else {
                &self.inbound_stream
            };
            let (s, e) = side.stream_range;
            if e > s && e <= stream.bytes.len() {
                let label = format!(
                    "{} ({} B · {} 段)",
                    side.summary,
                    e - s,
                    side.packet_ids.len()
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
            let is_multi_or_decrypted = self.is_decrypted_stream
                || matches!(msg.version, wirefin_protocol::HttpVersion::Http2 { .. })
                || msg.packet_ids.len() > 1
                || msg.was_chunked
                || msg.content_encoding.is_some();
            if is_multi_or_decrypted {
                let role = if msg.is_request {
                    "Request"
                } else {
                    "Response"
                };
                let title = if self.is_decrypted_stream {
                    format!("{} {} (已解密)", msg.version.label(), role)
                } else {
                    format!("{} {}", msg.version.label(), role)
                };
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
                        desc.push_str(&format!(
                            " [{enc} {} B → {} B]",
                            msg.raw_body_len,
                            msg.decoded_body_bytes.len()
                        ));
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

        // 3. Synthetic L7 layer for non-HTTP protocols (gRPC, WebSocket, SIP, Redis, MySQL, PG, Kafka, Oracle).
        // For cleartext single-frame SIP packets, frame-level L7 SIP + SDP layers already expose exact Hex spans.
        if let Some((tx, side, _is_req)) = self.protocol_side_for_packet(pid)
            && !matches!(tx.kind, ProtocolKind::Http1 | ProtocolKind::Http2)
            && (tx.kind != ProtocolKind::Sip
                || self.is_decrypted_stream
                || side.packet_ids.len() > 1)
        {
            let (s, e) = side.stream_range;
            let range = ByteRange::new(s, e);
            let mut fields = vec![
                FieldSpan {
                    name: "Operation".to_string(),
                    value: format!("{} {}", tx.operation, tx.target),
                    byte_range: range,
                    source,
                },
                FieldSpan {
                    name: "Status".to_string(),
                    value: tx.status_text.clone(),
                    byte_range: range,
                    source,
                },
            ];
            if let Some(ref err) = tx.error_detail {
                fields.push(FieldSpan {
                    name: "Error".to_string(),
                    value: err.clone(),
                    byte_range: range,
                    source,
                });
            }
            for (k, v) in side.metadata.iter().take(12) {
                fields.push(FieldSpan {
                    name: k.clone(),
                    value: v.clone(),
                    byte_range: range,
                    source,
                });
            }
            let title = if self.is_decrypted_stream {
                format!("{} {} (已解密)", tx.kind.label(), side.label)
            } else {
                format!("{} {}", tx.kind.label(), side.label)
            };
            layers.push(LayerNode {
                level: LayerLevel::L7,
                title,
                byte_range: range,
                source,
                fields,
            });
        }

        layers
    }

    /// Builds a [`PacketPayloadInspect`] from a unified [`ProtocolTransaction`] & directional side.
    fn inspect_protocol_side(
        &self,
        tx: &ProtocolTransaction,
        side: &ProtocolMessageSide,
        is_req: bool,
    ) -> PacketPayloadInspect {
        let mut badges = Vec::new();
        if let Some(cipher) = self.decrypted_cipher {
            badges.push(format!("已解密 · {cipher}"));
        }
        badges.push(tx.kind.label().to_string());
        for b in &tx.badges {
            if !badges.iter().any(|x| x == b) {
                badges.push(b.clone());
            }
        }
        if side.payload != DecodedPayload::Empty {
            let kl = side.payload.kind_label().to_string();
            if !badges.iter().any(|x| x == &kl) {
                badges.push(kl);
            }
        }
        if tx.severity == TxSeverity::Error && !tx.status_text.is_empty() {
            let err_b = tx.status_text.clone();
            if !badges.iter().any(|x| x == &err_b) {
                badges.push(err_b);
            }
        }

        let tx_status_u16 = tx.status_text.parse::<u16>().ok();
        let tx_status_label =
            (!tx.status_text.is_empty() && tx.status_text != "…").then(|| tx.status_text.clone());

        PacketPayloadInspect {
            title: format!("{} · {}", side.label, side.summary),
            badges,
            headers: side.metadata.clone(),
            query_params: side.query_params.clone(),
            payload: side.payload.clone(),
            raw_text: side.raw_text.clone(),
            transaction_json: Some(tx.to_pretty_json()),
            note: side.note.clone().or_else(|| tx.error_detail.clone()),
            curl: tx.curl.clone(),
            tx_index: Some(tx.index),
            is_request_side: Some(is_req),
            has_request: tx.request.is_some(),
            has_response: tx.response.is_some(),
            tx_status: tx_status_u16,
            tx_status_label,
            tx_duration_ns: tx.duration_ns,
            req_first_pkt: tx
                .request
                .as_ref()
                .and_then(|r| r.packet_ids.first().copied()),
            resp_first_pkt: tx
                .response
                .as_ref()
                .and_then(|r| r.packet_ids.first().copied()),
        }
    }

    /// Builds a [`PacketPayloadInspect`] directly for a transaction index (for the Transaction view).
    pub fn transaction_payload_for(
        &self,
        tx_index: usize,
        side_override: Option<bool>,
    ) -> Option<PacketPayloadInspect> {
        let tx = self.protocol_txs.get(tx_index)?;
        let (side, is_req) = match side_override {
            Some(true) => tx
                .request
                .as_ref()
                .map(|s| (s, true))
                .or_else(|| tx.response.as_ref().map(|s| (s, false)))?,
            Some(false) => tx
                .response
                .as_ref()
                .map(|s| (s, false))
                .or_else(|| tx.request.as_ref().map(|s| (s, true)))?,
            None => tx
                .response
                .as_ref()
                .map(|s| (s, false))
                .or_else(|| tx.request.as_ref().map(|s| (s, true)))?,
        };
        Some(self.inspect_protocol_side(tx, side, is_req))
    }

    /// Builds the structured [`PacketPayloadInspect`] card data for the selected packet,
    /// optionally overriding the viewed side (`Some(true)` = Request, `Some(false)` = Response).
    pub fn packet_payload_for_side(
        &self,
        pkt: &DecodedPacket,
        side_override: Option<bool>,
    ) -> Option<PacketPayloadInspect> {
        if let Some((tx, default_side, default_is_req)) = self.protocol_side_for_packet(pkt.id) {
            let (chosen, is_req) = match side_override {
                Some(true) => tx
                    .request
                    .as_ref()
                    .map(|s| (s, true))
                    .unwrap_or((default_side, default_is_req)),
                Some(false) => tx
                    .response
                    .as_ref()
                    .map(|s| (s, false))
                    .unwrap_or((default_side, default_is_req)),
                None => (default_side, default_is_req),
            };
            return Some(self.inspect_protocol_side(tx, chosen, is_req));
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
                tx_index: None,
                is_request_side: None,
                has_request: false,
                has_response: false,
                tx_status: None,
                tx_status_label: None,
                tx_duration_ns: None,
                req_first_pkt: None,
                resp_first_pkt: None,
            });
        }

        // Fallback: cleartext non-HTTP L7 payload inside a single frame (e.g. raw JSON/text TCP/UDP).
        // Pick the widest L7 layer so composite stacks like `[L7 SDP, L7 SIP]` cover the whole payload.
        let l7 = pkt
            .layers
            .iter()
            .filter(|l| l.level == LayerLevel::L7)
            .max_by_key(|l| l.byte_range.len())?;
        let start = l7.byte_range.start;
        let end = l7.byte_range.end.min(pkt.raw_bytes.len());
        if start >= end {
            return None;
        }
        let slice = &pkt.raw_bytes[start..end];
        let payload = decode_payload(slice, None);
        if matches!(
            payload,
            DecodedPayload::Empty | DecodedPayload::Binary { .. }
        ) {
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
            tx_index: None,
            is_request_side: None,
            has_request: false,
            has_response: false,
            tx_status: None,
            tx_status_label: None,
            tx_duration_ns: None,
            req_first_pkt: None,
            resp_first_pkt: None,
        })
    }

    /// Builds the structured [`PacketPayloadInspect`] card data for the selected packet.
    pub fn packet_payload_for(&self, pkt: &DecodedPacket) -> Option<PacketPayloadInspect> {
        self.packet_payload_for_side(pkt, None)
    }

    /// Formats a rich, redacted protocol transaction summary for the AI troubleshooting assistant.
    pub fn ai_transactions_digest(&self, redactor: &SecretRedactor, max_txs: usize) -> String {
        if self.protocol_txs.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for tx in self.protocol_txs.iter().take(max_txs) {
            let dur = tx
                .duration_ns
                .map(|ns| format!(" · {:.1}ms", ns as f64 / 1_000_000.0))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [{} {}: {}{dur}]\n",
                tx.kind.label(),
                tx.tag,
                redactor.redact_text(&tx.title())
            ));
            if let Some(ref err) = tx.error_detail {
                out.push_str(&format!("    error: {}\n", redactor.redact_text(err)));
            }
            if let Some(ref req) = tx.request {
                if !req.metadata.is_empty() {
                    let meta: Vec<String> = req
                        .metadata
                        .iter()
                        .take(6)
                        .map(|(k, v)| format!("{k}={}", redactor.redact_header(k, v)))
                        .collect();
                    out.push_str(&format!("    req_meta: {}\n", meta.join("; ")));
                }
                if let Some(body) = req.payload.formatted_text() {
                    let clipped = clip_chars(&redactor.redact_text(&body), 1000);
                    out.push_str(&format!(
                        "    req_body({}): {clipped}\n",
                        req.payload.kind_label()
                    ));
                }
            }
            if let Some(ref resp) = tx.response {
                if !resp.metadata.is_empty() {
                    let meta: Vec<String> = resp
                        .metadata
                        .iter()
                        .take(6)
                        .map(|(k, v)| format!("{k}={}", redactor.redact_header(k, v)))
                        .collect();
                    out.push_str(&format!("    resp_meta: {}\n", meta.join("; ")));
                }
                if let Some(body) = resp.payload.formatted_text() {
                    let clipped = clip_chars(&redactor.redact_text(&body), 1400);
                    out.push_str(&format!(
                        "    resp_body({}): {clipped}\n",
                        resp.payload.kind_label()
                    ));
                }
            }
        }
        if self.protocol_txs.len() > max_txs {
            out.push_str(&format!(
                "  … (+{} more transactions; use get_flow_transactions to inspect all)\n",
                self.protocol_txs.len() - max_txs
            ));
        }
        out
    }
}

/// Runs TCP stream reassembly + TLS/TLCP recursive L7 dissection across HTTP/1.1, HTTP/2, gRPC,
/// WebSocket, Redis, MySQL, PostgreSQL, Kafka, and Oracle for the given `flow`.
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

        let dissected = dissect_protocol_streams(&outbound, &inbound, "https", alpn_h2);

        return FlowDeepAnalysis {
            decrypted_cipher: Some(dec.cipher_name),
            is_decrypted_stream: true,
            detected_protocol: dissected.detected_protocol,
            outbound_stream: outbound,
            inbound_stream: inbound,
            protocol_txs: dissected.transactions,
            transactions: dissected.http_transactions,
            h2_frames: dissected.h2_frames,
            decrypted_by_packet: dec.by_packet.clone(),
        };
    }

    // Cleartext TCP/UDP stream/datagram reassembly + multi-protocol L7 dissection (including UDP SIP)
    let streams = reassemble_flow_streams(flow);
    let dissected = dissect_protocol_streams(&streams.outbound, &streams.inbound, "http", false);

    FlowDeepAnalysis {
        decrypted_cipher: None,
        is_decrypted_stream: false,
        detected_protocol: dissected.detected_protocol,
        outbound_stream: streams.outbound,
        inbound_stream: streams.inbound,
        protocol_txs: dissected.transactions,
        transactions: dissected.http_transactions,
        h2_frames: dissected.h2_frames,
        decrypted_by_packet: HashMap::new(),
    }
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

/// Returns `true` ONLY when `pkt` is a strict zero-payload pure TCP ACK (non-SYN/FIN/RST,
/// non-retransmission, no L7 layer, and byte-level TCP payload length == 0).
///
/// Full-MTU `[ACK]` segments carrying encrypted TLS/TCP continuation bytes (e.g. 1514B) have
/// non-zero TCP payload length and will NEVER be misclassified as pure ACKs.
pub fn is_pure_tcp_ack(pkt: &DecodedPacket) -> bool {
    if !matches!(pkt.direction, Direction::Outbound | Direction::Inbound) {
        return false;
    }
    if pkt.payload_preview.is_some() {
        return false;
    }
    if pkt.layers.iter().any(|l| l.level == LayerLevel::L7) {
        return false;
    }
    if !(pkt.summary.starts_with("TCP ") && pkt.summary.ends_with("[ACK]")) {
        return false;
    }
    match extract_tcp_segment_info(pkt) {
        Some((_, payload_range)) => payload_range.is_empty(),
        None => false,
    }
}

/// Resolves the true physical `(src, dst, is_from_client)` endpoints of `pkt` within `flow`,
/// accurately handling `Direction::Retransmission` and `Direction::Error` (e.g. RST) frames.
pub fn packet_endpoints(flow: &FlowChain, pkt: &DecodedPacket) -> (Endpoint, Endpoint, bool) {
    let sport = pkt.layers.iter().find_map(|l| {
        (l.level == LayerLevel::L4).then(|| {
            l.fields
                .iter()
                .find(|f| f.name == "Source Port")
                .and_then(|f| f.value.parse::<u16>().ok())
        })?
    });
    let sip = pkt.layers.iter().find_map(|l| {
        (l.level == LayerLevel::L3).then(|| {
            l.fields
                .iter()
                .find(|f| f.name == "Source IP")
                .map(|f| f.value.as_str())
        })?
    });

    let from_client = if let Some(sp) = sport {
        if flow.key.client.port != flow.key.server.port {
            sp == flow.key.client.port
        } else if let Some(ip_str) = sip {
            ip_str == flow.key.client.ip.to_string()
        } else {
            pkt.direction != Direction::Inbound
        }
    } else if let Some(ip_str) = sip {
        ip_str == flow.key.client.ip.to_string()
    } else {
        pkt.direction != Direction::Inbound
    };

    if from_client {
        (flow.key.client, flow.key.server, true)
    } else {
        (flow.key.server, flow.key.client, false)
    }
}

/// Formats human-readable `(src_label, dst_label, from_client)` for Frame Overview and tooltips:
/// - L2-only protocols (`IS-IS`, `LLDP`, `STP`): displays Ethernet `Source MAC` -> `Destination MAC`.
/// - Portless L3/IP protocols (`OSPF`, `VRRP`, `EIGRP`, `GRE`, `IPsec`, `PIM`, `ICMP`, `IGMP`, `ARP`):
///   displays bare IP addresses without a meaningless `:0` port suffix.
/// - TCP/UDP protocols: displays full `ip:port`.
pub fn packet_route_labels(flow: &FlowChain, pkt: &DecodedPacket) -> (String, String, bool) {
    let (src_ep, dst_ep, from_client) = packet_endpoints(flow, pkt);
    match flow.key.proto {
        wirefin_core::TransportProto::Isis | wirefin_core::TransportProto::L2(_) => {
            let l2_field = |name: &str| {
                pkt.layers.iter().find_map(|l| {
                    (l.level == LayerLevel::L2).then(|| {
                        l.fields
                            .iter()
                            .find(|f| f.name == name)
                            .map(|f| f.value.clone())
                    })?
                })
            };
            let smac = l2_field("Source MAC").unwrap_or_else(|| flow.service_name.clone());
            let dmac = l2_field("Destination MAC").unwrap_or_else(|| flow.app_proto.label().into());
            (smac, dmac, from_client)
        }
        wirefin_core::TransportProto::Tcp | wirefin_core::TransportProto::Udp => {
            (src_ep.to_string(), dst_ep.to_string(), from_client)
        }
        wirefin_core::TransportProto::Icmp
        | wirefin_core::TransportProto::Arp
        | wirefin_core::TransportProto::Other(_) => {
            (src_ep.ip.to_string(), dst_ep.ip.to_string(), from_client)
        }
    }
}

/// Computes lightweight HTTP/SIP request count & highest-severity status code for the left Flows list.
pub fn summarize_flow_meta(flow: &FlowChain) -> FlowListMeta {
    let mut http_req_count = 0usize;
    let mut worst_http_status: Option<u16> = None;

    for st in &flow.stages {
        if matches!(
            st.kind,
            StageKind::HttpExchange { .. } | StageKind::SipExchange { .. }
        ) {
            http_req_count += 1;
        }
        for pkt in &st.packets {
            for layer in pkt.layers.iter() {
                if layer.level != LayerLevel::L7 {
                    continue;
                }
                let is_http = layer.title.starts_with("HTTP");
                let is_sip = layer.title.starts_with("SIP");
                if !is_http && !is_sip {
                    continue;
                }
                for field in &layer.fields {
                    if field.name == "Status" {
                        let max_code = if is_sip { 699 } else { 599 };
                        if let Some(code) = field
                            .value
                            .split_whitespace()
                            .next()
                            .and_then(|tok| tok.parse::<u16>().ok())
                            .filter(|&c| (100..=max_code).contains(&c))
                        {
                            // Normal SIP 401/407 Digest auth challenges should not override a
                            // harder error or look like a fatal failure when a 2xx succeeds.
                            let is_sip_auth = is_sip && matches!(code, 401 | 407);
                            let code_rank = |c: u16, sip_auth: bool| -> u8 {
                                if c >= 500 || (is_sip && c == 408) {
                                    4
                                } else if c >= 400 && !sip_auth {
                                    3
                                } else if c >= 200 && c < 400 {
                                    2
                                } else if sip_auth {
                                    1
                                } else {
                                    0
                                }
                            };
                            let new_rank = code_rank(code, is_sip_auth);
                            worst_http_status = Some(match worst_http_status {
                                Some(prev) => {
                                    let prev_auth = is_sip && matches!(prev, 401 | 407);
                                    if code_rank(prev, prev_auth) > new_rank {
                                        prev
                                    } else {
                                        code
                                    }
                                }
                                None => code,
                            });
                        }
                    }
                }
            }
        }
    }

    FlowListMeta {
        http_req_count,
        worst_http_status,
    }
}

/// Extracts all distinct SIP `Call-ID` values observed in `flow`.
pub fn extract_sip_call_ids(flow: &FlowChain) -> Vec<String> {
    let mut call_ids = Vec::new();
    for st in &flow.stages {
        for pkt in &st.packets {
            for layer in pkt.layers.iter() {
                if layer.level != LayerLevel::L7 || !layer.title.starts_with("SIP") {
                    continue;
                }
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
    }
    call_ids
}

/// Finds all sibling SIP flows that share at least one SIP `Call-ID` with `target`
/// (correlating multi-leg dialogs across distinct UDP/TCP ports or proxy hops).
pub fn find_correlated_sip_flows(flows: &[FlowChain], target: &FlowChain) -> Vec<FlowId> {
    if target.app_proto != AppProto::Sip {
        return Vec::new();
    }
    let target_cids = extract_sip_call_ids(target);
    if target_cids.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for f in flows {
        if f.id == target.id || f.app_proto != AppProto::Sip {
            continue;
        }
        let other_cids = extract_sip_call_ids(f);
        if other_cids
            .iter()
            .any(|cid| target_cids.iter().any(|t| t == cid))
        {
            out.push(f.id);
        }
    }
    out
}

/// Extracts linked SIP signaling flow ID and Call-IDs recorded on an RTP/RTCP media flow.
pub fn extract_rtp_sip_links(flow: &FlowChain) -> (Option<FlowId>, Vec<String>) {
    let mut sip_flow_id: Option<FlowId> = None;
    let mut call_ids = Vec::new();
    for st in &flow.stages {
        for pkt in &st.packets {
            for layer in pkt.layers.iter() {
                if layer.level != LayerLevel::L7 {
                    continue;
                }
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
    }
    (sip_flow_id, call_ids)
}

/// Finds all RTP/RTCP/GB28181-PS media flows negotiated by `sip_flow`.
pub fn find_correlated_rtp_flows(flows: &[FlowChain], sip_flow: &FlowChain) -> Vec<FlowId> {
    if sip_flow.app_proto != AppProto::Sip {
        return Vec::new();
    }
    let sip_cids = extract_sip_call_ids(sip_flow);
    let mut out = Vec::new();
    for f in flows {
        if f.id == sip_flow.id || f.app_proto != AppProto::Rtp {
            continue;
        }
        let (linked_fid, rtp_cids) = extract_rtp_sip_links(f);
        let id_match = linked_fid == Some(sip_flow.id);
        let cid_match = rtp_cids
            .iter()
            .any(|cid| sip_cids.iter().any(|sc| sc == cid));
        if id_match || cid_match {
            out.push(f.id);
        }
    }
    out
}

/// Finds the parent SIP signaling flow that negotiated `rtp_flow`.
pub fn find_correlated_sip_for_rtp(flows: &[FlowChain], rtp_flow: &FlowChain) -> Option<FlowId> {
    if rtp_flow.app_proto != AppProto::Rtp {
        return None;
    }
    let (linked_fid, rtp_cids) = extract_rtp_sip_links(rtp_flow);
    if let Some(fid) = linked_fid
        && flows.iter().any(|f| f.id == fid)
    {
        return Some(fid);
    }
    if rtp_cids.is_empty() {
        return None;
    }
    flows.iter().find_map(|f| {
        if f.id == rtp_flow.id || f.app_proto != AppProto::Sip {
            return None;
        }
        let scids = extract_sip_call_ids(f);
        scids
            .iter()
            .any(|c| rtp_cids.iter().any(|rc| rc == c))
            .then_some(f.id)
    })
}

/// Extracts resolved IP addresses and queried domain names from a DNS flow.
fn dns_flow_domains_and_ips(flow: &FlowChain) -> (Vec<String>, Vec<String>) {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    if flow.app_proto != AppProto::Dns {
        return (domains, ips);
    }
    if !flow.service_name.is_empty() {
        domains.push(flow.service_name.to_ascii_lowercase());
    }
    for st in &flow.stages {
        for pkt in &st.packets {
            for layer in pkt.layers.iter() {
                if layer.level != LayerLevel::L7 {
                    continue;
                }
                for field in &layer.fields {
                    if field.name == "Query Name" {
                        let d = field.value.trim_end_matches('.').to_ascii_lowercase();
                        if !d.is_empty() && !domains.contains(&d) {
                            domains.push(d);
                        }
                    } else if field.name.starts_with("Answer (") {
                        let val = field.value.trim();
                        if !val.is_empty() && !ips.iter().any(|x| x == val) {
                            ips.push(val.to_string());
                        }
                    }
                }
            }
        }
    }
    (domains, ips)
}

/// Finds the closest preceding DNS flow that resolved `target`'s server IP or service domain.
pub fn find_correlated_dns_flow(flows: &[FlowChain], target: &FlowChain) -> Option<FlowId> {
    if target.app_proto == AppProto::Dns {
        return None;
    }
    let target_ip = target.key.server.ip.to_string();
    let target_host = target
        .service_name
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let has_domain = !target_host.is_empty() && target_host != target_ip;
    const MAX_DNS_LOOKBACK_NS: u64 = 300_000_000_000; // 5 min
    const MAX_DNS_AFTER_NS: u64 = 2_000_000_000; // 2 s clock tolerance

    let mut best: Option<(u8, u64, FlowId)> = None;
    for f in flows {
        if f.id == target.id || f.app_proto != AppProto::Dns {
            continue;
        }
        if f.start_ns > target.start_ns.saturating_add(MAX_DNS_AFTER_NS) {
            continue;
        }
        let delta = target.start_ns.saturating_sub(f.start_ns);
        if delta > MAX_DNS_LOOKBACK_NS {
            continue;
        }
        let (domains, ips) = dns_flow_domains_and_ips(f);
        let ip_match = ips.iter().any(|ip| ip == &target_ip);
        let domain_match = has_domain && domains.iter().any(|d| d == &target_host);
        let score = match (ip_match, domain_match) {
            (true, true) => 3,
            (true, false) => 2,
            (false, true) => 1,
            (false, false) => 0,
        };
        if score == 0 {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_score, best_delta, _)) => {
                score > best_score || (score == best_score && delta < best_delta)
            }
        };
        if replace {
            best = Some((score, delta, f.id));
        }
    }
    best.map(|(_, _, id)| id)
}

/// Reverse lookup: when a DNS flow is selected, returns the IDs of flows connecting to its resolved IPs/domains.
pub fn find_flows_using_dns(flows: &[FlowChain], dns_flow: &FlowChain) -> Vec<FlowId> {
    if dns_flow.app_proto != AppProto::Dns {
        return Vec::new();
    }
    let (domains, ips) = dns_flow_domains_and_ips(dns_flow);
    if domains.is_empty() && ips.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for f in flows {
        if f.id == dns_flow.id || f.app_proto == AppProto::Dns {
            continue;
        }
        let ip_str = f.key.server.ip.to_string();
        let host = f.service_name.trim_end_matches('.').to_ascii_lowercase();
        let matched = ips.iter().any(|ip| ip == &ip_str)
            || (!host.is_empty() && host != ip_str && domains.iter().any(|d| d == &host));
        if matched {
            out.push(f.id);
        }
    }
    out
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
            link_type: wirefin_core::LinkType::Ethernet,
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
            }]
            .into(),
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from(raw),
            capture_node: None,
        }
    }

    fn wrap_flow(app_proto: AppProto, packets: Vec<DecodedPacket>) -> FlowChain {
        FlowChain {
            iface: None,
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
            traces: Vec::new(),
            capture_node: None,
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
        assert!(!inspect.badges.iter().any(|b| b.contains("重组")));
        assert_eq!(inspect.is_request_side, Some(false));
        assert!(inspect.has_request && inspect.has_response);
        assert_eq!(inspect.tx_status, Some(200));
        // Switching side to Request on the Response packet returns the paired Request JSON!
        let req_side = deep
            .packet_payload_for_side(&flow.stages[0].packets[2], Some(true))
            .expect("paired request inspect");
        assert_eq!(req_side.is_request_side, Some(true));
        assert!(matches!(req_side.payload, DecodedPayload::Json { .. }));
        // Verify semantic roles for head & continuation packets
        assert_eq!(
            deep.packet_tx_role(PacketId(1)),
            Some(PacketTxRole::RequestHead { tx_index: 0 })
        );
        assert_eq!(
            deep.packet_tx_role(PacketId(2)),
            Some(PacketTxRole::ResponseHead { tx_index: 0 })
        );
        assert_eq!(
            deep.packet_tx_role(PacketId(3)),
            Some(PacketTxRole::ResponseCont { tx_index: 0 })
        );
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
            wirefin_protocol::HttpVersion::Http2 { stream_id: 1 }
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

    #[test]
    fn correlates_dns_flow_and_detects_pure_ack_and_endpoints() {
        let mut dns_pkt = make_flow_packet(10, Direction::Inbound, 0, 53, 51000, b"");
        std::sync::Arc::make_mut(&mut dns_pkt.layers).insert(
            0,
            LayerNode {
                level: LayerLevel::L7,
                title: "DNS (Response)".to_string(),
                byte_range: ByteRange::new(42, 54),
                source: ByteSource::Frame,
                fields: vec![
                    FieldSpan {
                        name: "Query Name".to_string(),
                        value: "api.example.com".to_string(),
                        byte_range: ByteRange::new(42, 50),
                        source: ByteSource::Frame,
                    },
                    FieldSpan {
                        name: "Answer (TTL 60s)".to_string(),
                        value: "93.184.216.34".to_string(),
                        byte_range: ByteRange::new(50, 54),
                        source: ByteSource::Frame,
                    },
                ],
            },
        );
        let mut dns_flow = wrap_flow(AppProto::Dns, vec![dns_pkt]);
        dns_flow.id = FlowId(10);
        dns_flow.start_ns = 1_000_000;

        let mut ack_pkt = make_flow_packet(11, Direction::Outbound, 1, 54321, 443, b"");
        ack_pkt.summary = "TCP 54321 -> 443 [ACK]".to_string();
        assert!(is_pure_tcp_ack(&ack_pkt));

        // 1514B bulk TCP [ACK] carrying encrypted TLS continuation bytes MUST NOT be treated as pure ACK
        let mut bulk_ack_pkt =
            make_flow_packet(13, Direction::Outbound, 100, 54321, 443, &[0xfe; 1448]);
        bulk_ack_pkt.summary = "TCP 54321 -> 443 [ACK]".to_string();
        assert!(!is_pure_tcp_ack(&bulk_ack_pkt));

        let mut rst_pkt = make_flow_packet(12, Direction::Error, 2, 443, 54321, b"");
        rst_pkt.summary = "TCP 443 -> 54321 [RST, ACK]".to_string();
        assert!(!is_pure_tcp_ack(&rst_pkt));

        let mut https_flow = wrap_flow(AppProto::Https, vec![ack_pkt, rst_pkt]);
        https_flow.id = FlowId(20);
        https_flow.start_ns = 25_000_000;

        let flows = vec![dns_flow, https_flow];
        assert_eq!(
            find_correlated_dns_flow(&flows, &flows[1]),
            Some(FlowId(10))
        );
        assert_eq!(find_flows_using_dns(&flows, &flows[0]), vec![FlowId(20)]);

        let (src, dst, from_client) = packet_endpoints(&flows[1], &flows[1].stages[0].packets[1]);
        assert!(!from_client);
        assert_eq!(src.port, 443);
        assert_eq!(dst.port, 54321);
    }

    #[test]
    fn dissects_redis_and_oracle_flows_through_unified_deep_pipeline() {
        // 1. Redis GET returning JSON payload
        let req = b"*2\r\n$3\r\nGET\r\n$7\r\nuser:42\r\n";
        let resp = b"$22\r\n{\"id\":42,\"role\":\"ops\"}\r\n";
        let redis_flow = wrap_flow(
            AppProto::Redis,
            vec![
                make_flow_packet(1, Direction::Outbound, 100, 54321, 6379, req),
                make_flow_packet(2, Direction::Inbound, 200, 6379, 54321, resp),
            ],
        );
        let deep = analyze_flow_deep(&redis_flow, None);
        assert_eq!(deep.detected_protocol, Some(ProtocolKind::Redis));
        assert_eq!(deep.protocol_txs.len(), 1);
        assert_eq!(deep.protocol_txs[0].operation, "GET");
        let inspect = deep
            .packet_payload_for(&redis_flow.stages[0].packets[1])
            .expect("redis json reply");
        assert!(matches!(inspect.payload, DecodedPayload::Json { .. }));
        assert!(
            deep.extra_layers_for_packet(PacketId(1))
                .iter()
                .any(|l| l.title.contains("Redis"))
        );

        // 2. Oracle TNS CONNECT -> ACCEPT
        let desc = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)))";
        let mut conn = vec![0u8; 58];
        let total_len = (58 + desc.len()) as u16;
        conn[0..2].copy_from_slice(&total_len.to_be_bytes());
        conn[4] = 1; // CONNECT
        conn[24..26].copy_from_slice(&(desc.len() as u16).to_be_bytes());
        conn[26..28].copy_from_slice(&58u16.to_be_bytes());
        conn.extend_from_slice(desc);
        let mut accept = vec![0u8; 32];
        accept[0..2].copy_from_slice(&32u16.to_be_bytes());
        accept[4] = 2; // ACCEPT
        accept[8..10].copy_from_slice(&315u16.to_be_bytes());

        let oracle_flow = wrap_flow(
            AppProto::Oracle,
            vec![
                make_flow_packet(10, Direction::Outbound, 1000, 54321, 1521, &conn),
                make_flow_packet(11, Direction::Inbound, 2000, 1521, 54321, &accept),
            ],
        );
        let ora_deep = analyze_flow_deep(&oracle_flow, None);
        assert_eq!(ora_deep.detected_protocol, Some(ProtocolKind::Oracle));
        assert_eq!(ora_deep.protocol_txs.len(), 1);
        assert!(ora_deep.protocol_txs[0].target.contains("ORCLPDB1"));
    }

    #[test]
    fn dissects_udp_5088_sip_sdp_and_correlates_cross_flow_call_ids() {
        use wirefin_analyzer::analyze_packets;
        use wirefin_core::{LinkType, RawPacket};

        let make_udp_raw =
            |id: u64, ts_ms: u64, sip: [u8; 4], dip: [u8; 4], sp: u16, dp: u16, payload: &[u8]| {
                let mut frame = Vec::new();
                frame.extend_from_slice(&[0xaa; 6]);
                frame.extend_from_slice(&[0xbb; 6]);
                frame.extend_from_slice(&0x0800u16.to_be_bytes());
                let ip_len = (20 + 8 + payload.len()) as u16;
                frame.push(0x45);
                frame.push(0x00);
                frame.extend_from_slice(&ip_len.to_be_bytes());
                frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
                frame.extend_from_slice(&sip);
                frame.extend_from_slice(&dip);
                frame.extend_from_slice(&sp.to_be_bytes());
                frame.extend_from_slice(&dp.to_be_bytes());
                frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
                frame.extend_from_slice(&0u16.to_be_bytes());
                frame.extend_from_slice(payload);
                RawPacket {
                    id: PacketId(id),
                    timestamp_ns: 1_700_000_000_000_000_000 + ts_ms * 1_000_000,
                    link_type: LinkType::Ethernet,
                    wire_len: frame.len() as u32,
                    data: Arc::from(frame),
                    process: None,
                    iface: None,
                    capture_node: None,
                }
            };

        let sdp = "v=0\r\no=uac 1 1 IN IP4 10.0.0.10\r\ns=Talk\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
        let invite_leg1 = format!(
            "INVITE sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.10:5088;branch=z9hG4bKleg1\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1002@pbx.local>\r\nCall-ID: shared-dialog-5088@pbx.local\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );
        let ok_leg1 = format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.10:5088;branch=z9hG4bKleg1\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1002@pbx.local>;tag=b2\r\nCall-ID: shared-dialog-5088@pbx.local\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );
        let invite_leg2 = "INVITE sip:1002@10.0.0.20:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bKleg2\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1002@pbx.local>\r\nCall-ID: shared-dialog-5088@pbx.local\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

        let raw = vec![
            make_udp_raw(
                1,
                0,
                [10, 0, 0, 10],
                [10, 0, 0, 2],
                5088,
                5088,
                invite_leg1.as_bytes(),
            ),
            make_udp_raw(
                2,
                35,
                [10, 0, 0, 2],
                [10, 0, 0, 10],
                5088,
                5088,
                ok_leg1.as_bytes(),
            ),
            make_udp_raw(
                3,
                50,
                [10, 0, 0, 2],
                [10, 0, 0, 20],
                5088,
                5060,
                invite_leg2.as_bytes(),
            ),
        ];

        let flows = analyze_packets(&raw);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].app_proto, AppProto::Sip);
        assert_eq!(flows[1].app_proto, AppProto::Sip);

        // Deep UDP SIP dissection produces paired ProtocolTransaction with structured SDP JSON
        let deep = analyze_flow_deep(&flows[0], None);
        assert_eq!(deep.detected_protocol, Some(ProtocolKind::Sip));
        assert_eq!(deep.protocol_txs.len(), 1);
        assert_eq!(deep.protocol_txs[0].operation, "INVITE");
        assert_eq!(deep.protocol_txs[0].status_text, "200 OK");
        assert!(deep.extra_layers_for_packet(PacketId(1)).is_empty());

        let inspect = deep
            .packet_payload_for(&flows[0].stages[0].packets[0])
            .expect("sip sdp payload");
        assert!(matches!(inspect.payload, DecodedPayload::Json { .. }));
        assert!(inspect.payload.formatted_text().unwrap().contains("PCMU"));

        // Cross-flow Call-ID correlation links leg 1 and leg 2
        assert_eq!(
            find_correlated_sip_flows(&flows, &flows[0]),
            vec![flows[1].id]
        );
        assert_eq!(
            find_correlated_sip_flows(&flows, &flows[1]),
            vec![flows[0].id]
        );
    }
}
