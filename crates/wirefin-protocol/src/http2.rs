//! Pure-Rust, zero-unsafe RFC 7540 passive HTTP/2 frame and transaction dissector.

use std::collections::BTreeMap;

use wirefin_core::{Direction, PacketId};

use crate::hpack::HpackDecoder;
use crate::payload::{
    HttpMessage, HttpTransaction, HttpVersion, ReassembledStream, decode_payload,
    decode_query_params, decompress_body,
};

/// RFC 7540 §3.5 HTTP/2 client connection preface (24 bytes).
pub const HTTP2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;

/// Summary of a single parsed HTTP/2 frame inside a directional stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2FrameSummary {
    pub direction: Direction,
    pub frame_type: u8,
    pub frame_type_name: &'static str,
    pub flags: u8,
    pub stream_id: u32,
    pub payload_len: usize,
    pub stream_range: (usize, usize),
    pub packet_ids: Vec<PacketId>,
    pub detail: String,
}

/// Complete HTTP/2 flow analysis combining frame timeline and paired stream transactions.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct H2FlowAnalysis {
    pub frames: Vec<H2FrameSummary>,
    pub transactions: Vec<HttpTransaction>,
}

/// Returns `true` if `bytes` starts with the HTTP/2 connection preface or a complete,
/// structurally plausible HTTP/2 frame header + payload.
pub fn looks_like_http2(bytes: &[u8]) -> bool {
    if bytes.starts_with(HTTP2_CLIENT_PREFACE) {
        return true;
    }
    if bytes.len() < 9 {
        return false;
    }
    let length =
        (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]);
    let frame_type = bytes[3];
    let flags = bytes[4];
    let raw_stream_id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);

    if length > 16_777_215 || frame_type > FRAME_CONTINUATION || (raw_stream_id & 0x8000_0000) != 0
    {
        return false;
    }
    if bytes.len() < 9 + length {
        return false;
    }
    let stream_id = raw_stream_id & 0x7fff_ffff;
    match frame_type {
        FRAME_DATA | FRAME_HEADERS | FRAME_CONTINUATION => stream_id > 0,
        FRAME_PRIORITY => stream_id > 0 && length == 5,
        FRAME_RST_STREAM => stream_id > 0 && length == 4,
        FRAME_SETTINGS => {
            stream_id == 0
                && if (flags & FLAG_ACK) != 0 {
                    length == 0
                } else {
                    length % 6 == 0
                }
        }
        FRAME_PUSH_PROMISE => stream_id > 0 && length >= 4,
        FRAME_PING => stream_id == 0 && length == 8,
        FRAME_GOAWAY => stream_id == 0 && length >= 8,
        FRAME_WINDOW_UPDATE => length == 4,
        _ => false,
    }
}

fn frame_type_name(frame_type: u8) -> &'static str {
    match frame_type {
        FRAME_DATA => "DATA",
        FRAME_HEADERS => "HEADERS",
        FRAME_PRIORITY => "PRIORITY",
        FRAME_RST_STREAM => "RST_STREAM",
        FRAME_SETTINGS => "SETTINGS",
        FRAME_PUSH_PROMISE => "PUSH_PROMISE",
        FRAME_PING => "PING",
        FRAME_GOAWAY => "GOAWAY",
        FRAME_WINDOW_UPDATE => "WINDOW_UPDATE",
        FRAME_CONTINUATION => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

fn h2_error_name(code: u32) -> &'static str {
    match code {
        0x0 => "NO_ERROR",
        0x1 => "PROTOCOL_ERROR",
        0x2 => "INTERNAL_ERROR",
        0x3 => "FLOW_CONTROL_ERROR",
        0x4 => "SETTINGS_TIMEOUT",
        0x5 => "STREAM_CLOSED",
        0x6 => "FRAME_SIZE_ERROR",
        0x7 => "REFUSED_STREAM",
        0x8 => "CANCEL",
        0x9 => "COMPRESSION_ERROR",
        0xa => "CONNECT_ERROR",
        0xb => "ENHANCE_YOUR_CALM",
        0xc => "INADEQUATE_SECURITY",
        0xd => "HTTP_1_1_REQUIRED",
        _ => "UNKNOWN_ERROR",
    }
}

fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

#[derive(Default)]
struct HalfMessageAcc {
    has_headers: bool,
    method: Option<String>,
    path: Option<String>,
    authority: Option<String>,
    scheme: Option<String>,
    status: Option<u16>,
    headers: Vec<(String, String)>,
    raw_body: Vec<u8>,
    packet_ids: Vec<PacketId>,
    stream_start: Option<usize>,
    stream_end: usize,
    first_ts: Option<u64>,
    last_ts: Option<u64>,
}

impl HalfMessageAcc {
    fn record_span(
        &mut self,
        start: usize,
        end: usize,
        pids: &[PacketId],
        first_ts: Option<u64>,
        last_ts: Option<u64>,
    ) {
        self.stream_start = Some(self.stream_start.map_or(start, |s| s.min(start)));
        self.stream_end = self.stream_end.max(end);
        for &pid in pids {
            if !self.packet_ids.contains(&pid) {
                self.packet_ids.push(pid);
            }
        }
        if let Some(ts) = first_ts {
            self.first_ts = Some(self.first_ts.map_or(ts, |old| old.min(ts)));
        }
        if let Some(ts) = last_ts {
            self.last_ts = Some(self.last_ts.map_or(ts, |old| old.max(ts)));
        }
    }

    fn has_content(&self) -> bool {
        self.has_headers || !self.raw_body.is_empty()
    }

    fn build_message(self, stream_id: u32, is_request: bool, default_scheme: &str) -> HttpMessage {
        let mut content_type = None;
        let mut content_encoding = None;
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-type") && content_type.is_none() {
                content_type = Some(v.clone());
            } else if k.eq_ignore_ascii_case("content-encoding") && content_encoding.is_none() {
                content_encoding = Some(v.clone());
            }
        }

        let query_params = if is_request {
            self.path
                .as_deref()
                .map(decode_query_params)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let raw_body_len = self.raw_body.len();
        let (decoded_body_bytes, decompression_error) =
            decompress_body(&self.raw_body, content_encoding.as_deref());
        let payload = decode_payload(&decoded_body_bytes, content_type.as_deref());

        let reason = if is_request {
            None
        } else {
            self.status.and_then(|s| {
                let p = http_reason_phrase(s);
                (!p.is_empty()).then(|| p.to_string())
            })
        };

        let scheme = if is_request {
            self.scheme.or_else(|| Some(default_scheme.to_string()))
        } else {
            None
        };

        HttpMessage {
            version: HttpVersion::Http2 { stream_id },
            is_request,
            method: self.method,
            path: self.path,
            authority: self.authority,
            scheme,
            status: self.status,
            reason,
            headers: self.headers,
            query_params,
            content_type,
            content_encoding,
            was_chunked: false,
            raw_body_len,
            decoded_body_bytes,
            decompression_error,
            payload,
            packet_ids: self.packet_ids,
            stream_range: (self.stream_start.unwrap_or(0), self.stream_end),
            timestamp_ns: self.first_ts,
        }
    }
}

#[derive(Default)]
struct StreamAcc {
    request: HalfMessageAcc,
    response: HalfMessageAcc,
}

struct PendingHeaderBlock {
    stream_id: u32,
    is_push_promise: bool,
    fragment: Vec<u8>,
    start: usize,
    end: usize,
    packet_ids: Vec<PacketId>,
    first_ts: Option<u64>,
    last_ts: Option<u64>,
    summary_idx: usize,
    flags: u8,
}

struct DirectionCursor<'a> {
    stream: &'a ReassembledStream,
    offset: usize,
    direction: Direction,
    decoder: HpackDecoder,
    pending: Option<PendingHeaderBlock>,
}

impl<'a> DirectionCursor<'a> {
    fn new(stream: &'a ReassembledStream, direction: Direction, skip_preface: bool) -> Self {
        let offset = if skip_preface && stream.bytes.starts_with(HTTP2_CLIENT_PREFACE) {
            HTTP2_CLIENT_PREFACE.len()
        } else {
            0
        };
        Self {
            stream,
            offset,
            direction,
            decoder: HpackDecoder::new(4096),
            pending: None,
        }
    }

    fn peek_frame(&self) -> Option<(usize, usize, u8, u8, u32, &'a [u8], Option<u64>)> {
        let bytes = &self.stream.bytes;
        if self.offset + 9 > bytes.len() {
            return None;
        }
        let b = &bytes[self.offset..];
        let length = (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]);
        let frame_type = b[3];
        let flags = b[4];
        let stream_id = u32::from_be_bytes([b[5], b[6], b[7], b[8]]) & 0x7fff_ffff;
        let end = self.offset.checked_add(9)?.checked_add(length)?;
        if end > bytes.len() {
            return None;
        }
        let ts = self.stream.first_timestamp_for_range(self.offset, end);
        Some((
            self.offset,
            end,
            frame_type,
            flags,
            stream_id,
            &bytes[self.offset + 9..end],
            ts,
        ))
    }
}

/// Dissects bidirectional HTTP/2 streams (client `outbound`, server `inbound`) into frame summaries
/// and paired [`HttpTransaction`] records.
pub fn dissect_http2_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    default_scheme: &str,
) -> H2FlowAnalysis {
    let mut out_cur = DirectionCursor::new(outbound, Direction::Outbound, true);
    let mut in_cur = DirectionCursor::new(inbound, Direction::Inbound, false);

    let mut frames: Vec<H2FrameSummary> = Vec::new();
    let mut streams: BTreeMap<u32, StreamAcc> = BTreeMap::new();

    loop {
        let next_out = out_cur.peek_frame();
        let next_in = in_cur.peek_frame();

        let pick_outbound = match (next_out, next_in) {
            (None, None) => break,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(o), Some(i)) => match (o.6, i.6) {
                (Some(ot), Some(it)) => ot <= it,
                _ => true,
            },
        };

        if pick_outbound {
            let Some((start, end, frame_type, flags, stream_id, payload, _)) = next_out else {
                break;
            };
            out_cur.offset = end;
            process_frame(
                &mut out_cur,
                &mut in_cur.decoder,
                start,
                end,
                frame_type,
                flags,
                stream_id,
                payload,
                true,
                &mut frames,
                &mut streams,
            );
        } else {
            let Some((start, end, frame_type, flags, stream_id, payload, _)) = next_in else {
                break;
            };
            in_cur.offset = end;
            process_frame(
                &mut in_cur,
                &mut out_cur.decoder,
                start,
                end,
                frame_type,
                flags,
                stream_id,
                payload,
                false,
                &mut frames,
                &mut streams,
            );
        }
    }

    // Flush any unterminated HEADERS+CONTINUATION block left at end of capture.
    flush_pending(&mut out_cur, true, &mut frames, &mut streams);
    flush_pending(&mut in_cur, false, &mut frames, &mut streams);

    let mut transactions = Vec::with_capacity(streams.len());
    for (idx, (stream_id, acc)) in streams.into_iter().enumerate() {
        let req_first_ts = acc.request.first_ts;
        let resp_last_ts = acc.response.last_ts.or(acc.response.first_ts);
        let request = acc
            .request
            .has_content()
            .then(|| acc.request.build_message(stream_id, true, default_scheme));
        let response = acc
            .response
            .has_content()
            .then(|| acc.response.build_message(stream_id, false, default_scheme));
        if request.is_none() && response.is_none() {
            continue;
        }
        let duration_ns = match (resp_last_ts, req_first_ts) {
            (Some(r), Some(q)) => r.checked_sub(q),
            _ => None,
        };
        transactions.push(HttpTransaction {
            index: idx,
            version: HttpVersion::Http2 { stream_id },
            request,
            response,
            duration_ns,
        });
    }

    H2FlowAnalysis {
        frames,
        transactions,
    }
}

#[allow(clippy::too_many_arguments)]
fn process_frame(
    cur: &mut DirectionCursor<'_>,
    peer_decoder: &mut HpackDecoder,
    start: usize,
    end: usize,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
    is_outbound: bool,
    frames: &mut Vec<H2FrameSummary>,
    streams: &mut BTreeMap<u32, StreamAcc>,
) {
    let packet_ids = cur.stream.packet_ids_for_range(start, end);
    let first_ts = cur.stream.first_timestamp_for_range(start, end);
    let last_ts = cur.stream.last_timestamp_for_range(start, end);
    let type_name = frame_type_name(frame_type);

    let mut detail = String::new();

    match frame_type {
        FRAME_DATA => {
            let data = strip_padding(payload, flags).unwrap_or(payload);
            let mut tags = Vec::new();
            if (flags & FLAG_END_STREAM) != 0 {
                tags.push("END_STREAM".to_string());
            }
            tags.push(format!("{}B", data.len()));
            detail = tags.join(" · ");

            if stream_id > 0 {
                let acc = streams.entry(stream_id).or_default();
                let half = if is_outbound {
                    &mut acc.request
                } else {
                    &mut acc.response
                };
                half.raw_body.extend_from_slice(data);
                half.record_span(start, end, &packet_ids, first_ts, last_ts);
            }
        }
        FRAME_HEADERS => {
            let frag = strip_headers_framing(payload, flags).unwrap_or(&[]);
            let summary_idx = frames.len();
            let mut tags = Vec::new();
            if (flags & FLAG_END_STREAM) != 0 {
                tags.push("END_STREAM");
            }
            if (flags & FLAG_END_HEADERS) != 0 {
                tags.push("END_HEADERS");
            }
            if (flags & FLAG_PRIORITY) != 0 {
                tags.push("PRIORITY");
            }
            if (flags & FLAG_PADDED) != 0 {
                tags.push("PADDED");
            }
            detail = tags.join(" · ");

            frames.push(H2FrameSummary {
                direction: cur.direction,
                frame_type,
                frame_type_name: type_name,
                flags,
                stream_id,
                payload_len: payload.len(),
                stream_range: (start, end),
                packet_ids: packet_ids.clone(),
                detail,
            });

            let pending = PendingHeaderBlock {
                stream_id,
                is_push_promise: false,
                fragment: frag.to_vec(),
                start,
                end,
                packet_ids,
                first_ts,
                last_ts,
                summary_idx,
                flags,
            };

            if (flags & FLAG_END_HEADERS) != 0 {
                cur.pending = Some(pending);
                flush_pending(cur, is_outbound, frames, streams);
            } else {
                // Flush any abandoned previous pending block first.
                flush_pending(cur, is_outbound, frames, streams);
                cur.pending = Some(pending);
            }
            return;
        }
        FRAME_PUSH_PROMISE => {
            let unpadded = strip_padding(payload, flags).unwrap_or(payload);
            let (promised_id, frag) = if unpadded.len() >= 4 {
                let pid = u32::from_be_bytes([unpadded[0], unpadded[1], unpadded[2], unpadded[3]])
                    & 0x7fff_ffff;
                (Some(pid), &unpadded[4..])
            } else {
                (None, &[][..])
            };
            let summary_idx = frames.len();
            detail = match promised_id {
                Some(pid) => format!("promised_stream={pid}"),
                None => "malformed".to_string(),
            };
            frames.push(H2FrameSummary {
                direction: cur.direction,
                frame_type,
                frame_type_name: type_name,
                flags,
                stream_id,
                payload_len: payload.len(),
                stream_range: (start, end),
                packet_ids: packet_ids.clone(),
                detail,
            });
            let pending = PendingHeaderBlock {
                stream_id: promised_id.unwrap_or(stream_id),
                is_push_promise: true,
                fragment: frag.to_vec(),
                start,
                end,
                packet_ids,
                first_ts,
                last_ts,
                summary_idx,
                flags,
            };
            if (flags & FLAG_END_HEADERS) != 0 {
                cur.pending = Some(pending);
                flush_pending(cur, is_outbound, frames, streams);
            } else {
                flush_pending(cur, is_outbound, frames, streams);
                cur.pending = Some(pending);
            }
            return;
        }
        FRAME_CONTINUATION => {
            let end_headers = (flags & FLAG_END_HEADERS) != 0;
            detail = if end_headers {
                format!("END_HEADERS · {}B", payload.len())
            } else {
                format!("{}B", payload.len())
            };
            frames.push(H2FrameSummary {
                direction: cur.direction,
                frame_type,
                frame_type_name: type_name,
                flags,
                stream_id,
                payload_len: payload.len(),
                stream_range: (start, end),
                packet_ids: packet_ids.clone(),
                detail,
            });

            if let Some(pending) = cur.pending.as_mut() {
                if pending.stream_id == stream_id || pending.is_push_promise {
                    pending.fragment.extend_from_slice(payload);
                    pending.end = pending.end.max(end);
                    for pid in &packet_ids {
                        if !pending.packet_ids.contains(pid) {
                            pending.packet_ids.push(*pid);
                        }
                    }
                    if let Some(ts) = last_ts {
                        pending.last_ts = Some(pending.last_ts.map_or(ts, |old| old.max(ts)));
                    }
                    if end_headers {
                        flush_pending(cur, is_outbound, frames, streams);
                    }
                }
            }
            return;
        }
        FRAME_PRIORITY => {
            if payload.len() >= 5 {
                let raw_dep = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let exclusive = (raw_dep & 0x8000_0000) != 0;
                let dep = raw_dep & 0x7fff_ffff;
                let weight = u16::from(payload[4]) + 1;
                detail = if exclusive {
                    format!("dep={dep} (E), weight={weight}")
                } else {
                    format!("dep={dep}, weight={weight}")
                };
            }
        }
        FRAME_RST_STREAM => {
            if payload.len() >= 4 {
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                detail = format!("ERROR={} ({code:#x})", h2_error_name(code));
            }
        }
        FRAME_SETTINGS => {
            if (flags & FLAG_ACK) != 0 {
                detail = "ACK".to_string();
            } else {
                let mut parts = Vec::new();
                for chunk in payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    match id {
                        SETTINGS_HEADER_TABLE_SIZE => {
                            // Peer SETTINGS_HEADER_TABLE_SIZE updates the allowed upper bound;
                            // let subsequent HPACK dynamic table size updates perform eviction.
                            peer_decoder.set_allowed_max_table_size(val as usize);
                            parts.push(format!("HEADER_TABLE_SIZE={val}"));
                        }
                        SETTINGS_MAX_CONCURRENT_STREAMS => {
                            parts.push(format!("MAX_CONCURRENT_STREAMS={val}"));
                        }
                        SETTINGS_INITIAL_WINDOW_SIZE => {
                            parts.push(format!("INITIAL_WINDOW_SIZE={val}"));
                        }
                        SETTINGS_MAX_FRAME_SIZE => {
                            parts.push(format!("MAX_FRAME_SIZE={val}"));
                        }
                        SETTINGS_MAX_HEADER_LIST_SIZE => {
                            parts.push(format!("MAX_HEADER_LIST_SIZE={val}"));
                        }
                        other => parts.push(format!("0x{other:x}={val}")),
                    }
                }
                detail = if parts.is_empty() {
                    "empty".to_string()
                } else {
                    parts.join(", ")
                };
            }
        }
        FRAME_PING => {
            detail = if (flags & FLAG_ACK) != 0 {
                "ACK".to_string()
            } else {
                format!("{}B opaque", payload.len())
            };
        }
        FRAME_GOAWAY => {
            if payload.len() >= 8 {
                let last_stream =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff;
                let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                detail = format!("last_stream={last_stream}, {}", h2_error_name(code));
            }
        }
        FRAME_WINDOW_UPDATE => {
            if payload.len() >= 4 {
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7fff_ffff;
                detail = format!("+{inc}");
            }
        }
        _ => {
            detail = format!("{}B", payload.len());
        }
    }

    frames.push(H2FrameSummary {
        direction: cur.direction,
        frame_type,
        frame_type_name: type_name,
        flags,
        stream_id,
        payload_len: payload.len(),
        stream_range: (start, end),
        packet_ids,
        detail,
    });
}

fn flush_pending(
    cur: &mut DirectionCursor<'_>,
    is_outbound: bool,
    frames: &mut [H2FrameSummary],
    streams: &mut BTreeMap<u32, StreamAcc>,
) {
    let Some(pending) = cur.pending.take() else {
        return;
    };
    let decoded = match cur.decoder.decode_lossy(&pending.fragment) {
        Ok(hdrs) => hdrs,
        Err(err) => {
            if let Some(frame) = frames.get_mut(pending.summary_idx) {
                frame.detail = format!("HPACK decode error: {err}");
            }
            return;
        }
    };

    if pending.is_push_promise {
        if let Some(frame) = frames.get_mut(pending.summary_idx) {
            let mut method = None;
            let mut path = None;
            for (k, v) in &decoded {
                match k.as_str() {
                    ":method" => method = Some(v.as_str()),
                    ":path" => path = Some(v.as_str()),
                    _ => {}
                }
            }
            if let (Some(m), Some(p)) = (method, path) {
                frame.detail = format!("promised_stream={} · {m} {p}", pending.stream_id);
            }
        }
        return;
    }

    if pending.stream_id == 0 {
        return;
    }

    let acc = streams.entry(pending.stream_id).or_default();
    let half = if is_outbound {
        &mut acc.request
    } else {
        &mut acc.response
    };
    half.has_headers = true;
    half.record_span(
        pending.start,
        pending.end,
        &pending.packet_ids,
        pending.first_ts,
        pending.last_ts,
    );

    let mut summary_method: Option<String> = None;
    let mut summary_path: Option<String> = None;
    let mut summary_status: Option<u16> = None;

    for (k, v) in decoded {
        match k.as_str() {
            ":method" => {
                summary_method = Some(v.clone());
                half.method = Some(v);
            }
            ":path" => {
                summary_path = Some(v.clone());
                half.path = Some(v);
            }
            ":authority" => {
                half.authority = Some(v);
            }
            ":scheme" => {
                half.scheme = Some(v);
            }
            ":status" => {
                if let Ok(code) = v.parse::<u16>() {
                    summary_status = Some(code);
                    // Preserve final status over interim 1xx responses.
                    if code >= 200 || half.status.is_none() {
                        half.status = Some(code);
                    }
                }
            }
            _ => {
                half.headers.push((k, v));
            }
        }
    }

    if let Some(frame) = frames.get_mut(pending.summary_idx) {
        if let (Some(m), Some(p)) = (summary_method, summary_path) {
            frame.detail = format!("{m} {p}");
        } else if let Some(code) = summary_status {
            let reason = http_reason_phrase(code);
            if reason.is_empty() {
                frame.detail = format!("{code}");
            } else {
                frame.detail = format!("{code} {reason}");
            }
        } else if (pending.flags & FLAG_END_STREAM) != 0 {
            frame.detail = "trailers · END_STREAM".to_string();
        }
    }
}

fn strip_padding(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Some(payload);
    }
    let (&pad_len, rest) = payload.split_first()?;
    let pad = usize::from(pad_len);
    if pad > rest.len() {
        return None;
    }
    Some(&rest[..rest.len() - pad])
}

fn strip_headers_framing(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut slice = strip_padding(payload, flags)?;
    if (flags & FLAG_PRIORITY) != 0 {
        if slice.len() < 5 {
            return None;
        }
        slice = &slice[5..];
    }
    Some(slice)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use crate::hpack::huffman_encode;
    use crate::payload::{DecodedPayload, StreamSegment};

    use super::*;

    fn encode_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn encode_hpack_str(s: &str, huffman: bool) -> Vec<u8> {
        let raw = if huffman {
            huffman_encode(s.as_bytes())
        } else {
            s.as_bytes().to_vec()
        };
        let mut out = Vec::new();
        let prefix_bit = if huffman { 0x80u8 } else { 0x00u8 };
        if raw.len() < 127 {
            out.push(prefix_bit | (raw.len() as u8));
        } else {
            out.push(prefix_bit | 127);
            let mut rem = raw.len() - 127;
            while rem >= 128 {
                out.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(&raw);
        out
    }

    fn encode_literal_indexed(
        name_idx: Option<u8>,
        name: &str,
        val: &str,
        huffman: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        match name_idx {
            Some(idx) if idx < 63 => out.push(0x40 | idx),
            _ => {
                out.push(0x40);
                out.extend_from_slice(&encode_hpack_str(name, huffman));
            }
        }
        out.extend_from_slice(&encode_hpack_str(val, huffman));
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn make_stream(
        direction: Direction,
        chunks: Vec<(u64, u64, u64, Vec<u8>)>,
    ) -> ReassembledStream {
        let mut bytes = Vec::new();
        let mut segments = Vec::new();
        for (pid, frame_no, ts, chunk) in chunks {
            let start = bytes.len();
            bytes.extend_from_slice(&chunk);
            let end = bytes.len();
            segments.push(StreamSegment {
                packet_id: PacketId(pid),
                frame_no,
                timestamp_ns: ts,
                stream_start: start,
                stream_end: end,
                frame_offset: 0,
            });
        }
        ReassembledStream {
            direction: Some(direction),
            bytes,
            segments,
            ..Default::default()
        }
    }

    #[test]
    fn looks_like_http2_detects_preface_and_frames_without_false_positives() {
        assert!(looks_like_http2(HTTP2_CLIENT_PREFACE));
        let settings = encode_frame(FRAME_SETTINGS, 0, 0, &[0, 4, 0, 1, 0, 0]);
        assert!(looks_like_http2(&settings));
        let win_upd = encode_frame(FRAME_WINDOW_UPDATE, 0, 0, &65535u32.to_be_bytes());
        assert!(looks_like_http2(&win_upd));

        assert!(!looks_like_http2(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(!looks_like_http2(&[0; 16]));
        assert!(!looks_like_http2(&[0, 0, 0, 0x04, 0, 0, 0, 0, 1])); // SETTINGS on stream 1
        assert!(!looks_like_http2(&[
            0, 0, 5, 0x04, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5
        ])); // SETTINGS len % 6 != 0
        assert!(!looks_like_http2(&settings[..settings.len() - 1])); // incomplete frame
    }

    #[test]
    fn dissects_full_http2_flow_with_priority_padded_continuation_gzip_json_rst_and_goaway() {
        // Build request HPACK block split across HEADERS + CONTINUATION.
        let mut req_hpack = Vec::new();
        req_hpack.push(0x83); // :method: POST (static #3)
        req_hpack.push(0x87); // :scheme: https (static #7)
        req_hpack.extend_from_slice(&encode_literal_indexed(
            Some(1),
            ":authority",
            "api.example.com",
            true,
        ));
        req_hpack.extend_from_slice(&encode_literal_indexed(
            Some(4),
            ":path",
            "/v1/orders?env=prod&limit=10",
            true,
        ));
        req_hpack.extend_from_slice(&encode_literal_indexed(
            Some(31),
            "content-type",
            "application/json",
            false,
        ));
        req_hpack.extend_from_slice(&encode_literal_indexed(None, "x-trace-id", "abc-123", true));
        let split = req_hpack.len() / 2;

        // HEADERS with PRIORITY (5 bytes) + PADDED (pad_len=3).
        let mut headers_payload = Vec::new();
        headers_payload.push(3); // pad length
        headers_payload.extend_from_slice(&0x8000_0000u32.to_be_bytes()); // exclusive dep=0
        headers_payload.push(15); // weight = 16
        headers_payload.extend_from_slice(&req_hpack[..split]);
        headers_payload.extend_from_slice(&[0xaa, 0xbb, 0xcc]); // padding

        let req_headers_frame = encode_frame(
            FRAME_HEADERS,
            FLAG_PADDED | FLAG_PRIORITY,
            1,
            &headers_payload,
        );
        let req_cont_frame =
            encode_frame(FRAME_CONTINUATION, FLAG_END_HEADERS, 1, &req_hpack[split..]);
        let req_body = br#"{"sku":"WF-PRO","qty":2}"#;
        let req_data_frame = encode_frame(FRAME_DATA, FLAG_END_STREAM, 1, req_body);

        let mut client_settings_payload = Vec::new();
        client_settings_payload.extend_from_slice(&SETTINGS_HEADER_TABLE_SIZE.to_be_bytes());
        client_settings_payload.extend_from_slice(&2048u32.to_be_bytes());
        let client_settings = encode_frame(FRAME_SETTINGS, 0, 0, &client_settings_payload);
        let rst_frame = encode_frame(FRAME_RST_STREAM, 0, 3, &8u32.to_be_bytes()); // CANCEL

        let outbound = make_stream(
            Direction::Outbound,
            vec![
                (
                    1,
                    1,
                    1_000_000,
                    [HTTP2_CLIENT_PREFACE, &client_settings].concat(),
                ),
                (2, 2, 2_000_000, req_headers_frame),
                (3, 3, 3_000_000, req_cont_frame),
                (4, 4, 4_000_000, req_data_frame),
                (7, 7, 15_000_000, rst_frame),
            ],
        );

        // Build server response with gzipped JSON body + GOAWAY.
        let mut server_settings_payload = Vec::new();
        server_settings_payload.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        server_settings_payload.extend_from_slice(&65535u32.to_be_bytes());
        let server_settings = encode_frame(FRAME_SETTINGS, 0, 0, &server_settings_payload);

        let mut resp_hpack = Vec::new();
        resp_hpack.push(0x88); // :status: 200 (static #8)
        resp_hpack.extend_from_slice(&encode_literal_indexed(
            Some(31),
            "content-type",
            "application/json; charset=utf-8",
            false,
        ));
        resp_hpack.extend_from_slice(&encode_literal_indexed(
            Some(26),
            "content-encoding",
            "gzip",
            true,
        ));
        let resp_headers_frame = encode_frame(FRAME_HEADERS, FLAG_END_HEADERS, 1, &resp_hpack);
        let resp_json = br#"{"orderId":"ORD-99","ok":true}"#;
        let resp_gz = gzip_bytes(resp_json);
        let resp_data_frame = encode_frame(FRAME_DATA, FLAG_END_STREAM, 1, &resp_gz);
        let mut goaway_payload = Vec::new();
        goaway_payload.extend_from_slice(&1u32.to_be_bytes());
        goaway_payload.extend_from_slice(&0u32.to_be_bytes()); // NO_ERROR
        let goaway_frame = encode_frame(FRAME_GOAWAY, 0, 0, &goaway_payload);

        let inbound = make_stream(
            Direction::Inbound,
            vec![
                (5, 5, 1_500_000, server_settings),
                (
                    6,
                    6,
                    10_000_000,
                    [resp_headers_frame, resp_data_frame].concat(),
                ),
                (8, 8, 20_000_000, goaway_frame),
            ],
        );

        let analysis = dissect_http2_streams(&outbound, &inbound, "https");

        // Verify frame summaries including HPACK-enriched details, RST_STREAM, and GOAWAY.
        assert!(analysis.frames.iter().any(|f| {
            f.frame_type == FRAME_HEADERS
                && f.stream_id == 1
                && f.direction == Direction::Outbound
                && f.detail == "POST /v1/orders?env=prod&limit=10"
        }));
        assert!(analysis.frames.iter().any(|f| {
            f.frame_type == FRAME_HEADERS
                && f.stream_id == 1
                && f.direction == Direction::Inbound
                && f.detail == "200 OK"
        }));
        assert!(analysis.frames.iter().any(|f| {
            f.frame_type == FRAME_RST_STREAM && f.stream_id == 3 && f.detail == "ERROR=CANCEL (0x8)"
        }));
        assert!(analysis.frames.iter().any(|f| {
            f.frame_type == FRAME_GOAWAY
                && f.stream_id == 0
                && f.detail == "last_stream=1, NO_ERROR"
        }));

        // Verify paired transaction for stream 1.
        assert_eq!(analysis.transactions.len(), 1);
        let tx = &analysis.transactions[0];
        assert_eq!(tx.version, HttpVersion::Http2 { stream_id: 1 });
        assert_eq!(tx.duration_ns, Some(8_000_000)); // 10ms - 2ms

        let req = tx.request.as_ref().expect("request");
        assert_eq!(req.method.as_deref(), Some("POST"));
        assert_eq!(req.authority.as_deref(), Some("api.example.com"));
        assert_eq!(req.scheme.as_deref(), Some("https"));
        assert_eq!(req.path.as_deref(), Some("/v1/orders?env=prod&limit=10"));
        assert_eq!(
            req.query_params,
            vec![
                ("env".to_string(), "prod".to_string()),
                ("limit".to_string(), "10".to_string()),
            ]
        );
        assert_eq!(req.header("x-trace-id"), Some("abc-123"));
        assert_eq!(req.packet_ids, vec![PacketId(2), PacketId(3), PacketId(4)]);
        match &req.payload {
            DecodedPayload::Json {
                value, key_count, ..
            } => {
                assert_eq!(*key_count, 2);
                assert_eq!(value["sku"], "WF-PRO");
                assert_eq!(value["qty"], 2);
            }
            other => panic!("expected request JSON, got {other:?}"),
        }

        let resp = tx.response.as_ref().expect("response");
        assert_eq!(resp.status, Some(200));
        assert_eq!(resp.reason.as_deref(), Some("OK"));
        assert!(resp.decompression_error.is_none());
        assert_eq!(resp.raw_body_len, resp_gz.len());
        assert_eq!(resp.decoded_body_bytes, resp_json);
        match &resp.payload {
            DecodedPayload::Json {
                value, key_count, ..
            } => {
                assert_eq!(*key_count, 2);
                assert_eq!(value["orderId"], "ORD-99");
                assert_eq!(value["ok"], true);
            }
            other => panic!("expected response JSON, got {other:?}"),
        }

        let pretty = tx.to_pretty_json();
        assert!(pretty.contains("\"HTTP/2 · Stream #1\""));
        assert!(pretty.contains("\"orderId\": \"ORD-99\""));
        assert!(pretty.contains("\"sku\": \"WF-PRO\""));
    }
}
