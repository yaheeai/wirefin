//! RFC 6455 WebSocket stream dissector with masking, fragmentation reassembly,
//! RFC 7692 `permessage-deflate` decompression, close-code decoding, and JSON payload parsing.

use std::io::Read;

use flate2::read::DeflateDecoder;

use crate::payload::{DecodedPayload, MAX_DECOMPRESSED_BYTES, ReassembledStream, decode_payload};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

/// RFC 7692 tail bytes appended before inflating a `permessage-deflate` message.
const DEFLATE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// Detects an HTTP/1.1 WebSocket upgrade handshake across outbound and inbound streams.
///
/// Returns `Some((out_ws_offset, in_ws_offset))` pointing immediately after each side's `\r\n\r\n`.
pub fn looks_like_websocket_upgrade(outbound: &[u8], inbound: &[u8]) -> Option<(usize, usize)> {
    let out_hdr_end = find_header_end(outbound)?;
    let in_hdr_end = find_header_end(inbound)?;

    let out_hdr = std::str::from_utf8(&outbound[..out_hdr_end]).ok()?;
    let in_hdr = std::str::from_utf8(&inbound[..in_hdr_end]).ok()?;

    let out_lower = out_hdr.to_ascii_lowercase();
    let in_lower = in_hdr.to_ascii_lowercase();

    let first_line = out_lower.lines().next()?;
    if !first_line.contains("http/1.") {
        return None;
    }
    let has_upgrade_ws = out_lower.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim() == "upgrade" && v.trim().contains("websocket")
        } else {
            false
        }
    });
    if !has_upgrade_ws {
        return None;
    }

    if !in_lower.lines().next()?.contains("http/1.1 101") {
        return None;
    }

    Some((out_hdr_end + 4, in_hdr_end + 4))
}

/// Strict sanity check for a standalone raw WebSocket frame stream (e.g. mid-connection capture).
pub fn looks_like_raw_websocket(data: &[u8]) -> bool {
    let Some(header) = parse_frame_header(data, 0) else {
        return false;
    };
    if header.rsv2 || header.rsv3 {
        return false;
    }
    if !matches!(header.opcode, 0 | 1 | 2 | 8 | 9 | 10) {
        return false;
    }
    if header.opcode >= 8 && (!header.fin || header.payload_len > 125) {
        return false;
    }
    header
        .payload_start
        .checked_add(header.payload_len)
        .is_some_and(|end| end <= data.len())
}

/// Dissects WebSocket frames from both directions starting at `out_offset` / `in_offset`,
/// returning chronologically sorted [`ProtocolTransaction`] entries tagged `WS#1`, `WS#2`, ...
pub fn dissect_websocket_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    out_offset: usize,
    in_offset: usize,
) -> Vec<ProtocolTransaction> {
    let mut events = Vec::new();
    events.extend(parse_direction(outbound, out_offset, false));
    events.extend(parse_direction(inbound, in_offset, true));

    events.sort_by_key(|ev| {
        (
            ev.timestamp_ns.unwrap_or(u64::MAX),
            ev.stream_start,
            ev.is_inbound,
        )
    });

    events
        .into_iter()
        .enumerate()
        .map(|(idx, ev)| build_ws_transaction(idx, ev))
        .collect()
}

struct FrameHeader {
    fin: bool,
    rsv1: bool,
    rsv2: bool,
    rsv3: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    payload_start: usize,
    payload_len: usize,
}

struct WsEvent {
    is_inbound: bool,
    opcode: u8,
    compressed: bool,
    payload: Vec<u8>,
    stream_start: usize,
    stream_end: usize,
    packet_ids: Vec<wirefin_core::PacketId>,
    timestamp_ns: Option<u64>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_frame_header(data: &[u8], start: usize) -> Option<FrameHeader> {
    let b0 = *data.get(start)?;
    let b1 = *data.get(start + 1)?;
    let fin = (b0 & 0x80) != 0;
    let rsv1 = (b0 & 0x40) != 0;
    let rsv2 = (b0 & 0x20) != 0;
    let rsv3 = (b0 & 0x10) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let len_code = b1 & 0x7f;

    let mut pos = start.checked_add(2)?;
    let payload_len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let end = pos.checked_add(2)?;
            let slice = data.get(pos..end)?;
            pos = end;
            u16::from_be_bytes([slice[0], slice[1]]) as usize
        }
        127 => {
            let end = pos.checked_add(8)?;
            let slice = data.get(pos..end)?;
            pos = end;
            let raw = u64::from_be_bytes(slice.try_into().ok()?);
            // High bit must be zero per RFC 6455.
            if (raw & (1u64 << 63)) != 0 {
                return None;
            }
            usize::try_from(raw).ok()?
        }
        _ => return None,
    };

    let mask = if masked {
        let end = pos.checked_add(4)?;
        let slice = data.get(pos..end)?;
        pos = end;
        Some([slice[0], slice[1], slice[2], slice[3]])
    } else {
        None
    };

    Some(FrameHeader {
        fin,
        rsv1,
        rsv2,
        rsv3,
        opcode,
        mask,
        payload_start: pos,
        payload_len,
    })
}

fn parse_direction(stream: &ReassembledStream, offset: usize, is_inbound: bool) -> Vec<WsEvent> {
    let data = &stream.bytes;
    let mut pos = offset;
    let mut events = Vec::new();

    // Active fragmented message state (opcode 1 or 2).
    let mut frag_opcode: Option<u8> = None;
    let mut frag_compressed = false;
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut frag_start: usize = 0;

    while pos < data.len() {
        let Some(hdr) = parse_frame_header(data, pos) else {
            break;
        };
        if hdr.rsv2 || hdr.rsv3 || !matches!(hdr.opcode, 0 | 1 | 2 | 8 | 9 | 10) {
            break;
        }
        let Some(frame_end) = hdr.payload_start.checked_add(hdr.payload_len) else {
            break;
        };
        let Some(raw_slice) = data.get(hdr.payload_start..frame_end) else {
            break;
        };

        let mut payload = raw_slice.to_vec();
        if let Some(mask) = hdr.mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }

        let frame_start = pos;
        pos = frame_end;

        match hdr.opcode {
            // Control frames may arrive interleaved inside fragmented data messages.
            8 | 9 | 10 => {
                events.push(WsEvent {
                    is_inbound,
                    opcode: hdr.opcode,
                    compressed: false,
                    payload,
                    stream_start: frame_start,
                    stream_end: frame_end,
                    packet_ids: stream.packet_ids_for_range(frame_start, frame_end),
                    timestamp_ns: stream.first_timestamp_for_range(frame_start, frame_end),
                });
            }
            // Start of a new data message (text or binary).
            1 | 2 => {
                if hdr.fin {
                    events.push(WsEvent {
                        is_inbound,
                        opcode: hdr.opcode,
                        compressed: hdr.rsv1,
                        payload,
                        stream_start: frame_start,
                        stream_end: frame_end,
                        packet_ids: stream.packet_ids_for_range(frame_start, frame_end),
                        timestamp_ns: stream.first_timestamp_for_range(frame_start, frame_end),
                    });
                } else {
                    frag_opcode = Some(hdr.opcode);
                    frag_compressed = hdr.rsv1;
                    frag_start = frame_start;
                    frag_buf = payload;
                }
            }
            // Continuation frame.
            0 => {
                if let Some(op) = frag_opcode {
                    frag_buf.extend_from_slice(&payload);
                    if hdr.fin {
                        let full = std::mem::take(&mut frag_buf);
                        frag_opcode = None;
                        let comp = frag_compressed;
                        frag_compressed = false;
                        events.push(WsEvent {
                            is_inbound,
                            opcode: op,
                            compressed: comp,
                            payload: full,
                            stream_start: frag_start,
                            stream_end: frame_end,
                            packet_ids: stream.packet_ids_for_range(frag_start, frame_end),
                            timestamp_ns: stream.first_timestamp_for_range(frag_start, frame_end),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    events
}

fn decompress_permessage_deflate(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut input = Vec::with_capacity(raw.len() + DEFLATE_TAIL.len());
    input.extend_from_slice(raw);
    input.extend_from_slice(&DEFLATE_TAIL);

    let decoder = DeflateDecoder::new(input.as_slice());
    let mut out = Vec::new();
    decoder
        .take((MAX_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|e| format!("permessage-deflate 解压失败：{e}"))?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        out.truncate(MAX_DECOMPRESSED_BYTES);
    }
    Ok(out)
}

fn close_code_name(code: u16) -> &'static str {
    match code {
        1000 => "Normal Closure",
        1001 => "Going Away",
        1002 => "Protocol Error",
        1003 => "Unsupported Data",
        1005 => "No Status Received",
        1006 => "Abnormal Closure",
        1007 => "Invalid Payload",
        1008 => "Policy Violation",
        1009 => "Message Too Big",
        1010 => "Mandatory Extension",
        1011 => "Internal Error",
        1012 => "Service Restart",
        1013 => "Try Again Later",
        1014 => "Bad Gateway",
        1015 => "TLS Handshake Failed",
        _ => "Close",
    }
}

fn build_ws_transaction(index: usize, ev: WsEvent) -> ProtocolTransaction {
    let tag = format!("WS#{}", index + 1);
    let mut badges = Vec::new();
    let mut note: Option<String> = None;

    let decoded_bytes = if ev.compressed && matches!(ev.opcode, 1 | 2) {
        badges.push("permessage-deflate".to_string());
        match decompress_permessage_deflate(&ev.payload) {
            Ok(out) => out,
            Err(err) => {
                note = Some(err);
                ev.payload.clone()
            }
        }
    } else {
        ev.payload.clone()
    };

    let (operation, target, status_text, severity, error_detail, payload) = match ev.opcode {
        1 => {
            let p = decode_payload(&decoded_bytes, Some("text/plain; charset=utf-8"));
            let preview = String::from_utf8_lossy(&decoded_bytes);
            let target = truncate_preview(preview.trim(), 96);
            if matches!(p, DecodedPayload::Json { .. }) {
                badges.push("JSON".to_string());
            }
            (
                "TEXT".to_string(),
                target,
                "OK".to_string(),
                TxSeverity::Ok,
                None,
                p,
            )
        }
        2 => {
            let p = decode_payload(&decoded_bytes, Some("application/octet-stream"));
            let target = format!("{} bytes", decoded_bytes.len());
            (
                "BINARY".to_string(),
                target,
                "OK".to_string(),
                TxSeverity::Ok,
                None,
                p,
            )
        }
        9 => {
            let preview = String::from_utf8_lossy(&decoded_bytes);
            let target = if preview.is_empty() {
                "ping".to_string()
            } else {
                truncate_preview(preview.trim(), 64)
            };
            let p = decode_payload(&decoded_bytes, Some("text/plain"));
            (
                "PING".to_string(),
                target,
                "OK".to_string(),
                TxSeverity::Ok,
                None,
                p,
            )
        }
        10 => {
            let preview = String::from_utf8_lossy(&decoded_bytes);
            let target = if preview.is_empty() {
                "pong".to_string()
            } else {
                truncate_preview(preview.trim(), 64)
            };
            let p = decode_payload(&decoded_bytes, Some("text/plain"));
            (
                "PONG".to_string(),
                target,
                "OK".to_string(),
                TxSeverity::Ok,
                None,
                p,
            )
        }
        8 => {
            let (code, reason) = if decoded_bytes.len() >= 2 {
                let c = u16::from_be_bytes([decoded_bytes[0], decoded_bytes[1]]);
                let r = String::from_utf8_lossy(&decoded_bytes[2..]).into_owned();
                (Some(c), r)
            } else {
                (None, String::new())
            };
            let status = code
                .map(|c| format!("{c} {}", close_code_name(c)))
                .unwrap_or_else(|| "CLOSE".to_string());
            let target = if reason.is_empty() {
                status.clone()
            } else {
                truncate_preview(&reason, 96)
            };
            let severity = match code {
                None | Some(1000) | Some(1001) => TxSeverity::Ok,
                Some(1006) | Some(1011..=1015) => TxSeverity::Error,
                Some(_) => TxSeverity::Warn,
            };
            let err = if severity != TxSeverity::Ok {
                Some(if reason.is_empty() {
                    format!("WebSocket {status}")
                } else {
                    format!("WebSocket {status}: {reason}")
                })
            } else {
                None
            };
            let p = if reason.is_empty() {
                DecodedPayload::Text {
                    subtype: "websocket/close".to_string(),
                    text: status.clone(),
                }
            } else {
                DecodedPayload::Text {
                    subtype: "websocket/close".to_string(),
                    text: format!("{status}: {reason}"),
                }
            };
            ("CLOSE".to_string(), target, status, severity, err, p)
        }
        _ => (
            "FRAME".to_string(),
            format!("opcode={}", ev.opcode),
            "OK".to_string(),
            TxSeverity::Ok,
            None,
            DecodedPayload::Empty,
        ),
    };

    let dir_label = if ev.is_inbound {
        "Server → Client"
    } else {
        "Client → Server"
    };
    let mut metadata = vec![
        ("Direction".to_string(), dir_label.to_string()),
        ("Opcode".to_string(), operation.clone()),
        ("Payload Bytes".to_string(), decoded_bytes.len().to_string()),
    ];
    if ev.compressed {
        metadata.push(("Compressed".to_string(), "permessage-deflate".to_string()));
    }

    let side = ProtocolMessageSide {
        label: dir_label.to_string(),
        summary: format!("{operation} {target}"),
        metadata,
        query_params: Vec::new(),
        raw_text: payload.formatted_text(),
        payload,
        note,
        byte_len: ev.stream_end.saturating_sub(ev.stream_start),
        packet_ids: ev.packet_ids,
        stream_range: (ev.stream_start, ev.stream_end),
    };

    let (request, response) = if ev.is_inbound {
        (None, Some(side))
    } else {
        (Some(side), None)
    };

    ProtocolTransaction {
        kind: ProtocolKind::WebSocket,
        index,
        tag,
        operation,
        target,
        status_text,
        severity,
        error_detail,
        duration_ns: None,
        response_size: decoded_bytes.len(),
        badges,
        curl: None,
        request,
        response,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use wirefin_core::{Direction, PacketId};

    use super::*;
    use crate::payload::StreamSegment;

    fn build_ws_frame(
        fin: bool,
        rsv1: bool,
        opcode: u8,
        mask: Option<[u8; 4]>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b0 = opcode & 0x0f;
        if fin {
            b0 |= 0x80;
        }
        if rsv1 {
            b0 |= 0x40;
        }
        out.push(b0);
        let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
        if payload.len() <= 125 {
            out.push(mask_bit | payload.len() as u8);
        } else {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        if let Some(m) = mask {
            out.extend_from_slice(&m);
            for (i, b) in payload.iter().enumerate() {
                out.push(b ^ m[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    fn make_stream(dir: Direction, bytes: Vec<u8>, ts: u64, pid: u64) -> ReassembledStream {
        let len = bytes.len();
        ReassembledStream {
            direction: Some(dir),
            bytes,
            segments: vec![StreamSegment {
                packet_id: PacketId(pid),
                frame_no: pid,
                timestamp_ns: ts,
                stream_start: 0,
                stream_end: len,
                frame_offset: 0,
            }],
            retransmit_count: 0,
            out_of_order_count: 0,
            gap_count: 0,
            is_datagram: false,
        }
    }

    #[test]
    fn detects_upgrade_and_raw_websocket() {
        let req = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(
            looks_like_websocket_upgrade(req, resp),
            Some((req.len(), resp.len()))
        );
        let frame = build_ws_frame(true, false, 1, None, b"hi");
        assert!(looks_like_raw_websocket(&frame));
        assert!(!looks_like_raw_websocket(b"GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn dissects_masked_fragmented_compressed_and_close_frames() {
        // Outbound: fragmented masked JSON text frame.
        let mut out_bytes = build_ws_frame(false, false, 1, Some([1, 2, 3, 4]), br#"{"cmd":"#);
        out_bytes.extend_from_slice(&build_ws_frame(
            true,
            false,
            0,
            Some([5, 6, 7, 8]),
            br#""ping"}"#,
        ));
        let out_stream = make_stream(Direction::Outbound, out_bytes, 1_000, 1);

        // Inbound: permessage-deflate text frame + abnormal close 1011.
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(br#"{"pong":true}"#).unwrap();
        let mut deflated = enc.finish().unwrap();
        if deflated.ends_with(&DEFLATE_TAIL) {
            deflated.truncate(deflated.len() - DEFLATE_TAIL.len());
        }
        let mut in_bytes = build_ws_frame(true, true, 1, None, &deflated);
        let mut close_payload = 1011u16.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"server crash");
        in_bytes.extend_from_slice(&build_ws_frame(true, false, 8, None, &close_payload));
        let in_stream = make_stream(Direction::Inbound, in_bytes, 2_000, 2);

        let txs = dissect_websocket_streams(&out_stream, &in_stream, 0, 0);
        assert_eq!(txs.len(), 3);

        assert_eq!(txs[0].tag, "WS#1");
        assert_eq!(txs[0].operation, "TEXT");
        assert!(matches!(
            txs[0].request.as_ref().unwrap().payload,
            DecodedPayload::Json { .. }
        ));

        assert_eq!(txs[1].tag, "WS#2");
        assert_eq!(txs[1].operation, "TEXT");
        assert!(txs[1].badges.contains(&"permessage-deflate".to_string()));
        assert!(matches!(
            txs[1].response.as_ref().unwrap().payload,
            DecodedPayload::Json { .. }
        ));

        assert_eq!(txs[2].tag, "WS#3");
        assert_eq!(txs[2].operation, "CLOSE");
        assert_eq!(txs[2].severity, TxSeverity::Error);
        assert!(txs[2].status_text.contains("1011"));
        assert!(
            txs[2]
                .error_detail
                .as_deref()
                .unwrap()
                .contains("server crash")
        );
    }
}
