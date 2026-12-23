//! gRPC HTTP/2 dissector: length-prefixed framing, optional compression, Protobuf/JSON decoding,
//! and status/trailer extraction.

use percent_encoding::percent_decode_str;
use serde_json::Value;

use crate::payload::{DecodedPayload, HttpTransaction, decompress_body};
use crate::protobuf::decode_protobuf_to_json;
use crate::transaction::{ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity};

/// Returns `true` if the HTTP transaction carries a `content-type: application/grpc*` header.
pub fn is_grpc_http_tx(tx: &HttpTransaction) -> bool {
    let has_grpc_ct = |msg: &crate::payload::HttpMessage| -> bool {
        msg.content_type
            .as_deref()
            .or_else(|| msg.header("content-type"))
            .is_some_and(|ct| {
                ct.trim()
                    .to_ascii_lowercase()
                    .starts_with("application/grpc")
            })
    };
    tx.request.as_ref().is_some_and(has_grpc_ct) || tx.response.as_ref().is_some_and(has_grpc_ct)
}

/// Maps an official gRPC status code (`0..=16`) to its canonical enum name.
pub fn grpc_status_name(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN_CODE",
    }
}

/// Decodes one or more 5-byte gRPC Length-Prefixed-Message frames:
/// `[compressed_flag: u8][msg_len: u32 BE][msg_bytes]`.
///
/// Returns `(payload, message_count, badges, note)`.
pub fn decode_grpc_frames(
    body: &[u8],
    encoding: Option<&str>,
) -> (DecodedPayload, usize, Vec<String>, Option<String>) {
    if body.is_empty() {
        return (DecodedPayload::Empty, 0, Vec::new(), None);
    }

    let mut pos = 0usize;
    let mut values: Vec<Value> = Vec::new();
    let mut message_count = 0usize;
    let mut saw_compressed = false;
    let mut saw_json = false;
    let mut saw_protobuf = false;
    let mut note: Option<String> = None;

    while pos < body.len() {
        let Some(header) = body.get(pos..pos + 5) else {
            note = Some(format!(
                "Truncated gRPC frame header ({} bytes remaining)",
                body.len() - pos
            ));
            break;
        };
        let compressed_flag = header[0];
        if compressed_flag > 1 {
            note = Some(format!("Invalid gRPC compression flag: {compressed_flag}"));
            break;
        }
        let msg_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let payload_start = pos + 5;
        let Some(payload_end) = payload_start.checked_add(msg_len) else {
            note = Some("gRPC frame length overflow".to_string());
            break;
        };
        let Some(raw_msg) = body.get(payload_start..payload_end) else {
            note = Some(format!(
                "Truncated gRPC frame (expected {msg_len}B, got {}B)",
                body.len().saturating_sub(payload_start)
            ));
            break;
        };
        pos = payload_end;
        message_count += 1;

        let msg_bytes = if compressed_flag == 1 {
            saw_compressed = true;
            let enc = encoding.unwrap_or("gzip");
            let (decompressed, err) = decompress_body(raw_msg, Some(enc));
            if let Some(e) = err {
                note = Some(e);
            }
            decompressed
        } else {
            raw_msg.to_vec()
        };

        if let Some(val) = try_decode_grpc_message_json(&msg_bytes) {
            saw_json = true;
            values.push(val);
        } else if let Some(val) = decode_protobuf_to_json(&msg_bytes) {
            saw_protobuf = true;
            values.push(val);
        } else {
            values.push(serde_json::json!({
                "_binary": true,
                "size": msg_bytes.len(),
                "hint": "gRPC frame"
            }));
        }
    }

    let mut badges = Vec::new();
    if saw_compressed {
        badges.push(encoding.unwrap_or("gzip").to_string());
    }
    if saw_protobuf {
        badges.push("Protobuf".to_string());
    } else if saw_json {
        badges.push("JSON".to_string());
    }
    if message_count > 1 {
        badges.push(format!("{message_count} msgs"));
    }

    if message_count == 0 {
        let payload = DecodedPayload::Binary {
            mime: "application/grpc".to_string(),
            size: body.len(),
            magic_hint: Some("gRPC".to_string()),
        };
        return (payload, 0, badges, note);
    }

    let value = if values.len() == 1 {
        values.into_iter().next().unwrap_or(Value::Null)
    } else {
        Value::Array(values)
    };
    let key_count = match &value {
        Value::Object(m) => m.len(),
        Value::Array(a) => a.len(),
        _ => 1,
    };
    let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    let payload = DecodedPayload::Json {
        pretty,
        value,
        key_count,
    };
    (payload, message_count, badges, note)
}

fn try_decode_grpc_message_json(bytes: &[u8]) -> Option<Value> {
    let trimmed = bytes.trim_ascii();
    if (trimmed.starts_with(b"{") && trimmed.ends_with(b"}"))
        || (trimmed.starts_with(b"[") && trimmed.ends_with(b"]"))
    {
        serde_json::from_slice::<Value>(trimmed).ok()
    } else {
        None
    }
}

/// Upgrades an [`HttpTransaction`] recognized as gRPC into a unified [`ProtocolTransaction`].
pub fn upgrade_http_to_grpc_tx(tx: &HttpTransaction, default_scheme: &str) -> ProtocolTransaction {
    let mut ptx = ProtocolTransaction::from_http(tx, default_scheme);
    ptx.kind = ProtocolKind::Grpc;
    ptx.operation = "gRPC".to_string();

    if let Some(req) = &tx.request {
        ptx.target = req.path.clone().unwrap_or_else(|| "/".to_string());
    }

    let grpc_status: Option<u32> = tx
        .response
        .as_ref()
        .and_then(|r| r.header("grpc-status"))
        .and_then(|s| s.trim().parse::<u32>().ok());
    let grpc_message: Option<String> = tx
        .response
        .as_ref()
        .and_then(|r| r.header("grpc-message"))
        .map(|s| {
            percent_decode_str(s.trim())
                .decode_utf8_lossy()
                .into_owned()
        })
        .filter(|s| !s.is_empty());

    let http_status = tx.response.as_ref().and_then(|r| r.status);
    ptx.status_text = match grpc_status {
        Some(code) => format!("{code} {}", grpc_status_name(code)),
        None => http_status
            .map(|c| format!("HTTP {c}"))
            .unwrap_or_else(|| "…".to_string()),
    };

    ptx.severity = match grpc_status {
        Some(0) => match http_status {
            Some(c) if c >= 500 => TxSeverity::Error,
            Some(c) if c >= 400 => TxSeverity::Warn,
            _ => TxSeverity::Ok,
        },
        Some(_) => TxSeverity::Error,
        None => match http_status {
            Some(c) if c >= 500 => TxSeverity::Error,
            Some(c) if c >= 400 => TxSeverity::Warn,
            _ => TxSeverity::Ok,
        },
    };

    ptx.error_detail = match grpc_status {
        Some(code) if code != 0 => {
            let label = format!("gRPC {code} {}", grpc_status_name(code));
            match grpc_message {
                Some(ref msg) => Some(format!("{label}: {msg}")),
                None => Some(label),
            }
        }
        _ => grpc_message.clone().or(ptx.error_detail),
    };

    let mut extra_badges = vec!["gRPC".to_string()];

    if let Some(req) = &tx.request {
        let enc = req
            .header("grpc-encoding")
            .or(req.content_encoding.as_deref());
        let (payload, _count, badges, note) = decode_grpc_frames(&req.decoded_body_bytes, enc);
        for b in badges {
            if !extra_badges.contains(&b) {
                extra_badges.push(b);
            }
        }
        let raw_text = payload.formatted_text();
        ptx.request = Some(ProtocolMessageSide {
            label: "Request".to_string(),
            summary: req.summary_line(),
            metadata: req.headers.clone(),
            query_params: req.query_params.clone(),
            payload,
            raw_text,
            note: note.or_else(|| req.decompression_error.clone()),
            byte_len: req.stream_range.1.saturating_sub(req.stream_range.0),
            packet_ids: req.packet_ids.clone(),
            stream_range: req.stream_range,
        });
    }

    if let Some(resp) = &tx.response {
        let enc = resp
            .header("grpc-encoding")
            .or(resp.content_encoding.as_deref());
        let (payload, _count, badges, note) = decode_grpc_frames(&resp.decoded_body_bytes, enc);
        for b in badges {
            if !extra_badges.contains(&b) {
                extra_badges.push(b);
            }
        }
        let raw_text = payload.formatted_text();
        ptx.response = Some(ProtocolMessageSide {
            label: "Response".to_string(),
            summary: match grpc_status {
                Some(code) => format!("gRPC {code} {}", grpc_status_name(code)),
                None => resp.summary_line(),
            },
            metadata: resp.headers.clone(),
            query_params: Vec::new(),
            payload,
            raw_text,
            note: note.or_else(|| resp.decompression_error.clone()),
            byte_len: resp.stream_range.1.saturating_sub(resp.stream_range.0),
            packet_ids: resp.packet_ids.clone(),
            stream_range: resp.stream_range,
        });
    }

    for b in ptx.badges.drain(..).collect::<Vec<_>>() {
        if !extra_badges.contains(&b) {
            extra_badges.push(b);
        }
    }
    ptx.badges = extra_badges;
    ptx
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::payload::{HttpMessage, HttpVersion};

    fn grpc_frame(compressed: bool, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + msg.len());
        out.push(if compressed { 1 } else { 0 });
        out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        out.extend_from_slice(msg);
        out
    }

    #[test]
    fn maps_all_official_grpc_status_codes() {
        assert_eq!(grpc_status_name(0), "OK");
        assert_eq!(grpc_status_name(3), "INVALID_ARGUMENT");
        assert_eq!(grpc_status_name(5), "NOT_FOUND");
        assert_eq!(grpc_status_name(13), "INTERNAL");
        assert_eq!(grpc_status_name(16), "UNAUTHENTICATED");
        assert_eq!(grpc_status_name(99), "UNKNOWN_CODE");
    }

    #[test]
    fn decodes_gzip_protobuf_and_streaming_grpc_frames() {
        // Protobuf: field 1 = 42, field 2 = "alice"
        let proto = vec![0x08, 42, 0x12, 5, b'a', b'l', b'i', b'c', b'e'];
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&proto).unwrap();
        let gz = enc.finish().unwrap();

        let single = grpc_frame(true, &gz);
        let (payload, count, badges, note) = decode_grpc_frames(&single, Some("gzip"));
        assert!(note.is_none());
        assert_eq!(count, 1);
        assert!(badges.contains(&"gzip".to_string()));
        assert!(badges.contains(&"Protobuf".to_string()));
        match payload {
            DecodedPayload::Json { value, .. } => {
                assert_eq!(value["1"], Value::from(42u64));
                assert_eq!(value["2"], Value::String("alice".to_string()));
            }
            other => panic!("expected Json, got {other:?}"),
        }

        // Multiple streaming JSON messages.
        let mut stream = grpc_frame(false, br#"{"id":1}"#);
        stream.extend_from_slice(&grpc_frame(false, br#"{"id":2}"#));
        let (payload, count, badges, note) = decode_grpc_frames(&stream, None);
        assert!(note.is_none());
        assert_eq!(count, 2);
        assert!(badges.contains(&"2 msgs".to_string()));
        assert!(matches!(
            payload,
            DecodedPayload::Json {
                value: Value::Array(ref arr),
                ..
            } if arr.len() == 2
        ));
    }

    #[test]
    fn upgrades_http_transaction_with_grpc_error_and_percent_decoded_message() {
        let req_body = grpc_frame(false, &[0x08, 7]);
        let req = HttpMessage {
            version: HttpVersion::Http2 { stream_id: 3 },
            is_request: true,
            method: Some("POST".to_string()),
            path: Some("/orders.OrderService/GetOrder".to_string()),
            authority: Some("api.internal:50051".to_string()),
            scheme: Some("http".to_string()),
            status: None,
            reason: None,
            headers: vec![("content-type".to_string(), "application/grpc".to_string())],
            query_params: Vec::new(),
            content_type: Some("application/grpc".to_string()),
            content_encoding: None,
            was_chunked: false,
            raw_body_len: req_body.len(),
            decoded_body_bytes: req_body,
            decompression_error: None,
            payload: DecodedPayload::Empty,
            packet_ids: Vec::new(),
            stream_range: (0, 7),
            timestamp_ns: Some(1_000_000),
        };
        let resp = HttpMessage {
            version: HttpVersion::Http2 { stream_id: 3 },
            is_request: false,
            method: None,
            path: None,
            authority: None,
            scheme: None,
            status: Some(200),
            reason: Some("OK".to_string()),
            headers: vec![
                ("content-type".to_string(), "application/grpc".to_string()),
                ("grpc-status".to_string(), "13".to_string()),
                ("grpc-message".to_string(), "db%20timeout%21".to_string()),
            ],
            query_params: Vec::new(),
            content_type: Some("application/grpc".to_string()),
            content_encoding: None,
            was_chunked: false,
            raw_body_len: 0,
            decoded_body_bytes: Vec::new(),
            decompression_error: None,
            payload: DecodedPayload::Empty,
            packet_ids: Vec::new(),
            stream_range: (0, 0),
            timestamp_ns: Some(5_000_000),
        };
        let http_tx = HttpTransaction {
            index: 0,
            version: HttpVersion::Http2 { stream_id: 3 },
            request: Some(req),
            response: Some(resp),
            duration_ns: Some(4_000_000),
        };

        assert!(is_grpc_http_tx(&http_tx));
        let ptx = upgrade_http_to_grpc_tx(&http_tx, "http");
        assert_eq!(ptx.kind, ProtocolKind::Grpc);
        assert_eq!(ptx.operation, "gRPC");
        assert_eq!(ptx.target, "/orders.OrderService/GetOrder");
        assert_eq!(ptx.status_text, "13 INTERNAL");
        assert_eq!(ptx.severity, TxSeverity::Error);
        assert_eq!(
            ptx.error_detail.as_deref(),
            Some("gRPC 13 INTERNAL: db timeout!")
        );
    }
}
