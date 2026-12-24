//! Passive byte-level HTTP/1.0 & HTTP/1.1 stream parser operating on [`ReassembledStream`].
//!
//! Supports keep-alive pipelining, RFC 9112 chunked transfer encoding, `Content-Length`,
//! `gzip`/`deflate` decompression, and structured JSON/Form/Multipart payload decoding.

use crate::payload::{
    HttpMessage, HttpTransaction, HttpVersion, ReassembledStream, decode_payload,
    decode_query_params, decompress_body,
};

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"HEAD ",
    b"OPTIONS ",
    b"CONNECT ",
    b"TRACE ",
];

/// Returns `true` if `bytes` begins with a recognizable HTTP/1.0 or HTTP/1.1 request or status line.
pub fn looks_like_http1(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"HTTP/1.0 ") || bytes.starts_with(b"HTTP/1.1 ") {
        return true;
    }
    if HTTP_METHODS.iter().any(|m| bytes.starts_with(m)) {
        let line_end = bytes
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(bytes.len().min(2048));
        let line = &bytes[..line_end.min(2048)];
        return find_subslice(line, b"HTTP/1.").is_some();
    }
    false
}

/// Parses zero or more sequential HTTP/1.0 or HTTP/1.1 messages from a directional byte stream.
pub fn parse_http1_messages(
    stream: &ReassembledStream,
    is_request_stream: bool,
    default_scheme: &str,
) -> Vec<HttpMessage> {
    parse_http1_messages_with_methods(stream, is_request_stream, default_scheme, &[])
}

fn parse_http1_messages_with_methods(
    stream: &ReassembledStream,
    is_request_stream: bool,
    default_scheme: &str,
    request_methods: &[Option<&str>],
) -> Vec<HttpMessage> {
    let data = &stream.bytes;
    let mut messages = Vec::new();
    let mut cursor = 0usize;
    let mut req_method_idx = 0usize;

    while cursor < data.len() {
        // Skip optional stray CRLF padding between pipelined messages.
        while cursor < data.len() && matches!(data[cursor], b'\r' | b'\n') {
            cursor += 1;
        }
        if cursor >= data.len() {
            break;
        }
        if !looks_like_http1(&data[cursor..]) {
            break;
        }

        let msg_start = cursor;
        let Some((header_end, body_offset)) = find_header_terminator(&data[cursor..]) else {
            break;
        };
        let header_bytes = &data[cursor..cursor + header_end];
        let header_text = String::from_utf8_lossy(header_bytes);

        let mut lines = header_text.split('\n').map(|l| l.trim_end_matches('\r'));
        let Some(start_line) = lines.next() else {
            break;
        };

        let mut version = HttpVersion::Http11;
        let mut method: Option<String> = None;
        let mut path: Option<String> = None;
        let mut status: Option<u16> = None;
        let mut reason: Option<String> = None;

        if is_request_stream {
            let mut parts = start_line.split_whitespace();
            let Some(m) = parts.next() else {
                break;
            };
            let Some(p) = parts.next() else {
                break;
            };
            let ver_str = parts.next().unwrap_or("HTTP/1.1");
            if ver_str == "HTTP/1.0" {
                version = HttpVersion::Http10;
            }
            method = Some(m.to_string());
            path = Some(p.to_string());
        } else {
            let mut parts = start_line.splitn(3, ' ');
            let ver_str = parts.next().unwrap_or("HTTP/1.1");
            if ver_str == "HTTP/1.0" {
                version = HttpVersion::Http10;
            }
            let Some(code_str) = parts.next() else {
                break;
            };
            let Ok(code) = code_str.trim().parse::<u16>() else {
                break;
            };
            status = Some(code);
            let r = parts.next().unwrap_or("").trim();
            if !r.is_empty() {
                reason = Some(r.to_string());
            }
        }

        let mut headers = Vec::new();
        let mut host: Option<String> = None;
        let mut content_type: Option<String> = None;
        let mut content_encoding: Option<String> = None;
        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;

        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("host") {
                    host = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("content-encoding") {
                    content_encoding = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("transfer-encoding") {
                    if val.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                } else if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().ok();
                }
                headers.push((key.to_string(), val.to_string()));
            }
        }

        let body_start = cursor + body_offset;
        let remaining = &data[body_start..];
        let is_interim_response = !is_request_stream
            && status.is_some_and(|code| (100..200).contains(&code) && code != 101);
        let is_bodiless_response = !is_request_stream
            && status.is_some_and(|code| (100..200).contains(&code) || matches!(code, 204 | 304));
        let paired_req_is_head = !is_request_stream
            && !is_interim_response
            && request_methods
                .get(req_method_idx)
                .and_then(|m| *m)
                .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
        let is_head_request = is_request_stream
            && method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));

        let (raw_body, body_consumed, was_chunked) =
            if is_bodiless_response || is_head_request || paired_req_is_head {
                (Vec::new(), 0usize, false)
            } else if is_chunked {
                let (decoded, consumed) = decode_chunked_body(remaining);
                (decoded, consumed, true)
            } else if let Some(len) = content_length {
                let actual = len.min(remaining.len());
                (remaining[..actual].to_vec(), actual, false)
            } else if !is_request_stream {
                // Response without Content-Length or chunked: read until next HTTP/1.x message or EOF.
                let next_msg = find_next_http1_boundary(remaining).unwrap_or(remaining.len());
                (remaining[..next_msg].to_vec(), next_msg, false)
            } else {
                (Vec::new(), 0usize, false)
            };

        let msg_end = body_start + body_consumed;
        cursor = msg_end;
        if !is_request_stream && !is_interim_response {
            req_method_idx += 1;
        }

        let raw_body_len = raw_body.len();
        let (decoded_body_bytes, decompression_error) =
            decompress_body(&raw_body, content_encoding.as_deref());
        let payload = decode_payload(&decoded_body_bytes, content_type.as_deref());
        let query_params = path.as_deref().map(decode_query_params).unwrap_or_default();

        let packet_ids = stream.packet_ids_for_range(msg_start, msg_end);
        let timestamp_ns = stream.first_timestamp_for_range(msg_start, msg_end);

        messages.push(HttpMessage {
            version,
            is_request: is_request_stream,
            method,
            path,
            authority: host,
            scheme: is_request_stream.then(|| default_scheme.to_string()),
            status,
            reason,
            headers,
            query_params,
            content_type,
            content_encoding,
            was_chunked,
            raw_body_len,
            decoded_body_bytes,
            decompression_error,
            payload,
            packet_ids,
            stream_range: (msg_start, msg_end),
            timestamp_ns,
        });
    }

    messages
}

/// Dissects outbound and inbound reassembled TCP streams and pairs HTTP/1.x requests with
/// responses in FIFO keep-alive order.
pub fn dissect_http1_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
    default_scheme: &str,
) -> Vec<HttpTransaction> {
    let req_msgs = parse_http1_messages(outbound, true, default_scheme);
    let req_methods: Vec<Option<&str>> = req_msgs.iter().map(|r| r.method.as_deref()).collect();
    let resp_msgs = parse_http1_messages_with_methods(inbound, false, default_scheme, &req_methods);

    let mut reqs = req_msgs.into_iter();
    let mut resps = resp_msgs.into_iter().filter(|r| {
        !r.status
            .is_some_and(|code| (100..200).contains(&code) && code != 101)
    });

    let mut transactions = Vec::new();
    let mut index = 0usize;

    loop {
        let request = reqs.next();
        let response = resps.next();
        if request.is_none() && response.is_none() {
            break;
        }
        let version = request
            .as_ref()
            .map(|r| r.version)
            .or_else(|| response.as_ref().map(|r| r.version))
            .unwrap_or(HttpVersion::Http11);
        let duration_ns = match (
            request.as_ref().and_then(|r| r.timestamp_ns),
            response.as_ref().and_then(|r| r.timestamp_ns),
        ) {
            (Some(req_ts), Some(resp_ts)) => Some(resp_ts.saturating_sub(req_ts)),
            _ => None,
        };

        transactions.push(HttpTransaction {
            index,
            version,
            request,
            response,
            duration_ns,
        });
        index += 1;
    }

    transactions
}

/// Finds the header block terminator (`\r\n\r\n` or `\n\n`), returning `(header_end, body_offset)`.
fn find_header_terminator(bytes: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = find_subslice(bytes, b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    if let Some(pos) = find_subslice(bytes, b"\n\n") {
        return Some((pos, pos + 2));
    }
    None
}

/// Decodes RFC 9112 `Transfer-Encoding: chunked` payload bytes.
///
/// Returns `(decoded_body, bytes_consumed_from_input)`. Handles chunk extensions (`;...`),
/// optional trailer headers, and truncated final chunks gracefully.
fn decode_chunked_body(input: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < input.len() {
        let Some(rel_nl) = input[pos..].iter().position(|&b| b == b'\n') else {
            // Incomplete chunk size line at end of capture.
            break;
        };
        let line_end = pos + rel_nl;
        let line = &input[pos..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let size_token = line.split(|&b| b == b';').next().unwrap_or(line);
        let Ok(size_str) = std::str::from_utf8(size_token) else {
            break;
        };
        let Ok(chunk_len) = usize::from_str_radix(size_str.trim(), 16) else {
            break;
        };

        pos = line_end + 1;

        if chunk_len == 0 {
            // Skip optional trailers up to the terminating empty line.
            while pos < input.len() {
                if input[pos..].starts_with(b"\r\n") {
                    pos += 2;
                    break;
                }
                if input[pos] == b'\n' {
                    pos += 1;
                    break;
                }
                if let Some(next_nl) = input[pos..].iter().position(|&b| b == b'\n') {
                    pos += next_nl + 1;
                } else {
                    pos = input.len();
                    break;
                }
            }
            break;
        }

        let available = input.len().saturating_sub(pos);
        let take = chunk_len.min(available);
        out.extend_from_slice(&input[pos..pos + take]);
        pos += take;

        // If the chunk was truncated before completing, stop here.
        if take < chunk_len {
            break;
        }

        // Consume trailing CRLF or LF after chunk payload.
        if input[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if input.get(pos) == Some(&b'\n') {
            pos += 1;
        }
    }

    (out, pos)
}

fn find_next_http1_boundary(bytes: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        if let Some(rel) = bytes[pos..].iter().position(|&b| b == b'\n') {
            let candidate = pos + rel + 1;
            if candidate < bytes.len() && looks_like_http1(&bytes[candidate..]) {
                return Some(candidate);
            }
            pos = candidate;
        } else {
            break;
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use wirefin_core::{Direction, PacketId};

    use crate::payload::{DecodedPayload, StreamSegment};

    use super::*;

    fn make_stream(dir: Direction, bytes: &[u8], ts_ns: u64) -> ReassembledStream {
        ReassembledStream {
            direction: Some(dir),
            bytes: bytes.to_vec(),
            segments: vec![StreamSegment {
                packet_id: PacketId(1),
                frame_no: 1,
                timestamp_ns: ts_ns,
                stream_start: 0,
                stream_end: bytes.len(),
                frame_offset: 54,
            }],
            ..ReassembledStream::default()
        }
    }

    #[test]
    fn parses_chunked_gzip_json_keepalive_pair() {
        let req_bytes = concat!(
            "POST /v1/orders?page=2&tag=fast HTTP/1.1\r\n",
            "Host: api.example.com\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 13\r\n\r\n",
            "{\"item\":\"ok\"}",
            "GET /v1/ping HTTP/1.1\r\n",
            "Host: api.example.com\r\n\r\n",
        )
        .as_bytes();

        let json_body = br#"{"status":"created","id":42}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json_body).unwrap();
        let gz = enc.finish().unwrap();

        let mut resp_bytes = Vec::new();
        resp_bytes.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        let split = gz.len() / 2;
        resp_bytes.extend_from_slice(format!("{:x};ext=1\r\n", split).as_bytes());
        resp_bytes.extend_from_slice(&gz[..split]);
        resp_bytes.extend_from_slice(b"\r\n");
        resp_bytes.extend_from_slice(format!("{:x}\r\n", gz.len() - split).as_bytes());
        resp_bytes.extend_from_slice(&gz[split..]);
        resp_bytes.extend_from_slice(b"\r\n0\r\nX-Trailer: done\r\n\r\n");
        resp_bytes.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");

        let outbound = make_stream(Direction::Outbound, req_bytes, 1_000_000);
        let inbound = make_stream(Direction::Inbound, &resp_bytes, 16_000_000);

        let txns = dissect_http1_streams(&outbound, &inbound, "http");
        assert_eq!(txns.len(), 2);

        let t0 = &txns[0];
        assert_eq!(t0.duration_ns, Some(15_000_000));
        let req0 = t0.request.as_ref().unwrap();
        assert_eq!(req0.method.as_deref(), Some("POST"));
        assert_eq!(
            req0.query_params,
            vec![
                ("page".to_string(), "2".to_string()),
                ("tag".to_string(), "fast".to_string())
            ]
        );
        assert!(matches!(req0.payload, DecodedPayload::Json { .. }));

        let resp0 = t0.response.as_ref().unwrap();
        assert_eq!(resp0.status, Some(200));
        assert!(resp0.was_chunked);
        assert_eq!(resp0.decoded_body_bytes, json_body);
        assert!(resp0.decompression_error.is_none());
        match &resp0.payload {
            DecodedPayload::Json { key_count, .. } => assert_eq!(*key_count, 2),
            other => panic!("expected Json payload, got {other:?}"),
        }

        let t1 = &txns[1];
        assert_eq!(
            t1.request.as_ref().unwrap().path.as_deref(),
            Some("/v1/ping")
        );
        assert_eq!(t1.response.as_ref().unwrap().status, Some(204));
        assert!(matches!(
            t1.response.as_ref().unwrap().payload,
            DecodedPayload::Empty
        ));
    }

    #[test]
    fn handles_truncated_chunked_response_gracefully() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nhello";
        let inbound = make_stream(Direction::Inbound, resp, 5_000);
        let msgs = parse_http1_messages(&inbound, false, "http");
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].was_chunked);
        assert_eq!(msgs[0].decoded_body_bytes, b"hello");
    }

    #[test]
    fn handles_orphan_response_and_unanswered_request() {
        let req_only = make_stream(
            Direction::Outbound,
            b"GET /pending HTTP/1.1\r\nHost: example.com\r\n\r\n",
            100,
        );
        let empty = ReassembledStream::default();
        let txns = dissect_http1_streams(&req_only, &empty, "http");
        assert_eq!(txns.len(), 1);
        assert!(txns[0].request.is_some());
        assert!(txns[0].response.is_none());

        let resp_only = make_stream(
            Direction::Inbound,
            b"HTTP/1.0 200 OK\r\n\r\nplain body",
            200,
        );
        let txns = dissect_http1_streams(&empty, &resp_only, "http");
        assert_eq!(txns.len(), 1);
        assert!(txns[0].request.is_none());
        let r = txns[0].response.as_ref().unwrap();
        assert_eq!(r.version, HttpVersion::Http10);
        assert_eq!(r.decoded_body_bytes, b"plain body");
    }

    #[test]
    fn pairs_100_continue_and_head_requests_without_desync() {
        let reqs = make_stream(
            Direction::Outbound,
            b"POST /up HTTP/1.1\r\nHost: ex\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhiGET /next HTTP/1.1\r\nHost: ex\r\n\r\n",
            100,
        );
        let resps = make_stream(
            Direction::Inbound,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext",
            200,
        );
        let txns = dissect_http1_streams(&reqs, &resps, "http");
        assert_eq!(txns.len(), 2);
        assert_eq!(txns[0].response.as_ref().unwrap().status, Some(200));
        assert_eq!(txns[0].response.as_ref().unwrap().decoded_body_bytes, b"ok");
        assert_eq!(
            txns[1].request.as_ref().unwrap().path.as_deref(),
            Some("/next")
        );
        assert_eq!(
            txns[1].response.as_ref().unwrap().decoded_body_bytes,
            b"next"
        );

        // HEAD followed by GET
        let reqs2 = make_stream(
            Direction::Outbound,
            b"HEAD /a HTTP/1.1\r\nHost: ex\r\n\r\nGET /b HTTP/1.1\r\nHost: ex\r\n\r\n",
            100,
        );
        let resps2 = make_stream(
            Direction::Inbound,
            b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody",
            200,
        );
        let txns2 = dissect_http1_streams(&reqs2, &resps2, "http");
        assert_eq!(txns2.len(), 2);
        assert_eq!(
            txns2[0].request.as_ref().unwrap().method.as_deref(),
            Some("HEAD")
        );
        assert!(
            txns2[0]
                .response
                .as_ref()
                .unwrap()
                .decoded_body_bytes
                .is_empty()
        );
        assert_eq!(
            txns2[1].request.as_ref().unwrap().path.as_deref(),
            Some("/b")
        );
        assert_eq!(
            txns2[1].response.as_ref().unwrap().decoded_body_bytes,
            b"body"
        );
    }
}
