//! Shared stream-reassembly, decompression, structured payload decoding, and HTTP transaction
//! models consumed by HTTP/1.1, HTTP/2, TLS/TLCP recursive dissection, and desktop UI views.

use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use wirefin_core::{Direction, PacketId};

/// Hard cap on decompressed payload size (8 MiB) to defend against zip/gzip bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

/// Maps a contiguous slice inside a reassembled or decrypted byte stream back to its source frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSegment {
    pub packet_id: PacketId,
    pub frame_no: u64,
    pub timestamp_ns: u64,
    /// Half-open byte offset inside `ReassembledStream::bytes`.
    pub stream_start: usize,
    pub stream_end: usize,
    /// Starting byte offset inside the original captured frame (or `0` for decrypted streams).
    pub frame_offset: usize,
}

/// One directional byte stream (Client -> Server or Server -> Client) reconstructed from TCP
/// segments or decrypted TLS/TLCP records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReassembledStream {
    pub direction: Option<Direction>,
    pub bytes: Vec<u8>,
    pub segments: Vec<StreamSegment>,
    pub retransmit_count: usize,
    pub out_of_order_count: usize,
    pub gap_count: usize,
    /// True for datagram-oriented transports (e.g. UDP) where each segment is an independent message.
    pub is_datagram: bool,
}

impl ReassembledStream {
    /// Returns the distinct packet IDs overlapping `[start, end)` in stream order.
    pub fn packet_ids_for_range(&self, start: usize, end: usize) -> Vec<PacketId> {
        let mut ids = Vec::new();
        for seg in &self.segments {
            if seg.stream_end > start && seg.stream_start < end && !ids.contains(&seg.packet_id) {
                ids.push(seg.packet_id);
            }
        }
        ids
    }

    /// Returns the earliest timestamp among packets overlapping `[start, end)`.
    pub fn first_timestamp_for_range(&self, start: usize, end: usize) -> Option<u64> {
        self.segments
            .iter()
            .find(|seg| seg.stream_end > start && seg.stream_start < end)
            .map(|seg| seg.timestamp_ns)
    }

    /// Returns the latest timestamp among packets overlapping `[start, end)`.
    pub fn last_timestamp_for_range(&self, start: usize, end: usize) -> Option<u64> {
        self.segments
            .iter()
            .rev()
            .find(|seg| seg.stream_end > start && seg.stream_start < end)
            .map(|seg| seg.timestamp_ns)
    }
}

/// One part extracted from a `multipart/form-data` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub size: usize,
    pub text_preview: Option<String>,
}

/// Structured decoded representation of an application-layer payload body.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedPayload {
    Empty,
    Json {
        pretty: String,
        value: Value,
        key_count: usize,
    },
    FormUrlEncoded {
        pairs: Vec<(String, String)>,
        as_json: String,
    },
    Multipart {
        boundary: String,
        parts: Vec<MultipartPart>,
        summary_json: String,
    },
    Text {
        subtype: String,
        text: String,
    },
    Binary {
        mime: String,
        size: usize,
        magic_hint: Option<String>,
    },
}

impl DecodedPayload {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Json { .. } => "JSON",
            Self::FormUrlEncoded { .. } => "Form",
            Self::Multipart { .. } => "Multipart",
            Self::Text { .. } => "Text",
            Self::Binary { .. } => "Binary",
        }
    }

    /// Converts this payload into a native `serde_json::Value` for structured transaction export.
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Empty => Value::Null,
            Self::Json { value, .. } => value.clone(),
            Self::FormUrlEncoded { pairs, .. } => {
                let mut map = Map::new();
                for (k, v) in pairs {
                    map.insert(k.clone(), Value::String(v.clone()));
                }
                Value::Object(map)
            }
            Self::Multipart {
                boundary, parts, ..
            } => {
                let items: Vec<Value> = parts
                    .iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "filename": p.filename,
                            "content_type": p.content_type,
                            "size": p.size,
                            "preview": p.text_preview,
                        })
                    })
                    .collect();
                json!({ "boundary": boundary, "parts": items })
            }
            Self::Text { text, .. } => Value::String(text.clone()),
            Self::Binary {
                mime,
                size,
                magic_hint,
            } => json!({
                "_binary": true,
                "mime": mime,
                "size": size,
                "hint": magic_hint,
            }),
        }
    }

    /// Returns the best human-readable formatted text representation for display or copying.
    pub fn formatted_text(&self) -> Option<String> {
        match self {
            Self::Empty => None,
            Self::Json { pretty, .. } => Some(pretty.clone()),
            Self::FormUrlEncoded { as_json, .. } => Some(as_json.clone()),
            Self::Multipart { summary_json, .. } => Some(summary_json.clone()),
            Self::Text { text, .. } => Some(text.clone()),
            Self::Binary {
                mime,
                size,
                magic_hint,
            } => Some(match magic_hint {
                Some(hint) => format!("[Binary {mime} · {size} B · {hint}]"),
                None => format!("[Binary {mime} · {size} B]"),
            }),
        }
    }
}

/// Protocol version tag for unified HTTP/1.1 & HTTP/2 transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
    Http2 { stream_id: u32 },
}

impl HttpVersion {
    pub fn label(self) -> String {
        match self {
            Self::Http10 => "HTTP/1.0".to_string(),
            Self::Http11 => "HTTP/1.1".to_string(),
            Self::Http2 { stream_id } => format!("HTTP/2 · Stream #{stream_id}"),
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 { .. } => "HTTP/2",
        }
    }
}

/// Complete decoded HTTP request or response message reconstructed across TCP segments or TLS records.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpMessage {
    pub version: HttpVersion,
    pub is_request: bool,
    pub method: Option<String>,
    pub path: Option<String>,
    pub authority: Option<String>,
    pub scheme: Option<String>,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub headers: Vec<(String, String)>,
    pub query_params: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub was_chunked: bool,
    pub raw_body_len: usize,
    pub decoded_body_bytes: Vec<u8>,
    pub decompression_error: Option<String>,
    pub payload: DecodedPayload,
    /// Owning packet IDs covering headers and body.
    pub packet_ids: Vec<PacketId>,
    /// Stream byte range `[start, end)` inside the directional stream.
    pub stream_range: (usize, usize),
    pub timestamp_ns: Option<u64>,
}

impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn full_url(&self) -> Option<String> {
        if !self.is_request {
            return None;
        }
        let path = self.path.as_deref().unwrap_or("/");
        if path.starts_with("http://") || path.starts_with("https://") {
            return Some(path.to_string());
        }
        let host = self
            .authority
            .as_deref()
            .or_else(|| self.header("host"))
            .unwrap_or("localhost");
        let scheme = self.scheme.as_deref().unwrap_or("http");
        Some(format!("{scheme}://{host}{path}"))
    }

    pub fn summary_line(&self) -> String {
        if self.is_request {
            format!(
                "{} {}",
                self.method.as_deref().unwrap_or("REQ"),
                self.path.as_deref().unwrap_or("/")
            )
        } else {
            let status = self.status.unwrap_or(0);
            match self.reason.as_deref().filter(|r| !r.is_empty()) {
                Some(reason) => format!("{status} {reason}"),
                None => format!("HTTP {status}"),
            }
        }
    }

    /// Generates an executable `curl` command including headers and body payload when present.
    pub fn to_curl(&self, default_scheme: &str) -> Option<String> {
        if !self.is_request {
            return None;
        }
        let method = self.method.as_deref().unwrap_or("GET");
        let host = self
            .authority
            .as_deref()
            .or_else(|| self.header("host"))
            .unwrap_or("localhost");
        let scheme = self.scheme.as_deref().unwrap_or(default_scheme);
        let path = self.path.as_deref().unwrap_or("/");
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{scheme}://{host}{path}")
        };
        let mut cmd = format!("curl -X {method} '{}'", shell_single_escape(&url));
        for (k, v) in &self.headers {
            if k.starts_with(':')
                || k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            cmd.push_str(&format!(
                " -H '{}: {}'",
                shell_single_escape(k),
                shell_single_escape(v)
            ));
        }
        if !self.decoded_body_bytes.is_empty()
            && let Ok(body_str) = std::str::from_utf8(&self.decoded_body_bytes)
            && body_str.len() <= 8192
        {
            cmd.push_str(&format!(" --data-raw '{}'", shell_single_escape(body_str)));
        }
        Some(cmd)
    }

    pub fn to_json_value(&self) -> Value {
        let mut hdr_map = Map::new();
        for (k, v) in &self.headers {
            if let Some(existing) = hdr_map.get_mut(k) {
                match existing {
                    Value::Array(arr) => arr.push(Value::String(v.clone())),
                    other => {
                        let old = std::mem::replace(other, Value::Null);
                        *other = Value::Array(vec![old, Value::String(v.clone())]);
                    }
                }
            } else {
                hdr_map.insert(k.clone(), Value::String(v.clone()));
            }
        }
        let mut query_map = Map::new();
        for (k, v) in &self.query_params {
            query_map.insert(k.clone(), Value::String(v.clone()));
        }

        if self.is_request {
            json!({
                "version": self.version.short_label(),
                "method": self.method,
                "url": self.full_url(),
                "path": self.path,
                "query": Value::Object(query_map),
                "headers": Value::Object(hdr_map),
                "encoding": {
                    "content_type": self.content_type,
                    "content_encoding": self.content_encoding,
                    "chunked": self.was_chunked,
                    "raw_bytes": self.raw_body_len,
                    "decoded_bytes": self.decoded_body_bytes.len(),
                },
                "body": self.payload.to_json_value(),
            })
        } else {
            json!({
                "version": self.version.short_label(),
                "status": self.status,
                "reason": self.reason,
                "headers": Value::Object(hdr_map),
                "encoding": {
                    "content_type": self.content_type,
                    "content_encoding": self.content_encoding,
                    "chunked": self.was_chunked,
                    "raw_bytes": self.raw_body_len,
                    "decoded_bytes": self.decoded_body_bytes.len(),
                },
                "body": self.payload.to_json_value(),
            })
        }
    }
}

/// One paired HTTP/1.1 or HTTP/2 Request + Response transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpTransaction {
    pub index: usize,
    pub version: HttpVersion,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub duration_ns: Option<u64>,
}

impl HttpTransaction {
    pub fn title(&self) -> String {
        let req_part = self
            .request
            .as_ref()
            .map(HttpMessage::summary_line)
            .unwrap_or_else(|| "(No Request)".to_string());
        let resp_part = self
            .response
            .as_ref()
            .and_then(|r| r.status.map(|s| format!(" -> {s}")))
            .unwrap_or_default();
        format!("{req_part}{resp_part}")
    }

    pub fn involves_packet(&self, pid: PacketId) -> bool {
        self.request
            .as_ref()
            .is_some_and(|m| m.packet_ids.contains(&pid))
            || self
                .response
                .as_ref()
                .is_some_and(|m| m.packet_ids.contains(&pid))
    }

    /// Exports the entire paired HTTP Request + Response (including parsed JSON bodies) as clean JSON.
    pub fn to_pretty_json(&self) -> String {
        let obj = json!({
            "protocol": self.version.label(),
            "duration_ms": self.duration_ns.map(|ns| (ns as f64 / 1_000_000.0 * 100.0).round() / 100.0),
            "request": self.request.as_ref().map(HttpMessage::to_json_value),
            "response": self.response.as_ref().map(HttpMessage::to_json_value),
        });
        serde_json::to_string_pretty(&obj).unwrap_or_else(|_| obj.to_string())
    }
}

/// Decodes URL query parameters from a path like `/api/users?page=2&q=hello+world`.
pub fn decode_query_params(path: &str) -> Vec<(String, String)> {
    let Some((_, query)) = path.split_once('?') else {
        return Vec::new();
    };
    let query = query.split('#').next().unwrap_or(query);
    parse_urlencoded_pairs(query)
}

/// Parses `application/x-www-form-urlencoded` or query-string `k=v&...` pairs with `+` and `%XX` decoding.
pub fn parse_urlencoded_pairs(input: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for segment in input.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = segment.split_once('=').unwrap_or((segment, ""));
        let k = decode_form_component(raw_k);
        let v = decode_form_component(raw_v);
        if !k.is_empty() || !v.is_empty() {
            pairs.push((k, v));
        }
    }
    pairs
}

fn decode_form_component(raw: &str) -> String {
    let replaced = raw.replace('+', " ");
    percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

/// Decompresses HTTP `Content-Encoding` (`gzip`, `x-gzip`, `deflate`) with an 8 MiB safety cap.
///
/// Returns `(decoded_bytes, error_note)` — when unsupported (`br`, `zstd`) or corrupt, returns
/// the original raw bytes along with a descriptive `error_note`.
pub fn decompress_body(raw: &[u8], content_encoding: Option<&str>) -> (Vec<u8>, Option<String>) {
    if raw.is_empty() {
        return (Vec::new(), None);
    }
    let Some(enc_raw) = content_encoding else {
        // Also sniff raw gzip magic (`1f 8b`) when Content-Encoding header was omitted.
        if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
            if let Ok(out) = read_capped(GzDecoder::new(raw)) {
                return (out, None);
            }
        }
        return (raw.to_vec(), None);
    };

    let enc = enc_raw.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" {
        return (raw.to_vec(), None);
    }

    // Handle chained encodings like `gzip` or `deflate` in reverse application order.
    let layers: Vec<&str> = enc
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut current = raw.to_vec();
    for layer in layers.into_iter().rev() {
        match layer {
            "identity" => {}
            "gzip" | "x-gzip" => match read_capped(GzDecoder::new(current.as_slice())) {
                Ok(out) => current = out,
                Err(e) => return (raw.to_vec(), Some(format!("gzip 解压失败：{e}"))),
            },
            "deflate" => {
                // RFC 9110 deflate is zlib-wrapped, though some servers send raw deflate.
                match read_capped(ZlibDecoder::new(current.as_slice()))
                    .or_else(|_| read_capped(DeflateDecoder::new(current.as_slice())))
                {
                    Ok(out) => current = out,
                    Err(e) => return (raw.to_vec(), Some(format!("deflate 解压失败：{e}"))),
                }
            }
            other => {
                return (
                    raw.to_vec(),
                    Some(format!("暂未内置 `{other}` 解压算法，已展示原始载荷")),
                );
            }
        }
    }
    (current, None)
}

fn read_capped<R: Read>(reader: R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() > MAX_DECOMPRESSED_BYTES {
        buf.truncate(MAX_DECOMPRESSED_BYTES);
    }
    Ok(buf)
}

/// Decodes a decompressed application-layer payload into a structured [`DecodedPayload`].
pub fn decode_payload(body: &[u8], content_type: Option<&str>) -> DecodedPayload {
    if body.is_empty() {
        return DecodedPayload::Empty;
    }

    let ct_full = content_type.unwrap_or("").trim();
    let ct_mime = ct_full
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // 1. Multipart form-data
    if ct_mime == "multipart/form-data"
        && let Some(boundary) = extract_boundary(ct_full)
        && let Some(parts) = parse_multipart(body, &boundary)
    {
        let summary_val: Vec<Value> = parts
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "filename": p.filename,
                    "content_type": p.content_type,
                    "size": p.size,
                    "preview": p.text_preview,
                })
            })
            .collect();
        let summary_json =
            serde_json::to_string_pretty(&summary_val).unwrap_or_else(|_| "[]".to_string());
        return DecodedPayload::Multipart {
            boundary,
            parts,
            summary_json,
        };
    }

    // 2. UTF-8 text-based formats (JSON, Form, XML/HTML/SSE/Plain)
    if let Ok(text) = std::str::from_utf8(body) {
        let trimmed = text.trim();

        // 2a. Explicit JSON or sniffed JSON object/array
        let looks_json = ct_mime == "application/json"
            || ct_mime.ends_with("+json")
            || ct_mime == "text/json"
            || ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')));
        if looks_json && let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let key_count = match &val {
                Value::Object(m) => m.len(),
                Value::Array(a) => a.len(),
                _ => 1,
            };
            let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| trimmed.to_string());
            return DecodedPayload::Json {
                pretty,
                value: val,
                key_count,
            };
        }

        // 2b. application/x-www-form-urlencoded
        if ct_mime == "application/x-www-form-urlencoded" {
            let pairs = parse_urlencoded_pairs(trimmed);
            let mut map = Map::new();
            for (k, v) in &pairs {
                map.insert(k.clone(), Value::String(v.clone()));
            }
            let as_json =
                serde_json::to_string_pretty(&Value::Object(map)).unwrap_or_else(|_| "{}".into());
            return DecodedPayload::FormUrlEncoded { pairs, as_json };
        }

        // 2c. Clean readable UTF-8 text (allow control chars only if minimal)
        let ctrl_count = text
            .chars()
            .filter(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
            .count();
        let total_chars = text.chars().count().max(1);
        if ctrl_count * 20 <= total_chars {
            let subtype = if !ct_mime.is_empty() {
                ct_mime
            } else if trimmed.starts_with('<') {
                "xml/html".to_string()
            } else {
                "text/plain".to_string()
            };
            return DecodedPayload::Text {
                subtype,
                text: text.to_string(),
            };
        }
    }

    // 3. Binary fallback with magic-byte identification
    let magic_hint = sniff_binary_magic(body).map(str::to_string);
    let mime = if !ct_mime.is_empty() {
        ct_mime
    } else {
        "application/octet-stream".to_string()
    };
    DecodedPayload::Binary {
        mime,
        size: body.len(),
        magic_hint,
    }
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let p = param.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let cleaned = v.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn parse_multipart(body: &[u8], boundary: &str) -> Option<Vec<MultipartPart>> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = find_subslice(body, delim_bytes)?;

    while pos + delim_bytes.len() <= body.len() {
        let after = pos + delim_bytes.len();
        if body.get(after..after + 2) == Some(b"--") {
            break;
        }
        let part_start = if body.get(after..after + 2) == Some(b"\r\n") {
            after + 2
        } else if body.get(after..after + 1) == Some(b"\n") {
            after + 1
        } else {
            after
        };
        let next_pos = find_subslice(&body[part_start..], delim_bytes)
            .map(|rel| part_start + rel)
            .unwrap_or(body.len());
        let mut chunk = &body[part_start..next_pos];
        if chunk.ends_with(b"\r\n") {
            chunk = &chunk[..chunk.len() - 2];
        } else if chunk.ends_with(b"\n") {
            chunk = &chunk[..chunk.len() - 1];
        }

        if let Some(sep) = find_subslice(chunk, b"\r\n\r\n") {
            let hdr_text = String::from_utf8_lossy(&chunk[..sep]);
            let data = &chunk[sep + 4..];
            let mut name = String::new();
            let mut filename = None;
            let mut part_ct = None;
            for line in hdr_text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("content-disposition") {
                        for item in val.split(';') {
                            if let Some((pk, pv)) = item.trim().split_once('=') {
                                let pv_clean = pv.trim().trim_matches('"').to_string();
                                if pk.trim().eq_ignore_ascii_case("name") {
                                    name = pv_clean;
                                } else if pk.trim().eq_ignore_ascii_case("filename") {
                                    filename = Some(pv_clean);
                                }
                            }
                        }
                    } else if key.eq_ignore_ascii_case("content-type") {
                        part_ct = Some(val.to_string());
                    }
                }
            }
            let text_preview = std::str::from_utf8(data).ok().and_then(|s| {
                let ctrl = s
                    .chars()
                    .filter(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                    .count();
                if ctrl == 0 {
                    let truncated: String = s.chars().take(240).collect();
                    Some(truncated)
                } else {
                    None
                }
            });
            parts.push(MultipartPart {
                name,
                filename,
                content_type: part_ct,
                size: data.len(),
                text_preview,
            });
        }
        if next_pos >= body.len() {
            break;
        }
        pos = next_pos;
    }
    (!parts.is_empty()).then_some(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn sniff_binary_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("PNG Image")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("JPEG Image")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("GIF Image")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some("WebP Image")
    } else if bytes.starts_with(b"%PDF-") {
        Some("PDF Document")
    } else if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        Some("ZIP / Office Archive")
    } else if bytes.starts_with(&[0x1F, 0x8B]) {
        Some("GZIP Compressed")
    } else if bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some("Zstandard Compressed")
    } else {
        None
    }
}

fn shell_single_escape(s: &str) -> String {
    s.replace('\'', "'\\''")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn decompresses_gzip_and_decodes_json_and_form() {
        let raw_json = br#"{"code":0,"msg":"ok","items":[1,2,3]}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_json).unwrap();
        let gz = enc.finish().unwrap();

        let (decompressed, err) = decompress_body(&gz, Some("gzip"));
        assert!(err.is_none());
        assert_eq!(decompressed, raw_json);

        let decoded = decode_payload(&decompressed, Some("application/json; charset=utf-8"));
        match decoded {
            DecodedPayload::Json {
                pretty, key_count, ..
            } => {
                assert_eq!(key_count, 3);
                assert!(pretty.contains("\"msg\": \"ok\""));
            }
            other => panic!("expected Json, got {other:?}"),
        }

        let form = decode_payload(
            b"user=alice&note=hello+world%21",
            Some("application/x-www-form-urlencoded"),
        );
        match form {
            DecodedPayload::FormUrlEncoded { pairs, as_json } => {
                assert_eq!(pairs.len(), 2);
                assert_eq!(pairs[1], ("note".to_string(), "hello world!".to_string()));
                assert!(as_json.contains("hello world!"));
            }
            other => panic!("expected FormUrlEncoded, got {other:?}"),
        }
    }

    #[test]
    fn decodes_query_params_and_multipart() {
        let q = decode_query_params("/v1/search?q=tcp+rst&limit=50#top");
        assert_eq!(
            q,
            vec![
                ("q".to_string(), "tcp rst".to_string()),
                ("limit".to_string(), "50".to_string()),
            ]
        );

        let body = b"--abc123\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nwirefin\r\n--abc123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pcap\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\r\n--abc123--\r\n";
        let mp = decode_payload(body, Some("multipart/form-data; boundary=abc123"));
        match mp {
            DecodedPayload::Multipart { parts, .. } => {
                assert_eq!(parts.len(), 2);
                assert_eq!(parts[0].name, "title");
                assert_eq!(parts[0].text_preview.as_deref(), Some("wirefin"));
                assert_eq!(parts[1].filename.as_deref(), Some("a.pcap"));
                assert_eq!(parts[1].size, 3);
            }
            other => panic!("expected Multipart, got {other:?}"),
        }
    }
}
