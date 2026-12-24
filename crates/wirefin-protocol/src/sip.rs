//! Port-agnostic SIP (RFC 3261) and SDP (RFC 4566 + GB/T 28181) dissection,
//! UDP datagram / TCP stream framing, and bidirectional transaction correlation.

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use wirefin_core::{
    AppProto, ByteRange, ByteSource, FieldSpan, LayerLevel, LayerNode, PacketId, TransportProto,
};

use crate::l7::{DissectContext, L7Meta, L7Output, ProtocolDissector};
use crate::payload::{DecodedPayload, ReassembledStream, decode_payload};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

/// Standard RFC 3261 and common extension SIP methods.
const STANDARD_SIP_METHODS: &[&str] = &[
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "REGISTER",
    "OPTIONS",
    "MESSAGE",
    "INFO",
    "SUBSCRIBE",
    "NOTIFY",
    "PRACK",
    "UPDATE",
    "REFER",
    "PUBLISH",
];

/// Returns `true` if `payload` begins with a valid SIP/2.0 request or response start-line
/// (skipping leading RFC 5626 CRLF keep-alive pings). Never matches HTTP/1.x, RTSP, or SSDP.
pub fn looks_like_sip_packet(payload: &[u8]) -> bool {
    let offset = skip_leading_crlf(payload);
    let slice = &payload[offset..];
    if slice.len() < 12 {
        return false;
    }
    let line_end = find_line_end(slice)
        .map(|(end, _)| end)
        .unwrap_or(slice.len());
    let first_line_bytes = &slice[..line_end];
    // Reject lines containing non-printable ASCII control bytes (binary UDP noise).
    if first_line_bytes.iter().any(|&b| b < 0x20 && b != b'\t') {
        return false;
    }
    let Ok(first_line) = std::str::from_utf8(first_line_bytes) else {
        return false;
    };
    parse_start_line(first_line.trim_end_matches('\r')).is_some()
}

/// Returns `true` if either directional stream starts with a SIP/2.0 message.
pub fn looks_like_sip(outbound: &[u8], inbound: &[u8]) -> bool {
    looks_like_sip_packet(outbound) || looks_like_sip_packet(inbound)
}

/// Skips leading RFC 5626 `\r\n` keep-alive bytes.
fn skip_leading_crlf(bytes: &[u8]) -> usize {
    let mut i = 0usize;
    while i + 1 < bytes.len() && bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
        i += 2;
    }
    i
}

fn find_line_end(bytes: &[u8]) -> Option<(usize, usize)> {
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            if i > 0 && bytes[i - 1] == b'\r' {
                return Some((i - 1, 2));
            }
            return Some((i, 1));
        }
    }
    None
}

fn find_header_end(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 3 < bytes.len()
            && bytes[i] == b'\r'
            && bytes[i + 1] == b'\n'
            && bytes[i + 2] == b'\r'
            && bytes[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        if i + 1 < bytes.len() && bytes[i] == b'\n' && bytes[i + 1] == b'\n' {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

enum StartLine {
    Request {
        method: String,
        uri: String,
        version: String,
    },
    Response {
        version: String,
        status: u16,
        reason: String,
    },
}

fn parse_start_line(line: &str) -> Option<StartLine> {
    if line.is_empty() {
        return None;
    }
    if let Some(rest) = line.strip_prefix("SIP/2.0 ") {
        let code_str = rest.get(..3)?;
        if !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let status: u16 = code_str.parse().ok()?;
        if !(100..=699).contains(&status) {
            return None;
        }
        let after = &rest[3..];
        let reason = if after.is_empty() {
            String::new()
        } else if let Some(r) = after.strip_prefix(' ') {
            r.trim().to_string()
        } else {
            return None;
        };
        return Some(StartLine::Response {
            version: "SIP/2.0".to_string(),
            status,
            reason,
        });
    }

    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "SIP/2.0" {
        return None;
    }
    let is_std_method = STANDARD_SIP_METHODS.contains(&method);
    let is_valid_ext = (2..=16).contains(&method.len())
        && method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
    let uri_lower = uri.to_ascii_lowercase();
    let has_sip_scheme = uri_lower.starts_with("sip:")
        || uri_lower.starts_with("sips:")
        || uri_lower.starts_with("tel:")
        || uri_lower.starts_with("urn:");
    if !is_std_method && !(is_valid_ext && has_sip_scheme) {
        return None;
    }
    Some(StartLine::Request {
        method: method.to_string(),
        uri: uri.to_string(),
        version: version.to_string(),
    })
}

/// Expands RFC 3261 §7.3.3 and common extension compact header names.
fn expand_compact_header(name: &str) -> &str {
    if name.len() != 1 {
        return name;
    }
    match name.as_bytes()[0].to_ascii_lowercase() {
        b'v' => "Via",
        b'f' => "From",
        b't' => "To",
        b'i' => "Call-ID",
        b'm' => "Contact",
        b'c' => "Content-Type",
        b'l' => "Content-Length",
        b'e' => "Content-Encoding",
        b'k' => "Supported",
        b's' => "Subject",
        b'u' => "Allow-Events",
        b'o' => "Event",
        b'r' => "Refer-To",
        b'b' => "Referred-By",
        b'x' => "Session-Expires",
        b'y' => "Identity",
        _ => name,
    }
}

/// Extracts a semicolon-delimited parameter value (e.g. `branch`, `tag`) from a SIP header.
fn extract_sip_param(header_val: &str, param_name: &str) -> Option<String> {
    for part in header_val.split(';').skip(1) {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case(param_name)
        {
            let cleaned = v
                .trim()
                .trim_matches('"')
                .split([' ', '\t', ','])
                .next()
                .unwrap_or("")
                .trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

/// Extracts host (or IP) from a SIP/SIPS URI such as `sip:1002@pbx.local:5088;transport=udp`.
fn extract_uri_host(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    let uri_part = if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.find('>')) {
        if gt > lt {
            &trimmed[lt + 1..gt]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let lower = uri_part.to_ascii_lowercase();
    let after_scheme = if let Some(pos) = lower.find("sips:") {
        &uri_part[pos + 5..]
    } else if let Some(pos) = lower.find("sip:") {
        &uri_part[pos + 4..]
    } else {
        return None;
    };
    // Strip parameters and headers
    let before_semi = after_scheme
        .split([';', '?', ' ', '>'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = before_semi
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(before_semi);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim();
    (!host.is_empty()).then(|| host.to_string())
}

fn parse_cseq(val: &str) -> (Option<u32>, Option<String>) {
    let mut parts = val.split_whitespace();
    let num = parts.next().and_then(|s| s.parse::<u32>().ok());
    let method = parts.next().map(|s| s.to_ascii_uppercase());
    (num, method)
}

#[derive(Debug, Clone)]
struct ParsedHeader {
    name: String,
    value: String,
    range: ByteRange,
}

#[derive(Debug, Clone)]
struct ParsedSipMessage<'a> {
    is_request: bool,
    method: Option<String>,
    request_uri: Option<String>,
    version: String,
    status: Option<u16>,
    reason: Option<String>,
    start_line_range: ByteRange,
    headers: Vec<ParsedHeader>,
    call_id: Option<String>,
    cseq_num: Option<u32>,
    cseq_method: Option<String>,
    via_branch: Option<String>,
    from: Option<String>,
    to: Option<String>,
    content_type: Option<String>,
    host: Option<String>,
    body: &'a [u8],
    body_range: Option<ByteRange>,
    /// Absolute offset where the SIP message starts (after any RFC 5626 CRLF prefix).
    msg_start: usize,
    /// Absolute offset where the message ends (including body if framed).
    msg_end: usize,
    /// Raw message header text (for preview).
    header_text: String,
}

impl<'a> ParsedSipMessage<'a> {
    fn summary_line(&self) -> String {
        if self.is_request {
            format!(
                "{} {}",
                self.method.as_deref().unwrap_or("REQ"),
                self.request_uri.as_deref().unwrap_or("")
            )
        } else {
            let status = self.status.unwrap_or(0);
            match self.reason.as_deref().filter(|r| !r.is_empty()) {
                Some(r) => format!("{} {status} {r}", self.version),
                None => format!("{} {status}", self.version),
            }
        }
    }
}

/// Parses a single SIP message starting at `data[0..]` with frame offset `base_offset`.
/// When `use_content_length` is `true`, the message ends strictly after `Content-Length` bytes
/// (or at EOF if truncated). When `false` (UDP datagram mode), the entire slice is the body.
fn parse_sip_message<'a>(
    data: &'a [u8],
    base_offset: usize,
    use_content_length: bool,
) -> Option<ParsedSipMessage<'a>> {
    let lead = skip_leading_crlf(data);
    let slice = &data[lead..];
    if slice.len() < 12 {
        return None;
    }

    let (hdr_end, sep_len) = match find_header_end(slice) {
        Some((end, sep)) => (end, sep),
        None => {
            // Allow single-packet SIP header without trailing blank line only on datagrams.
            if use_content_length {
                return None;
            }
            (slice.len(), 0)
        }
    };

    let header_block = &slice[..hdr_end];
    let (first_line_end, first_sep) =
        find_line_end(header_block).unwrap_or((header_block.len(), 0));
    let first_bytes = &header_block[..first_line_end];
    if first_bytes.iter().any(|&b| b < 0x20 && b != b'\t') {
        return None;
    }
    let first_str = std::str::from_utf8(first_bytes).ok()?;
    let start_line = parse_start_line(first_str.trim_end_matches('\r'))?;

    let (is_request, method, request_uri, version, status, reason) = match start_line {
        StartLine::Request {
            method,
            uri,
            version,
        } => (true, Some(method), Some(uri), version, None, None),
        StartLine::Response {
            version,
            status,
            reason,
        } => (false, None, None, version, Some(status), Some(reason)),
    };

    let msg_abs_start = base_offset + lead;
    let start_line_range = ByteRange::new(msg_abs_start, msg_abs_start + first_line_end);

    // Parse headers with RFC 3261 line folding support.
    let mut headers: Vec<ParsedHeader> = Vec::new();
    let mut pos = first_line_end + first_sep;
    while first_sep > 0 && pos < header_block.len() {
        let rest = &header_block[pos..];
        let (rel_end, lsep) = find_line_end(rest).unwrap_or((rest.len(), 0));
        let line_bytes = &rest[..rel_end];
        let line_str = String::from_utf8_lossy(line_bytes);
        let trimmed_line = line_str.trim_end_matches('\r');

        if (trimmed_line.starts_with(' ') || trimmed_line.starts_with('\t'))
            && let Some(prev) = headers.last_mut()
        {
            let cont = trimmed_line.trim();
            if !cont.is_empty() {
                if !prev.value.is_empty() {
                    prev.value.push(' ');
                }
                prev.value.push_str(cont);
            }
            prev.range.end = msg_abs_start + pos + rel_end;
        } else if let Some((raw_k, raw_v)) = trimmed_line.split_once(':') {
            let expanded = expand_compact_header(raw_k.trim());
            headers.push(ParsedHeader {
                name: expanded.to_string(),
                value: raw_v.trim().to_string(),
                range: ByteRange::new(msg_abs_start + pos, msg_abs_start + pos + rel_end),
            });
        }

        if lsep == 0 {
            break;
        }
        pos += rel_end + lsep;
    }

    let mut call_id = None;
    let mut cseq_num = None;
    let mut cseq_method = None;
    let mut via_branch = None;
    let mut from = None;
    let mut to = None;
    let mut content_type = None;
    let mut content_length = None;

    for h in &headers {
        if h.name.eq_ignore_ascii_case("Call-ID") {
            if call_id.is_none() && !h.value.is_empty() {
                call_id = Some(h.value.clone());
            }
        } else if h.name.eq_ignore_ascii_case("CSeq") {
            if cseq_num.is_none() {
                let (n, m) = parse_cseq(&h.value);
                cseq_num = n;
                cseq_method = m;
            }
        } else if h.name.eq_ignore_ascii_case("Via") {
            if via_branch.is_none() {
                via_branch = extract_sip_param(&h.value, "branch");
            }
        } else if h.name.eq_ignore_ascii_case("From") {
            if from.is_none() {
                from = Some(h.value.clone());
            }
        } else if h.name.eq_ignore_ascii_case("To") {
            if to.is_none() {
                to = Some(h.value.clone());
            }
        } else if h.name.eq_ignore_ascii_case("Content-Type") {
            if content_type.is_none() {
                content_type = Some(h.value.clone());
            }
        } else if h.name.eq_ignore_ascii_case("Content-Length") && content_length.is_none() {
            content_length = h.value.trim().parse::<usize>().ok();
        }
    }

    let body_rel_start = hdr_end + sep_len;
    let body_available = if sep_len > 0 && body_rel_start < slice.len() {
        &slice[body_rel_start..]
    } else {
        &[][..]
    };

    let body_len = if use_content_length {
        match content_length {
            Some(cl) => cl.min(body_available.len()),
            None => 0,
        }
    } else {
        match content_length {
            Some(cl) => cl.min(body_available.len()),
            None => body_available.len(),
        }
    };

    let body = &body_available[..body_len];
    let body_range = (!body.is_empty()).then(|| {
        ByteRange::new(
            msg_abs_start + body_rel_start,
            msg_abs_start + body_rel_start + body_len,
        )
    });

    let msg_rel_end = if sep_len > 0 {
        body_rel_start + body_len
    } else {
        hdr_end
    };

    let host = request_uri
        .as_deref()
        .and_then(extract_uri_host)
        .or_else(|| to.as_deref().and_then(extract_uri_host));

    let header_text = String::from_utf8_lossy(header_block).into_owned();

    Some(ParsedSipMessage {
        is_request,
        method,
        request_uri,
        version,
        status,
        reason,
        start_line_range,
        headers,
        call_id,
        cseq_num,
        cseq_method,
        via_branch,
        from,
        to,
        content_type,
        host,
        body,
        body_range,
        msg_start: lead,
        msg_end: lead + msg_rel_end,
        header_text,
    })
}

// ---------- SDP (RFC 4566 + GB/T 28181) ----------

/// One media description block (`m=...`) inside an SDP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMedia {
    pub media: String,
    pub port: u16,
    pub port_count: Option<u16>,
    pub proto: String,
    pub formats: Vec<String>,
    pub connection: Option<String>,
    pub direction: Option<String>,
    pub rtpmap: Vec<(String, String)>,
    pub fmtp: Vec<(String, String)>,
    pub ptime: Option<String>,
    pub rtcp: Option<String>,
    pub rtcp_mux: bool,
    pub ssrc: Vec<String>,
    pub setup: Option<String>,
    pub mid: Option<String>,
    pub candidates: Vec<String>,
    pub crypto: Vec<String>,
    pub line_range: ByteRange,
    pub fields: Vec<FieldSpan>,
}

impl SdpMedia {
    /// Returns codec names (e.g. `["PCMU", "PCMA"]`), resolving `a=rtpmap` and RFC 3551 fallbacks.
    pub fn codec_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        for fmt in &self.formats {
            let codec = self
                .rtpmap
                .iter()
                .find(|(pt, _)| pt == fmt)
                .map(|(_, val)| val.split('/').next().unwrap_or(val).to_string())
                .or_else(|| {
                    rfc3551_static_codec(fmt).map(|s| s.split('/').next().unwrap_or(s).to_string())
                });
            if let Some(c) = codec
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        let codecs = self.codec_names();
        if codecs.is_empty() {
            format!("{}:{}", self.media, self.port)
        } else {
            format!("{}:{} {}", self.media, self.port, codecs.join("/"))
        }
    }

    pub fn to_json_value(&self) -> Value {
        let mut rtpmap_obj = Map::new();
        for (pt, enc) in &self.rtpmap {
            rtpmap_obj.insert(pt.clone(), Value::String(enc.clone()));
        }
        let mut fmtp_obj = Map::new();
        for (pt, val) in &self.fmtp {
            fmtp_obj.insert(pt.clone(), Value::String(val.clone()));
        }
        let mut obj = Map::new();
        obj.insert("media".to_string(), Value::String(self.media.clone()));
        obj.insert("port".to_string(), Value::from(self.port));
        if let Some(cnt) = self.port_count {
            obj.insert("port_count".to_string(), Value::from(cnt));
        }
        obj.insert("proto".to_string(), Value::String(self.proto.clone()));
        obj.insert(
            "formats".to_string(),
            Value::Array(self.formats.iter().cloned().map(Value::String).collect()),
        );
        obj.insert(
            "codecs".to_string(),
            Value::Array(self.codec_names().into_iter().map(Value::String).collect()),
        );
        if let Some(ref c) = self.connection {
            obj.insert("connection".to_string(), Value::String(c.clone()));
        }
        if let Some(ref d) = self.direction {
            obj.insert("direction".to_string(), Value::String(d.clone()));
        }
        if !rtpmap_obj.is_empty() {
            obj.insert("rtpmap".to_string(), Value::Object(rtpmap_obj));
        }
        if !fmtp_obj.is_empty() {
            obj.insert("fmtp".to_string(), Value::Object(fmtp_obj));
        }
        if let Some(ref p) = self.ptime {
            obj.insert("ptime".to_string(), Value::String(p.clone()));
        }
        if let Some(ref r) = self.rtcp {
            obj.insert("rtcp".to_string(), Value::String(r.clone()));
        }
        if self.rtcp_mux {
            obj.insert("rtcp_mux".to_string(), Value::Bool(true));
        }
        if !self.ssrc.is_empty() {
            obj.insert(
                "ssrc".to_string(),
                Value::Array(self.ssrc.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref s) = self.setup {
            obj.insert("setup".to_string(), Value::String(s.clone()));
        }
        if let Some(ref m) = self.mid {
            obj.insert("mid".to_string(), Value::String(m.clone()));
        }
        if !self.candidates.is_empty() {
            obj.insert(
                "candidates".to_string(),
                Value::Array(self.candidates.iter().cloned().map(Value::String).collect()),
            );
        }
        if !self.crypto.is_empty() {
            obj.insert(
                "crypto".to_string(),
                Value::Array(self.crypto.iter().cloned().map(Value::String).collect()),
            );
        }
        Value::Object(obj)
    }
}

/// Parsed SDP session description (RFC 4566 + GB/T 28181 `y=` / `f=` extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpSession {
    pub version: Option<String>,
    pub origin: Option<String>,
    pub session_name: Option<String>,
    pub info: Option<String>,
    pub connection: Option<String>,
    pub connection_ip: Option<String>,
    pub bandwidth: Vec<String>,
    pub timing: Option<String>,
    pub direction: Option<String>,
    pub ice_ufrag: Option<String>,
    pub ice_pwd: Option<String>,
    pub fingerprint: Option<String>,
    pub setup: Option<String>,
    pub group: Option<String>,
    pub crypto: Vec<String>,
    pub gb_ssrc: Option<String>,
    pub gb_format: Option<String>,
    pub media: Vec<SdpMedia>,
    pub byte_range: ByteRange,
    pub fields: Vec<FieldSpan>,
}

impl SdpSession {
    /// Compact media summary suitable for SIP packet titles and transaction badges.
    pub fn media_summary(&self) -> String {
        if self.media.is_empty() {
            return String::new();
        }
        self.media
            .iter()
            .map(SdpMedia::summary)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn to_layer_node(&self) -> LayerNode {
        let msum = self.media_summary();
        let title = if msum.is_empty() {
            "SDP (Session Description)".to_string()
        } else {
            format!("SDP (Session Description) · {msum}")
        };
        let mut all_fields = self.fields.clone();
        for m in &self.media {
            all_fields.extend(m.fields.clone());
        }
        LayerNode {
            level: LayerLevel::L7,
            title,
            byte_range: self.byte_range,
            source: ByteSource::Frame,
            fields: all_fields,
        }
    }

    pub fn to_json_value(&self) -> Value {
        let mut session_obj = Map::new();
        if let Some(ref v) = self.version {
            session_obj.insert("version".to_string(), Value::String(v.clone()));
        }
        if let Some(ref o) = self.origin {
            session_obj.insert("origin".to_string(), Value::String(o.clone()));
        }
        if let Some(ref s) = self.session_name {
            session_obj.insert("name".to_string(), Value::String(s.clone()));
        }
        if let Some(ref i) = self.info {
            session_obj.insert("info".to_string(), Value::String(i.clone()));
        }
        if let Some(ref t) = self.timing {
            session_obj.insert("timing".to_string(), Value::String(t.clone()));
        }
        if !self.bandwidth.is_empty() {
            session_obj.insert(
                "bandwidth".to_string(),
                Value::Array(self.bandwidth.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref d) = self.direction {
            session_obj.insert("direction".to_string(), Value::String(d.clone()));
        }
        if let Some(ref u) = self.ice_ufrag {
            session_obj.insert("ice_ufrag".to_string(), Value::String(u.clone()));
        }
        if let Some(ref p) = self.ice_pwd {
            session_obj.insert("ice_pwd".to_string(), Value::String(p.clone()));
        }
        if let Some(ref f) = self.fingerprint {
            session_obj.insert("fingerprint".to_string(), Value::String(f.clone()));
        }
        if let Some(ref s) = self.setup {
            session_obj.insert("setup".to_string(), Value::String(s.clone()));
        }
        if let Some(ref g) = self.group {
            session_obj.insert("group".to_string(), Value::String(g.clone()));
        }
        if !self.crypto.is_empty() {
            session_obj.insert(
                "crypto".to_string(),
                Value::Array(self.crypto.iter().cloned().map(Value::String).collect()),
            );
        }

        let mut root = Map::new();
        root.insert("session".to_string(), Value::Object(session_obj));
        if let Some(ref c) = self.connection {
            let mut c_obj = Map::new();
            c_obj.insert("raw".to_string(), Value::String(c.clone()));
            if let Some(ref ip) = self.connection_ip {
                c_obj.insert("ip".to_string(), Value::String(ip.clone()));
            }
            root.insert("connection".to_string(), Value::Object(c_obj));
        }
        root.insert(
            "media".to_string(),
            Value::Array(self.media.iter().map(SdpMedia::to_json_value).collect()),
        );
        if self.gb_ssrc.is_some() || self.gb_format.is_some() {
            let mut gb = Map::new();
            if let Some(ref y) = self.gb_ssrc {
                gb.insert("ssrc".to_string(), Value::String(y.clone()));
            }
            if let Some(ref f) = self.gb_format {
                gb.insert("format".to_string(), Value::String(f.clone()));
            }
            root.insert("gb28181".to_string(), Value::Object(gb));
        }
        Value::Object(root)
    }
}

fn rfc3551_static_codec(pt: &str) -> Option<&'static str> {
    match pt {
        "0" => Some("PCMU/8000"),
        "3" => Some("GSM/8000"),
        "4" => Some("G723/8000"),
        "8" => Some("PCMA/8000"),
        "9" => Some("G722/8000"),
        "18" => Some("G729/8000"),
        "31" => Some("H261/90000"),
        "34" => Some("H263/90000"),
        _ => None,
    }
}

fn looks_like_sdp_body(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let trimmed = text.trim_start();
    if !trimmed.starts_with("v=0") {
        return false;
    }
    trimmed.contains("\no=")
        || trimmed.contains("\r\no=")
        || trimmed.contains("\ns=")
        || trimmed.contains("\r\ns=")
        || trimmed.contains("\nm=")
        || trimmed.contains("\r\nm=")
}

fn is_sdp_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/sdp")
}

/// Parses an SDP body slice starting at `base_offset` inside the owning frame.
pub fn parse_sdp(body: &[u8], base_offset: usize) -> Option<SdpSession> {
    if body.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    if !text.contains('=') {
        return None;
    }

    let mut session = SdpSession {
        version: None,
        origin: None,
        session_name: None,
        info: None,
        connection: None,
        connection_ip: None,
        bandwidth: Vec::new(),
        timing: None,
        direction: None,
        ice_ufrag: None,
        ice_pwd: None,
        fingerprint: None,
        setup: None,
        group: None,
        crypto: Vec::new(),
        gb_ssrc: None,
        gb_format: None,
        media: Vec::new(),
        byte_range: ByteRange::new(base_offset, base_offset + body.len()),
        fields: Vec::new(),
    };

    let mut pos = 0usize;
    let bytes = body;
    while pos < bytes.len() {
        let rest = &bytes[pos..];
        let (rel_end, sep_len) = find_line_end(rest).unwrap_or((rest.len(), 0));
        let line_range = ByteRange::new(base_offset + pos, base_offset + pos + rel_end);
        let line = std::str::from_utf8(&rest[..rel_end])
            .unwrap_or("")
            .trim_end_matches('\r');
        let next_pos = pos + rel_end + sep_len;

        if line.len() >= 2 && line.as_bytes()[1] == b'=' {
            let key = line.as_bytes()[0];
            let val = line[2..].trim();
            let m_idx = session.media.len();
            if let Some(current_media) = session.media.last_mut()
                && key != b'm'
                && key != b'y'
                && key != b'f'
            {
                current_media.line_range.end = line_range.end;
                match key {
                    b'c' => {
                        current_media.connection = Some(val.to_string());
                        current_media.fields.push(FieldSpan {
                            name: format!("Media #{m_idx} Connection"),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'a' => {
                        parse_media_attr(current_media, m_idx, val, line_range);
                    }
                    _ => {}
                }
            } else {
                match key {
                    b'v' => {
                        session.version = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "Version".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'o' => {
                        session.origin = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "Origin".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b's' => {
                        session.session_name = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "Session Name".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'i' => {
                        session.info = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "Session Info".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'c' => {
                        session.connection = Some(val.to_string());
                        session.connection_ip = val
                            .split_whitespace()
                            .nth(2)
                            .map(|ip| ip.split('/').next().unwrap_or(ip).to_string());
                        session.fields.push(FieldSpan {
                            name: "Connection".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'b' => {
                        session.bandwidth.push(val.to_string());
                    }
                    b't' => {
                        session.timing = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "Timing".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'y' => {
                        session.gb_ssrc = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "GB/T 28181 SSRC (y=)".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'f' => {
                        session.gb_format = Some(val.to_string());
                        session.fields.push(FieldSpan {
                            name: "GB/T 28181 Format (f=)".to_string(),
                            value: val.to_string(),
                            byte_range: line_range,
                            source: ByteSource::Frame,
                        });
                    }
                    b'a' => {
                        parse_session_attr(&mut session, val, line_range);
                    }
                    b'm' => {
                        if let Some(m) = parse_media_line(val, session.media.len() + 1, line_range)
                        {
                            session.media.push(m);
                        }
                    }
                    _ => {}
                }
            }
        }

        if sep_len == 0 {
            break;
        }
        pos = next_pos;
    }

    if session.version.is_none()
        && session.origin.is_none()
        && session.session_name.is_none()
        && session.media.is_empty()
    {
        return None;
    }
    Some(session)
}

fn parse_session_attr(session: &mut SdpSession, val: &str, range: ByteRange) {
    if matches!(val, "sendrecv" | "sendonly" | "recvonly" | "inactive") {
        session.direction = Some(val.to_string());
        session.fields.push(FieldSpan {
            name: "Direction".to_string(),
            value: val.to_string(),
            byte_range: range,
            source: ByteSource::Frame,
        });
    } else if let Some((k, v)) = val.split_once(':') {
        let v = v.trim();
        match k {
            "ice-ufrag" => {
                session.ice_ufrag = Some(v.to_string());
                session.fields.push(FieldSpan {
                    name: "ICE ufrag".to_string(),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "ice-pwd" => {
                session.ice_pwd = Some(v.to_string());
                session.fields.push(FieldSpan {
                    name: "ICE pwd".to_string(),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "fingerprint" => {
                session.fingerprint = Some(v.to_string());
                session.fields.push(FieldSpan {
                    name: "Fingerprint".to_string(),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "setup" => session.setup = Some(v.to_string()),
            "group" => session.group = Some(v.to_string()),
            "crypto" => session.crypto.push(v.to_string()),
            _ => {}
        }
    }
}

fn parse_media_line(val: &str, idx: usize, range: ByteRange) -> Option<SdpMedia> {
    let mut parts = val.split_whitespace();
    let media = parts.next()?.to_string();
    let port_tok = parts.next()?;
    let (port_str, cnt_str) = match port_tok.split_once('/') {
        Some((p, c)) => (p, Some(c)),
        None => (port_tok, None),
    };
    let port = port_str.parse::<u16>().ok()?;
    let port_count = cnt_str.and_then(|c| c.parse::<u16>().ok());
    let proto = parts.next()?.to_string();
    let formats: Vec<String> = parts.map(str::to_string).collect();
    let field = FieldSpan {
        name: format!("Media #{idx} ({media})"),
        value: val.to_string(),
        byte_range: range,
        source: ByteSource::Frame,
    };
    Some(SdpMedia {
        media,
        port,
        port_count,
        proto,
        formats,
        connection: None,
        direction: None,
        rtpmap: Vec::new(),
        fmtp: Vec::new(),
        ptime: None,
        rtcp: None,
        rtcp_mux: false,
        ssrc: Vec::new(),
        setup: None,
        mid: None,
        candidates: Vec::new(),
        crypto: Vec::new(),
        line_range: range,
        fields: vec![field],
    })
}

fn parse_media_attr(media: &mut SdpMedia, idx: usize, val: &str, range: ByteRange) {
    if matches!(val, "sendrecv" | "sendonly" | "recvonly" | "inactive") {
        media.direction = Some(val.to_string());
        media.fields.push(FieldSpan {
            name: format!("Media #{idx} Direction"),
            value: val.to_string(),
            byte_range: range,
            source: ByteSource::Frame,
        });
    } else if val == "rtcp-mux" {
        media.rtcp_mux = true;
    } else if let Some((k, v)) = val.split_once(':') {
        let v = v.trim();
        match k {
            "rtpmap" => {
                if let Some((pt, enc)) = v.split_once(' ') {
                    media
                        .rtpmap
                        .push((pt.trim().to_string(), enc.trim().to_string()));
                }
                media.fields.push(FieldSpan {
                    name: format!("Media #{idx} Codec (rtpmap)"),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "fmtp" => {
                if let Some((pt, params)) = v.split_once(' ') {
                    media
                        .fmtp
                        .push((pt.trim().to_string(), params.trim().to_string()));
                }
                media.fields.push(FieldSpan {
                    name: format!("Media #{idx} fmtp"),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "ptime" => media.ptime = Some(v.to_string()),
            "rtcp" => media.rtcp = Some(v.to_string()),
            "ssrc" => media.ssrc.push(v.to_string()),
            "setup" => media.setup = Some(v.to_string()),
            "mid" => media.mid = Some(v.to_string()),
            "candidate" => {
                media.candidates.push(v.to_string());
                media.fields.push(FieldSpan {
                    name: format!("Media #{idx} ICE"),
                    value: v.to_string(),
                    byte_range: range,
                    source: ByteSource::Frame,
                });
            }
            "crypto" => media.crypto.push(v.to_string()),
            _ => {}
        }
    }
}

/// Extracts and parses SDP from a SIP body (direct `application/sdp`, `multipart/mixed`, or heuristic).
fn extract_sdp_from_body(
    body: &[u8],
    body_base_offset: usize,
    content_type: Option<&str>,
) -> Option<SdpSession> {
    if body.is_empty() {
        return None;
    }
    if is_sdp_content_type(content_type) || looks_like_sdp_body(body) {
        return parse_sdp(body, body_base_offset);
    }
    if let Some(ct) = content_type
        && ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("multipart/mixed")
        && let Some(boundary) = extract_boundary_param(ct)
    {
        for part in split_multipart_parts(body, &boundary) {
            if is_sdp_content_type(part.content_type.as_deref()) || looks_like_sdp_body(part.data) {
                return parse_sdp(part.data, body_base_offset + part.data_offset);
            }
        }
    }
    None
}

struct RawMultipartPart<'a> {
    content_type: Option<String>,
    data: &'a [u8],
    data_offset: usize,
}

fn extract_boundary_param(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        if let Some((k, v)) = param.trim().split_once('=')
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

fn split_multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<RawMultipartPart<'a>> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let Some(mut pos) = find_subslice(body, delim_bytes) else {
        return parts;
    };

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

        if let Some((hdr_end, sep_len)) = find_header_end(chunk) {
            let hdr_text = String::from_utf8_lossy(&chunk[..hdr_end]);
            let mut part_ct = None;
            for line in hdr_text.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-type")
                {
                    part_ct = Some(v.trim().to_string());
                }
            }
            let data = &chunk[hdr_end + sep_len..];
            parts.push(RawMultipartPart {
                content_type: part_ct,
                data,
                data_offset: part_start + hdr_end + sep_len,
            });
        }
        if next_pos >= body.len() {
            break;
        }
        pos = next_pos;
    }
    parts
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_sip_body_payload(
    body: &[u8],
    content_type: Option<&str>,
    sdp: Option<&SdpSession>,
) -> DecodedPayload {
    if body.is_empty() {
        return DecodedPayload::Empty;
    }
    let ct_mime = content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if ct_mime == "multipart/mixed"
        && let Some(ct) = content_type
        && let Some(boundary) = extract_boundary_param(ct)
    {
        let parts_raw = split_multipart_parts(body, &boundary);
        let parts_json: Vec<Value> = parts_raw
            .iter()
            .map(|p| {
                let is_sdp = is_sdp_content_type(p.content_type.as_deref());
                json!({
                    "content_type": p.content_type,
                    "size": p.data.len(),
                    "preview": std::str::from_utf8(p.data).ok().map(|s| truncate_preview(s, 240)),
                    "is_sdp": is_sdp,
                })
            })
            .collect();
        let mut obj = Map::new();
        obj.insert("boundary".to_string(), Value::String(boundary));
        obj.insert("parts".to_string(), Value::Array(parts_json));
        if let Some(s) = sdp {
            obj.insert("sdp".to_string(), s.to_json_value());
        }
        let val = Value::Object(obj);
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
        let key_count = parts_raw.len();
        return DecodedPayload::Json {
            pretty,
            value: val,
            key_count,
        };
    }

    if let Some(s) = sdp {
        let val = s.to_json_value();
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
        let key_count = val.as_object().map(|m| m.len()).unwrap_or(1);
        return DecodedPayload::Json {
            pretty,
            value: val,
            key_count,
        };
    }

    if ct_mime == "application/manscdp+xml"
        || ct_mime.ends_with("+xml")
        || ct_mime == "text/xml"
        || ct_mime == "application/xml"
    {
        return DecodedPayload::Text {
            subtype: "xml".to_string(),
            text: String::from_utf8_lossy(body).into_owned(),
        };
    }

    if ct_mime == "application/dtmf-relay" {
        return DecodedPayload::Text {
            subtype: "dtmf-relay".to_string(),
            text: String::from_utf8_lossy(body).into_owned(),
        };
    }

    decode_payload(body, content_type)
}

// ---------- Packet-Level Dissector ----------

pub struct SipDissector;

impl ProtocolDissector for SipDissector {
    fn name(&self) -> &'static str {
        "sip"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if !matches!(ctx.transport, TransportProto::Udp | TransportProto::Tcp) {
            return None;
        }
        let payload = ctx.payload();
        if !looks_like_sip_packet(payload) {
            return None;
        }
        let use_cl = ctx.transport == TransportProto::Tcp;
        let msg = parse_sip_message(payload, ctx.payload_range.start, use_cl)?;

        let sdp = msg
            .body_range
            .and_then(|br| extract_sdp_from_body(msg.body, br.start, msg.content_type.as_deref()));

        let mut fields = Vec::new();
        if msg.is_request {
            let method = msg.method.as_deref().unwrap_or("");
            let uri = msg.request_uri.as_deref().unwrap_or("");
            fields.push(FieldSpan {
                name: "Method".to_string(),
                value: method.to_string(),
                byte_range: ByteRange::new(
                    msg.start_line_range.start,
                    msg.start_line_range.start + method.len(),
                ),
                source: ByteSource::Frame,
            });
            fields.push(FieldSpan {
                name: "Request-URI".to_string(),
                value: uri.to_string(),
                byte_range: msg.start_line_range,
                source: ByteSource::Frame,
            });
            fields.push(FieldSpan {
                name: "SIP Version".to_string(),
                value: msg.version.clone(),
                byte_range: msg.start_line_range,
                source: ByteSource::Frame,
            });
        } else {
            let status = msg.status.unwrap_or(0);
            let reason = msg.reason.as_deref().unwrap_or("");
            fields.push(FieldSpan {
                name: "SIP Version".to_string(),
                value: msg.version.clone(),
                byte_range: msg.start_line_range,
                source: ByteSource::Frame,
            });
            fields.push(FieldSpan {
                name: "Status".to_string(),
                value: status.to_string(),
                byte_range: msg.start_line_range,
                source: ByteSource::Frame,
            });
            if !reason.is_empty() {
                fields.push(FieldSpan {
                    name: "Reason".to_string(),
                    value: reason.to_string(),
                    byte_range: msg.start_line_range,
                    source: ByteSource::Frame,
                });
            }
        }

        for h in &msg.headers {
            fields.push(FieldSpan {
                name: h.name.clone(),
                value: h.value.clone(),
                byte_range: h.range,
                source: ByteSource::Frame,
            });
        }

        if let Some(br) = msg.body_range {
            let desc = if let Some(ref s) = sdp {
                let msum = s.media_summary();
                if msum.is_empty() {
                    format!("{} bytes (SDP)", msg.body.len())
                } else {
                    format!("{} bytes (SDP: {msum})", msg.body.len())
                }
            } else if let Some(ref ct) = msg.content_type {
                let mime = ct.split(';').next().unwrap_or(ct).trim();
                format!("{} bytes ({mime})", msg.body.len())
            } else {
                format!("{} bytes", msg.body.len())
            };
            fields.push(FieldSpan {
                name: "Body".to_string(),
                value: desc,
                byte_range: br,
                source: ByteSource::Frame,
            });
        }

        let sdp_suffix = sdp.as_ref().and_then(|s| {
            let msum = s.media_summary();
            (!msum.is_empty()).then(|| format!("SDP: {msum}"))
        });
        let summary = if msg.is_request {
            let base = format!(
                "SIP {} {}",
                msg.method.as_deref().unwrap_or(""),
                msg.request_uri.as_deref().unwrap_or("")
            );
            match sdp_suffix {
                Some(s) => format!("{base} ({s})"),
                None => base,
            }
        } else {
            let base = msg.summary_line();
            let mut tags = Vec::new();
            if let Some(ref cm) = msg.cseq_method {
                tags.push(cm.clone());
            }
            if let Some(s) = sdp_suffix {
                tags.push(s);
            }
            if tags.is_empty() {
                base
            } else {
                format!("{base} ({})", tags.join(", "))
            }
        };

        let mut extra_layers = Vec::new();
        if let Some(ref s) = sdp {
            extra_layers.push(s.to_layer_node());
        }

        let preview = if !msg.body.is_empty() {
            let body_str = String::from_utf8_lossy(msg.body);
            Some(truncate_preview(
                &format!("{}\r\n\r\n{body_str}", msg.header_text),
                240,
            ))
        } else {
            Some(truncate_preview(&summary, 240))
        };

        let sip_byte_range = ByteRange::new(
            ctx.payload_range.start + msg.msg_start,
            (ctx.payload_range.start + msg.msg_end).min(ctx.payload_range.end),
        );

        let sip_sdp_media = sdp
            .as_ref()
            .map(|s| {
                let sess_ip = s
                    .connection_ip
                    .as_deref()
                    .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
                let gb_ssrc = s
                    .gb_ssrc
                    .as_deref()
                    .and_then(|y| y.trim().parse::<u32>().ok());
                s.media
                    .iter()
                    .map(|m| {
                        let media_ip = m
                            .connection
                            .as_deref()
                            .and_then(|c| c.split_whitespace().nth(2))
                            .and_then(|ip| ip.split('/').next())
                            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                            .or(sess_ip);
                        let is_tcp = m.proto.to_ascii_uppercase().contains("TCP");
                        let rtpmap = m
                            .rtpmap
                            .iter()
                            .filter_map(|(pt, enc)| pt.parse::<u8>().ok().map(|p| (p, enc.clone())))
                            .collect();
                        crate::rtp::SdpMediaEndpoint {
                            ip: media_ip,
                            port: m.port,
                            is_tcp,
                            media: m.media.clone(),
                            direction: m.direction.clone().or_else(|| s.direction.clone()),
                            rtpmap,
                            gb_ssrc,
                            call_id: msg.call_id.clone(),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let meta = L7Meta {
            sip_method: msg.method,
            sip_uri: msg.request_uri,
            sip_host: msg.host,
            sip_status: msg.status,
            sip_reason: msg.reason,
            sip_call_id: msg.call_id,
            sip_cseq_num: msg.cseq_num,
            sip_cseq_method: msg.cseq_method,
            sip_via_branch: msg.via_branch,
            sip_has_sdp: sdp.is_some(),
            sip_sdp_media,
            ..L7Meta::default()
        };

        Some(L7Output {
            proto: AppProto::Sip,
            summary,
            layer: LayerNode {
                level: LayerLevel::L7,
                title: if msg.is_request {
                    "SIP (Request)".to_string()
                } else {
                    "SIP (Response)".to_string()
                },
                byte_range: sip_byte_range,
                source: ByteSource::Frame,
                fields,
            },
            extra_layers,
            payload_preview: preview,
            curl: None,
            meta,
        })
    }
}

// ---------- Stream / Datagram Transaction Dissector ----------

#[derive(Debug, Clone)]
struct StreamSipMessage {
    is_outbound: bool,
    is_request: bool,
    method: Option<String>,
    request_uri: Option<String>,
    status: Option<u16>,
    reason: Option<String>,
    call_id: Option<String>,
    cseq_num: Option<u32>,
    cseq_method: Option<String>,
    via_branch: Option<String>,
    from: Option<String>,
    to: Option<String>,
    headers: Vec<(String, String)>,
    sdp_summary: Option<String>,
    payload: DecodedPayload,
    raw_text: Option<String>,
    byte_len: usize,
    packet_ids: Vec<PacketId>,
    stream_range: (usize, usize),
    timestamp_ns: Option<u64>,
    end_timestamp_ns: Option<u64>,
    summary: String,
}

impl StreamSipMessage {
    fn to_side(&self, label: &str, note: Option<String>) -> ProtocolMessageSide {
        ProtocolMessageSide {
            label: label.to_string(),
            summary: self.summary.clone(),
            metadata: self.headers.clone(),
            query_params: Vec::new(),
            payload: self.payload.clone(),
            raw_text: self.raw_text.clone(),
            note,
            byte_len: self.byte_len,
            packet_ids: self.packet_ids.clone(),
            stream_range: self.stream_range,
        }
    }
}

fn parse_stream_sip_messages(
    stream: &ReassembledStream,
    is_outbound: bool,
) -> Vec<StreamSipMessage> {
    let mut messages = Vec::new();
    if stream.is_datagram {
        for seg in &stream.segments {
            let start = seg.stream_start.min(stream.bytes.len());
            let end = seg.stream_end.min(stream.bytes.len());
            if start >= end {
                continue;
            }
            let chunk = &stream.bytes[start..end];
            if !looks_like_sip_packet(chunk) {
                continue;
            }
            if let Some(parsed) = parse_sip_message(chunk, 0, false) {
                let sdp = parsed.body_range.and_then(|_| {
                    extract_sdp_from_body(parsed.body, 0, parsed.content_type.as_deref())
                });
                let payload = decode_sip_body_payload(
                    parsed.body,
                    parsed.content_type.as_deref(),
                    sdp.as_ref(),
                );
                let raw_text = (!parsed.body.is_empty())
                    .then(|| String::from_utf8_lossy(parsed.body).into_owned());
                let sdp_summary = sdp.as_ref().and_then(|s| {
                    let m = s.media_summary();
                    (!m.is_empty()).then_some(m)
                });
                let summary = parsed.summary_line();
                let headers = parsed
                    .headers
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect();
                messages.push(StreamSipMessage {
                    is_outbound,
                    is_request: parsed.is_request,
                    method: parsed.method,
                    request_uri: parsed.request_uri,
                    status: parsed.status,
                    reason: parsed.reason,
                    call_id: parsed.call_id,
                    cseq_num: parsed.cseq_num,
                    cseq_method: parsed.cseq_method,
                    via_branch: parsed.via_branch,
                    from: parsed.from,
                    to: parsed.to,
                    headers,
                    sdp_summary,
                    payload,
                    raw_text,
                    byte_len: end - start,
                    packet_ids: vec![seg.packet_id],
                    stream_range: (start, end),
                    timestamp_ns: Some(seg.timestamp_ns),
                    end_timestamp_ns: Some(seg.timestamp_ns),
                    summary,
                });
            }
        }
    } else {
        let mut cursor = 0usize;
        while cursor < stream.bytes.len() {
            let lead = skip_leading_crlf(&stream.bytes[cursor..]);
            cursor += lead;
            if cursor >= stream.bytes.len() {
                break;
            }
            let slice = &stream.bytes[cursor..];
            let Some(parsed) = parse_sip_message(slice, 0, true) else {
                break;
            };
            let msg_start = cursor + parsed.msg_start;
            let msg_end = (cursor + parsed.msg_end).min(stream.bytes.len());
            if msg_end <= cursor {
                break;
            }
            let sdp = parsed.body_range.and_then(|_| {
                extract_sdp_from_body(parsed.body, 0, parsed.content_type.as_deref())
            });
            let payload =
                decode_sip_body_payload(parsed.body, parsed.content_type.as_deref(), sdp.as_ref());
            let raw_text = (!parsed.body.is_empty())
                .then(|| String::from_utf8_lossy(parsed.body).into_owned());
            let sdp_summary = sdp.as_ref().and_then(|s| {
                let m = s.media_summary();
                (!m.is_empty()).then_some(m)
            });
            let summary = parsed.summary_line();
            let headers = parsed
                .headers
                .into_iter()
                .map(|h| (h.name, h.value))
                .collect();
            let packet_ids = stream.packet_ids_for_range(msg_start, msg_end);
            let timestamp_ns = stream.first_timestamp_for_range(msg_start, msg_end);
            let end_timestamp_ns = stream.last_timestamp_for_range(msg_start, msg_end);
            messages.push(StreamSipMessage {
                is_outbound,
                is_request: parsed.is_request,
                method: parsed.method,
                request_uri: parsed.request_uri,
                status: parsed.status,
                reason: parsed.reason,
                call_id: parsed.call_id,
                cseq_num: parsed.cseq_num,
                cseq_method: parsed.cseq_method,
                via_branch: parsed.via_branch,
                from: parsed.from,
                to: parsed.to,
                headers,
                sdp_summary,
                payload,
                raw_text,
                byte_len: msg_end - msg_start,
                packet_ids,
                stream_range: (msg_start, msg_end),
                timestamp_ns,
                end_timestamp_ns,
                summary,
            });
            cursor = msg_end;
        }
    }
    messages
}

#[derive(Debug, Clone)]
struct PendingSipTx {
    request: StreamSipMessage,
    response: Option<StreamSipMessage>,
    provisional_statuses: Vec<u16>,
    req_retransmits: u32,
    resp_retransmits: u32,
    last_resp_status: Option<u16>,
    req_extra_packet_ids: Vec<PacketId>,
    resp_extra_packet_ids: Vec<PacketId>,
    first_ts: Option<u64>,
    last_ts: Option<u64>,
    closed: bool,
}

fn push_unique_ids(dst: &mut Vec<PacketId>, ids: &[PacketId]) {
    for &id in ids {
        if !dst.contains(&id) {
            dst.push(id);
        }
    }
}

fn correlation_key(msg: &StreamSipMessage) -> (String, Option<u32>, String) {
    let cid = msg.call_id.clone().unwrap_or_default();
    let method = msg
        .cseq_method
        .clone()
        .or_else(|| msg.method.clone())
        .unwrap_or_default()
        .to_ascii_uppercase();
    (cid, msg.cseq_num, method)
}

/// Correlates bidirectional SIP messages into paired [`ProtocolTransaction`] records.
///
/// Handles both UDP datagram streams (`is_datagram = true`) and TCP / decrypted TLS streams
/// (`is_datagram = false`), provisional `1xx` chains, digest auth challenges (`401`/`407`),
/// server-initiated requests (`BYE`/`OPTIONS`), and retransmissions.
pub fn dissect_sip_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let mut all_msgs = parse_stream_sip_messages(outbound, true);
    all_msgs.extend(parse_stream_sip_messages(inbound, false));
    all_msgs.sort_by_key(|m| (m.timestamp_ns.unwrap_or(0), !m.is_request));

    let mut txs: Vec<PendingSipTx> = Vec::new();
    // Key: (call_id, cseq_num, cseq_method) -> list of candidate transaction indices (newest last)
    let mut index_by_key: HashMap<(String, Option<u32>, String), Vec<usize>> = HashMap::new();
    // Orphan responses that arrived without a matching request in the capture
    let mut orphan_responses: Vec<StreamSipMessage> = Vec::new();

    for msg in all_msgs {
        let key = correlation_key(&msg);
        if msg.is_request {
            // Check if this is a retransmission of an existing request in the same direction
            let dup_idx = index_by_key.get(&key).and_then(|cands| {
                cands.iter().rev().copied().find(|&idx| {
                    let tx = &txs[idx];
                    tx.request.is_outbound == msg.is_outbound
                        && (msg.via_branch.is_none()
                            || tx.request.via_branch.is_none()
                            || tx.request.via_branch == msg.via_branch)
                })
            });

            if let Some(idx) = dup_idx {
                let tx = &mut txs[idx];
                tx.req_retransmits += 1;
                push_unique_ids(&mut tx.req_extra_packet_ids, &msg.packet_ids);
                if let Some(ts) = msg.end_timestamp_ns {
                    tx.last_ts = Some(tx.last_ts.map_or(ts, |prev| prev.max(ts)));
                }
            } else {
                let idx = txs.len();
                let first_ts = msg.timestamp_ns;
                let last_ts = msg.end_timestamp_ns.or(first_ts);
                txs.push(PendingSipTx {
                    request: msg,
                    response: None,
                    provisional_statuses: Vec::new(),
                    req_retransmits: 0,
                    resp_retransmits: 0,
                    last_resp_status: None,
                    req_extra_packet_ids: Vec::new(),
                    resp_extra_packet_ids: Vec::new(),
                    first_ts,
                    last_ts,
                    closed: false,
                });
                index_by_key.entry(key).or_default().push(idx);
            }
        } else {
            let status = msg.status.unwrap_or(0);
            let match_idx = index_by_key.get(&key).and_then(|cands| {
                // Prefer exact via_branch match first
                cands
                    .iter()
                    .rev()
                    .copied()
                    .find(|&idx| {
                        let tx = &txs[idx];
                        tx.request.is_outbound != msg.is_outbound
                            && msg.via_branch.is_some()
                            && tx.request.via_branch == msg.via_branch
                    })
                    .or_else(|| {
                        cands.iter().rev().copied().find(|&idx| {
                            let tx = &txs[idx];
                            tx.request.is_outbound != msg.is_outbound
                        })
                    })
            });

            if let Some(idx) = match_idx {
                let tx = &mut txs[idx];
                if let Some(ts) = msg.end_timestamp_ns {
                    tx.last_ts = Some(tx.last_ts.map_or(ts, |prev| prev.max(ts)));
                }
                if (100..200).contains(&status) {
                    if tx.provisional_statuses.last().copied() == Some(status) {
                        tx.resp_retransmits += 1;
                    } else {
                        tx.provisional_statuses.push(status);
                    }
                    push_unique_ids(&mut tx.resp_extra_packet_ids, &msg.packet_ids);
                    if tx.response.is_none() {
                        tx.response = Some(msg);
                    }
                } else if tx.closed && tx.last_resp_status == Some(status) {
                    tx.resp_retransmits += 1;
                    push_unique_ids(&mut tx.resp_extra_packet_ids, &msg.packet_ids);
                } else {
                    if let Some(ref prev_resp) = tx.response {
                        push_unique_ids(&mut tx.resp_extra_packet_ids, &prev_resp.packet_ids);
                    }
                    tx.last_resp_status = Some(status);
                    tx.response = Some(msg);
                    tx.closed = true;
                }
            } else {
                orphan_responses.push(msg);
            }
        }
    }

    let mut out = Vec::with_capacity(txs.len() + orphan_responses.len());

    for (i, tx) in txs.into_iter().enumerate() {
        let method = tx
            .request
            .method
            .clone()
            .unwrap_or_else(|| "SIP".to_string());
        let is_ack = method.eq_ignore_ascii_case("ACK");
        let target = tx
            .request
            .request_uri
            .clone()
            .unwrap_or_else(|| "—".to_string());
        let final_status = tx.response.as_ref().and_then(|r| r.status);
        let final_reason = tx
            .response
            .as_ref()
            .and_then(|r| r.reason.as_deref())
            .unwrap_or("");

        let status_text = match final_status {
            Some(st) if !final_reason.is_empty() => format!("{st} {final_reason}"),
            Some(st) => st.to_string(),
            None if is_ack => "—".to_string(),
            None => "No Reply".to_string(),
        };

        let (severity, error_detail) = match final_status {
            Some(st) if st < 400 => (TxSeverity::Ok, None),
            Some(st @ (401 | 407)) => (
                TxSeverity::Warn,
                Some(format!(
                    "SIP {st} Digest authentication challenge for {method} {target}"
                )),
            ),
            Some(408) => (
                TxSeverity::Error,
                Some(format!("SIP 408 Request Timeout for {method} {target}")),
            ),
            Some(st) if (400..500).contains(&st) => (
                TxSeverity::Warn,
                Some(format!("SIP {st} {final_reason} for {method} {target}")),
            ),
            Some(st) if st >= 500 => (
                TxSeverity::Error,
                Some(format!("SIP {st} {final_reason} for {method} {target}")),
            ),
            _ if is_ack => (TxSeverity::Ok, None),
            _ if tx.req_retransmits >= 2 => (
                TxSeverity::Error,
                Some(format!(
                    "No SIP response received for {method} {target} (retransmitted {}x)",
                    tx.req_retransmits
                )),
            ),
            _ if tx.req_retransmits == 1 => (
                TxSeverity::Warn,
                Some(format!(
                    "No SIP response received for {method} {target} (retransmitted 1x)"
                )),
            ),
            _ => (TxSeverity::Ok, None),
        };

        let mut badges = vec!["SIP/2.0".to_string()];
        if let Some(ref cid) = tx.request.call_id {
            let short = if cid.chars().count() > 14 {
                format!("{}…", cid.chars().take(13).collect::<String>())
            } else {
                cid.clone()
            };
            badges.push(format!("cid:{short}"));
        }
        if let Some(ref sdp) = tx.request.sdp_summary {
            badges.push(format!("SDP {sdp}"));
        } else if let Some(ref sdp) = tx.response.as_ref().and_then(|r| r.sdp_summary.as_ref()) {
            badges.push(format!("SDP {sdp}"));
        }
        if !tx.provisional_statuses.is_empty() {
            let mut chain: Vec<String> = tx
                .provisional_statuses
                .iter()
                .map(|s| s.to_string())
                .collect();
            if let Some(st) = final_status
                && st >= 200
            {
                chain.push(st.to_string());
            }
            badges.push(chain.join("→"));
        }
        let total_retrans = tx.req_retransmits + tx.resp_retransmits;
        if total_retrans > 0 {
            badges.push(format!("Retrans ×{total_retrans}"));
        }

        let req_note = (tx.req_retransmits > 0)
            .then(|| format!("Retransmitted {} time(s)", tx.req_retransmits));
        let mut req_side = tx.request.to_side("Request", req_note);
        if !tx.req_extra_packet_ids.is_empty() {
            push_unique_ids(&mut req_side.packet_ids, &tx.req_extra_packet_ids);
        }

        let resp_side = tx.response.as_ref().map(|r| {
            let mut note_parts = Vec::new();
            if tx.resp_retransmits > 0 {
                note_parts.push(format!("Retransmitted {} time(s)", tx.resp_retransmits));
            }
            let note = (!note_parts.is_empty()).then(|| note_parts.join("; "));
            let mut side = r.to_side("Response", note);
            if !tx.provisional_statuses.is_empty() {
                let prov_text = tx
                    .provisional_statuses
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(" → ");
                side.metadata
                    .insert(0, ("Provisional Responses".to_string(), prov_text));
            }
            push_unique_ids(&mut side.packet_ids, &tx.resp_extra_packet_ids);
            side
        });

        let duration_ns = match (tx.first_ts, tx.last_ts) {
            (Some(s), Some(e)) if tx.response.is_some() => Some(e.saturating_sub(s)),
            (Some(s), Some(e)) if e > s => Some(e - s),
            _ => None,
        };
        let response_size = tx.response.as_ref().map(|r| r.byte_len).unwrap_or(0);

        out.push(ProtocolTransaction {
            kind: ProtocolKind::Sip,
            index: i,
            tag: format!("#{}", i + 1),
            operation: method,
            target,
            status_text,
            severity,
            error_detail,
            duration_ns,
            response_size,
            badges,
            curl: None,
            request: Some(req_side),
            response: resp_side,
        });
    }

    for orphan in orphan_responses {
        let idx = out.len();
        let status = orphan.status.unwrap_or(0);
        let reason = orphan.reason.as_deref().unwrap_or("");
        let status_text = if reason.is_empty() {
            status.to_string()
        } else {
            format!("{status} {reason}")
        };
        let severity = if status >= 500 || status == 408 {
            TxSeverity::Error
        } else if (400..500).contains(&status) {
            TxSeverity::Warn
        } else {
            TxSeverity::Ok
        };
        let operation = orphan
            .cseq_method
            .clone()
            .unwrap_or_else(|| "SIP".to_string());
        let target = orphan
            .to
            .as_deref()
            .or(orphan.from.as_deref())
            .unwrap_or("—")
            .to_string();
        let byte_len = orphan.byte_len;
        let resp_side = orphan.to_side("Response", Some("Unmatched SIP response".to_string()));
        out.push(ProtocolTransaction {
            kind: ProtocolKind::Sip,
            index: idx,
            tag: format!("#{}", idx + 1),
            operation,
            target,
            status_text,
            severity,
            error_detail: (severity != TxSeverity::Ok).then(|| format!("SIP {status} {reason}")),
            duration_ns: None,
            response_size: byte_len,
            badges: vec!["SIP/2.0".to_string()],
            curl: None,
            request: None,
            response: Some(resp_side),
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::StreamSegment;

    #[test]
    fn detects_sip_requests_responses_and_rejects_http_ssdp_binary() {
        assert!(looks_like_sip_packet(
            b"INVITE sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\n\r\n"
        ));
        assert!(looks_like_sip_packet(
            b"\r\n\r\nSIP/2.0 200 OK\r\nCall-ID: abc@10.0.0.1\r\n\r\n"
        ));
        assert!(looks_like_sip_packet(
            b"CUSTOMX sip:bot@example.com SIP/2.0\r\n\r\n"
        ));
        assert!(!looks_like_sip_packet(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert!(!looks_like_sip_packet(
            b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"
        ));
        assert!(!looks_like_sip_packet(
            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n"
        ));
        assert!(!looks_like_sip_packet(&[
            0x80, 0x00, 0x12, 0x34, 0xff, 0xfe, 0, 1, 2, 3, 4, 5
        ]));
        assert!(!looks_like_sip_packet(b"{\"hello\":\"world\"}"));
    }

    #[test]
    fn parses_compact_headers_folding_and_gb28181_sdp() {
        let sdp_body = concat!(
            "v=0\r\n",
            "o=34020000002000000001 0 0 IN IP4 10.0.0.2\r\n",
            "s=Play\r\n",
            "c=IN IP4 10.0.0.2\r\n",
            "t=0 0\r\n",
            "m=video 30000 RTP/AVP 96 98\r\n",
            "a=rtpmap:96 PS/90000\r\n",
            "a=rtpmap:98 H264/90000\r\n",
            "a=fmtp:98 profile-level-id=42001f\r\n",
            "a=recvonly\r\n",
            "y=0100000001\r\n",
            "f=v/2/5/25/1/1000a///\r\n"
        );
        let raw = format!(
            concat!(
                "INVITE sip:34020000001320000001@10.0.0.10:5060 SIP/2.0\r\n",
                "v: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-invite1\r\n",
                "f: <sip:34020000002000000001@10.0.0.2>;tag=f1\r\n",
                "t: <sip:34020000001320000001@10.0.0.10>\r\n",
                "i: call-gb-01\r\n",
                "CSeq: 1 INVITE\r\n",
                "Subject: 34020000001320000001:0,\r\n",
                " 34020000002000000001:0\r\n",
                "c: application/sdp\r\n",
                "l: {}\r\n",
                "\r\n",
                "{}"
            ),
            sdp_body.len(),
            sdp_body
        );
        let bytes = raw.as_bytes();
        let ctx = DissectContext {
            frame: bytes,
            payload_range: ByteRange::new(0, bytes.len()),
            transport: TransportProto::Udp,
            src_port: 5088,
            dst_port: 5060,
            timestamp_ns: 0,
        };
        let out = SipDissector.dissect(&ctx).expect("should dissect SIP+SDP");
        assert_eq!(out.proto, AppProto::Sip);
        assert_eq!(out.meta.sip_method.as_deref(), Some("INVITE"));
        assert_eq!(out.meta.sip_call_id.as_deref(), Some("call-gb-01"));
        assert_eq!(out.meta.sip_via_branch.as_deref(), Some("z9hG4bK-invite1"));
        assert_eq!(out.meta.sip_cseq_num, Some(1));
        assert_eq!(out.meta.sip_cseq_method.as_deref(), Some("INVITE"));
        assert_eq!(out.meta.sip_host.as_deref(), Some("10.0.0.10"));
        assert!(out.meta.sip_has_sdp);
        assert!(out.summary.contains("SDP: video:30000 PS/H264"));
        assert!(
            out.layer
                .fields
                .iter()
                .any(|f| f.name == "Subject" && f.value.contains("34020000002000000001:0"))
        );
        assert_eq!(out.extra_layers.len(), 1);
        let sdp_layer = &out.extra_layers[0];
        assert!(sdp_layer.title.contains("SDP (Session Description)"));
        assert!(
            sdp_layer
                .fields
                .iter()
                .any(|f| f.name == "GB/T 28181 SSRC (y=)" && f.value == "0100000001")
        );
        assert!(
            sdp_layer
                .fields
                .iter()
                .any(|f| f.name == "GB/T 28181 Format (f=)" && f.value == "v/2/5/25/1/1000a///")
        );
    }

    #[test]
    fn dissects_tcp_sip_with_keepalive_and_coalesced_messages() {
        let m1 = b"OPTIONS sip:pbx.local SIP/2.0\r\nVia: SIP/2.0/TCP 10.0.0.2:50000;branch=z9hG4bK-1\r\nCall-ID: tcp-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
        let m2 = b"OPTIONS sip:pbx.local SIP/2.0\r\nVia: SIP/2.0/TCP 10.0.0.2:50000;branch=z9hG4bK-2\r\nCall-ID: tcp-2\r\nCSeq: 2 OPTIONS\r\nContent-Length: 0\r\n\r\n";
        let r1 = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP 10.0.0.2:50000;branch=z9hG4bK-1\r\nCall-ID: tcp-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
        let r2 = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP 10.0.0.2:50000;branch=z9hG4bK-2\r\nCall-ID: tcp-2\r\nCSeq: 2 OPTIONS\r\nContent-Length: 0\r\n\r\n";

        let mut out_bytes = Vec::new();
        out_bytes.extend_from_slice(b"\r\n\r\n"); // RFC 5626 keep-alive
        let m1_start = out_bytes.len();
        out_bytes.extend_from_slice(m1);
        let m1_end = out_bytes.len();
        out_bytes.extend_from_slice(b"\r\n");
        let m2_start = out_bytes.len();
        out_bytes.extend_from_slice(m2);
        let m2_end = out_bytes.len();

        let outbound = ReassembledStream {
            direction: Some(wirefin_core::Direction::Outbound),
            bytes: out_bytes,
            segments: vec![
                StreamSegment {
                    packet_id: PacketId(1),
                    frame_no: 1,
                    timestamp_ns: 1_000_000,
                    stream_start: m1_start,
                    stream_end: m1_end,
                    frame_offset: 0,
                },
                StreamSegment {
                    packet_id: PacketId(2),
                    frame_no: 2,
                    timestamp_ns: 5_000_000,
                    stream_start: m2_start,
                    stream_end: m2_end,
                    frame_offset: 0,
                },
            ],
            is_datagram: false,
            ..ReassembledStream::default()
        };

        let mut in_bytes = Vec::new();
        let r1_start = 0;
        in_bytes.extend_from_slice(r1);
        let r1_end = in_bytes.len();
        in_bytes.extend_from_slice(r2);
        let r2_end = in_bytes.len();

        let inbound = ReassembledStream {
            direction: Some(wirefin_core::Direction::Inbound),
            bytes: in_bytes,
            segments: vec![
                StreamSegment {
                    packet_id: PacketId(3),
                    frame_no: 3,
                    timestamp_ns: 3_000_000,
                    stream_start: r1_start,
                    stream_end: r1_end,
                    frame_offset: 0,
                },
                StreamSegment {
                    packet_id: PacketId(4),
                    frame_no: 4,
                    timestamp_ns: 8_000_000,
                    stream_start: r1_end,
                    stream_end: r2_end,
                    frame_offset: 0,
                },
            ],
            is_datagram: false,
            ..ReassembledStream::default()
        };

        let txs = dissect_sip_streams(&outbound, &inbound);
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].operation, "OPTIONS");
        assert_eq!(txs[0].status_text, "200 OK");
        assert_eq!(txs[0].duration_ns, Some(2_000_000));
        assert_eq!(txs[1].status_text, "200 OK");
        assert_eq!(txs[1].duration_ns, Some(3_000_000));
    }
}
