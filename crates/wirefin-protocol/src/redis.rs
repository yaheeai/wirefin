//! Redis RESP2 & RESP3 wire protocol dissector with pipelined command/reply pairing.

use serde_json::{Map, Value};

use crate::payload::{DecodedPayload, ReassembledStream, decode_payload};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

const REDIS_PORTS: &[u16] = &[6379, 6380, 26379];
const MAX_RESP_DEPTH: usize = 32;

const INLINE_VERBS: &[&str] = &[
    "PING",
    "INFO",
    "QUIT",
    "AUTH",
    "SELECT",
    "GET",
    "SET",
    "DEL",
    "EXISTS",
    "EXPIRE",
    "TTL",
    "INCR",
    "DECR",
    "HGET",
    "HSET",
    "HGETALL",
    "LPUSH",
    "RPUSH",
    "LPOP",
    "RPOP",
    "LRANGE",
    "SADD",
    "SMEMBERS",
    "ZADD",
    "ZRANGE",
    "PUBLISH",
    "SUBSCRIBE",
    "COMMAND",
    "CLIENT",
    "CONFIG",
    "CLUSTER",
    "DBSIZE",
    "FLUSHDB",
    "FLUSHALL",
    "KEYS",
    "SCAN",
    "MGET",
    "MSET",
    "ECHO",
    "TIME",
    "ROLE",
    "REPLICAOF",
    "SLAVEOF",
    "HELLO",
    "MONITOR",
    "TYPE",
    "MULTI",
    "EXEC",
    "DISCARD",
];

const HTTP_PREFIXES: &[&[u8]] = &[
    b"GET /",
    b"POST /",
    b"PUT /",
    b"DELETE /",
    b"HEAD /",
    b"OPTIONS /",
    b"PATCH /",
    b"CONNECT ",
    b"TRACE /",
    b"HTTP/1.",
    b"HTTP/2",
    b"PRI * HTTP/2.0",
];

#[derive(Debug, Clone)]
enum RespValue {
    SimpleString(String),
    SimpleError(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
    Null,
    Boolean(bool),
    Double(String),
    Map(Vec<(RespValue, RespValue)>),
    Set(Vec<RespValue>),
    BlobError(String),
    VerbatimString { encoding: String, data: Vec<u8> },
}

impl RespValue {
    fn is_resp3(&self) -> bool {
        match self {
            Self::Null
            | Self::Boolean(_)
            | Self::Double(_)
            | Self::Map(_)
            | Self::Set(_)
            | Self::BlobError(_)
            | Self::VerbatimString { .. } => true,
            Self::Array(Some(items)) => items.iter().any(Self::is_resp3),
            _ => false,
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::SimpleString(s) | Self::SimpleError(s) | Self::BlobError(s) => {
                Value::String(s.clone())
            }
            Self::Integer(n) => Value::from(*n),
            Self::BulkString(Some(b)) => Value::String(String::from_utf8_lossy(b).into_owned()),
            Self::BulkString(None) | Self::Null => Value::Null,
            Self::Boolean(b) => Value::Bool(*b),
            Self::Double(s) => s
                .parse::<f64>()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number)
                .unwrap_or_else(|| Value::String(s.clone())),
            Self::Array(Some(items)) | Self::Set(items) => {
                Value::Array(items.iter().map(Self::to_json_value).collect())
            }
            Self::Array(None) => Value::Null,
            Self::Map(entries) => {
                let mut map = Map::new();
                for (k, v) in entries {
                    let key = match k {
                        Self::SimpleString(s) => s.clone(),
                        Self::BulkString(Some(b)) => String::from_utf8_lossy(b).into_owned(),
                        Self::Integer(n) => n.to_string(),
                        other => other.render_compact(),
                    };
                    map.insert(key, v.to_json_value());
                }
                Value::Object(map)
            }
            Self::VerbatimString { data, .. } => {
                Value::String(String::from_utf8_lossy(data).into_owned())
            }
        }
    }

    fn render_compact(&self) -> String {
        match self {
            Self::SimpleString(s) => s.clone(),
            Self::SimpleError(s) => format!("-{s}"),
            Self::BlobError(s) => format!("!{s}"),
            Self::Integer(n) => format!(":{n}"),
            Self::BulkString(Some(b)) => String::from_utf8_lossy(b).into_owned(),
            Self::BulkString(None) | Self::Null => "(nil)".to_string(),
            Self::Boolean(b) => if *b { "#t" } else { "#f" }.to_string(),
            Self::Double(s) => s.clone(),
            Self::Array(Some(items)) => {
                let parts: Vec<String> = items.iter().map(Self::render_compact).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Array(None) => "(nil)".to_string(),
            Self::Set(items) => {
                let parts: Vec<String> = items.iter().map(Self::render_compact).collect();
                format!("{{{}}}", parts.join(", "))
            }
            Self::Map(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k.render_compact(), v.render_compact()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
            Self::VerbatimString { encoding, data } => {
                format!("{encoding}:{}", String::from_utf8_lossy(data))
            }
        }
    }

    fn as_command_args(&self) -> Option<Vec<String>> {
        match self {
            Self::Array(Some(items)) if !items.is_empty() => {
                let mut args = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Self::BulkString(Some(b)) => {
                            args.push(String::from_utf8_lossy(b).into_owned());
                        }
                        Self::SimpleString(s) => args.push(s.clone()),
                        _ => return None,
                    }
                }
                Some(args)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedResp {
    value: RespValue,
    start: usize,
    end: usize,
    is_inline: bool,
}

fn looks_like_http_bytes(buf: &[u8]) -> bool {
    if HTTP_PREFIXES.iter().any(|p| buf.starts_with(p)) {
        return true;
    }
    if let Some(nl) = find_crlf(buf) {
        let line = &buf[..nl];
        if line.contains_slice(b" HTTP/1.") || line.contains_slice(b" HTTP/2") {
            return true;
        }
    }
    false
}

trait SliceExt {
    fn contains_slice(&self, needle: &[u8]) -> bool;
}

impl SliceExt for [u8] {
    fn contains_slice(&self, needle: &[u8]) -> bool {
        !needle.is_empty() && self.windows(needle.len()).any(|w| w == needle)
    }
}

/// Returns `true` if the directional streams look like Redis RESP2/RESP3 traffic (and not HTTP).
pub fn looks_like_redis(outbound: &[u8], inbound: &[u8]) -> bool {
    if outbound.is_empty() && inbound.is_empty() {
        return false;
    }
    if looks_like_http_bytes(outbound) || looks_like_http_bytes(inbound) {
        return false;
    }
    looks_like_redis_outbound(outbound, true) || looks_like_redis_inbound(inbound, true)
}

/// Single-packet L7 heuristic for Redis RESP2/RESP3 detection.
pub fn looks_like_redis_packet(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    if payload.len() < 3 || looks_like_http_bytes(payload) {
        return false;
    }
    let on_redis_port = REDIS_PORTS.contains(&src_port) || REDIS_PORTS.contains(&dst_port);
    if on_redis_port {
        looks_like_redis_outbound(payload, true) || looks_like_redis_inbound(payload, true)
    } else {
        looks_like_strict_resp_frame(payload)
    }
}

fn looks_like_strict_resp_frame(buf: &[u8]) -> bool {
    let Some(nl) = find_crlf(buf) else {
        return false;
    };
    let line = &buf[..nl];
    if line.is_empty() {
        return false;
    }
    match line[0] {
        b'*' => {
            if let Ok(n) = parse_ascii_i64(&line[1..])
                && n >= 1
            {
                let rest = &buf[nl + 2..];
                if let Some(nl2) = find_crlf(rest) {
                    return rest.starts_with(b"$") && parse_ascii_i64(&rest[1..nl2]).is_ok();
                }
            }
            false
        }
        b'+' => {
            let word = &line[1..];
            !word.is_empty()
                && word.len() <= 64
                && word.iter().all(|b| {
                    b.is_ascii_alphanumeric()
                        || *b == b' '
                        || *b == b'_'
                        || *b == b'-'
                        || *b == b'.'
                })
        }
        b'-' => {
            line.starts_with(b"-ERR ")
                || line.starts_with(b"-WRONGTYPE ")
                || line.starts_with(b"-MOVED ")
                || line.starts_with(b"-ASK ")
                || line.starts_with(b"-NOAUTH ")
                || line.starts_with(b"-LOADING ")
        }
        _ => false,
    }
}

fn looks_like_redis_outbound(buf: &[u8], allow_inline: bool) -> bool {
    if buf.is_empty() {
        return false;
    }
    let Some(nl) = find_crlf(buf) else {
        return false;
    };
    let line = &buf[..nl];
    if line.starts_with(b"*") {
        if let Ok(n) = parse_ascii_i64(&line[1..])
            && n >= 1
        {
            let rest = &buf[nl + 2..];
            if rest.is_empty() {
                return false;
            }
            if let Some(nl2) = find_crlf(rest) {
                return rest.starts_with(b"$")
                    && parse_ascii_i64(&rest[1..nl2]).is_ok_and(|l| l >= 0);
            }
        }
        return false;
    }
    if allow_inline && line.len() <= 1024 && line.iter().all(|b| *b >= 0x20 && *b <= 0x7e) {
        if let Ok(s) = std::str::from_utf8(line) {
            let first = s.split_whitespace().next().unwrap_or("");
            return INLINE_VERBS.iter().any(|v| v.eq_ignore_ascii_case(first));
        }
    }
    false
}

fn looks_like_redis_inbound(buf: &[u8], allow_resp3: bool) -> bool {
    if buf.is_empty() {
        return false;
    }
    let Some(nl) = find_crlf(buf) else {
        return false;
    };
    let line = &buf[..nl];
    if line.is_empty() {
        return false;
    }
    match line[0] {
        b'+' => {
            let body = &line[1..];
            !body.is_empty() && body.iter().all(|b| *b >= 0x20 && *b <= 0x7e)
        }
        b'-' => {
            line.starts_with(b"-ERR ")
                || line.starts_with(b"-WRONGTYPE ")
                || line.starts_with(b"-MOVED ")
                || line.starts_with(b"-ASK ")
                || line.starts_with(b"-NOAUTH ")
                || line.starts_with(b"-LOADING ")
                || line.starts_with(b"-CLUSTERDOWN ")
                || line.starts_with(b"-READONLY ")
                || line.starts_with(b"-BUSY ")
                || line.starts_with(b"-EXECABORT ")
        }
        b':' => parse_ascii_i64(&line[1..]).is_ok(),
        b'$' => parse_ascii_i64(&line[1..]).is_ok_and(|n| n >= -1),
        b'*' => parse_ascii_i64(&line[1..]).is_ok_and(|n| n >= -1),
        b'_' if allow_resp3 => line.len() == 1,
        b'#' if allow_resp3 => line == b"#t" || line == b"#f",
        b',' if allow_resp3 => line.len() > 1,
        b'%' | b'~' | b'!' | b'=' if allow_resp3 => {
            parse_ascii_i64(&line[1..]).is_ok_and(|n| n >= 0)
        }
        _ => false,
    }
}

/// Dissects reassembled Redis client/server streams into FIFO-paired [`ProtocolTransaction`]s.
pub fn dissect_redis_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let cmds = parse_resp_commands(&outbound.bytes);
    let replies = parse_resp_replies(&inbound.bytes);

    let count = cmds.len().max(replies.len());
    let mut txs = Vec::with_capacity(count);

    for idx in 0..count {
        let cmd = cmds.get(idx);
        let reply = replies.get(idx);

        let (operation, target, req_side, req_ts, cmd_is_resp3) = if let Some(c) = cmd {
            let args = c
                .value
                .as_command_args()
                .unwrap_or_else(|| vec![c.value.render_compact()]);
            let op = args
                .first()
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_else(|| "CMD".to_string());
            let redacted_args = redact_args(&op, &args[1..]);
            let tgt = if redacted_args.is_empty() {
                String::new()
            } else {
                truncate_preview(&redacted_args.join(" "), 96)
            };
            let full_cmd = if redacted_args.is_empty() {
                op.clone()
            } else {
                format!("{op} {}", redacted_args.join(" "))
            };
            let mut metadata = vec![("Command".to_string(), op.clone())];
            if !redacted_args.is_empty() {
                metadata.push(("Args".to_string(), redacted_args.len().to_string()));
            }
            if c.is_inline {
                metadata.push(("Framing".to_string(), "Inline".to_string()));
            }
            let side = ProtocolMessageSide {
                label: "Command".to_string(),
                summary: truncate_preview(&full_cmd, 120),
                metadata,
                query_params: Vec::new(),
                payload: DecodedPayload::Text {
                    subtype: "redis".to_string(),
                    text: full_cmd.clone(),
                },
                raw_text: Some(full_cmd),
                note: None,
                byte_len: c.end.saturating_sub(c.start),
                packet_ids: outbound.packet_ids_for_range(c.start, c.end),
                stream_range: (c.start, c.end),
            };
            let ts = outbound.first_timestamp_for_range(c.start, c.end);
            (op, tgt, Some(side), ts, c.value.is_resp3())
        } else {
            ("REPLY".to_string(), String::new(), None, None, false)
        };

        let (status_text, severity, error_detail, resp_side, resp_size, resp_ts, resp_is_resp3) =
            if let Some(r) = reply {
                let (status, sev, err) = classify_redis_reply(&r.value);
                let payload = build_reply_payload(&r.value);
                let raw_text = r.value.render_compact();
                let mut metadata = vec![("Type".to_string(), resp_type_name(&r.value).to_string())];
                if let RespValue::Array(Some(items)) = &r.value {
                    metadata.push(("Items".to_string(), items.len().to_string()));
                } else if let RespValue::Map(entries) = &r.value {
                    metadata.push(("Entries".to_string(), entries.len().to_string()));
                } else if let RespValue::Set(items) = &r.value {
                    metadata.push(("Members".to_string(), items.len().to_string()));
                }
                let byte_len = r.end.saturating_sub(r.start);
                let side = ProtocolMessageSide {
                    label: "Reply".to_string(),
                    summary: truncate_preview(&status, 120),
                    metadata,
                    query_params: Vec::new(),
                    payload,
                    raw_text: Some(raw_text),
                    note: None,
                    byte_len,
                    packet_ids: inbound.packet_ids_for_range(r.start, r.end),
                    stream_range: (r.start, r.end),
                };
                let ts = inbound.first_timestamp_for_range(r.start, r.end);
                (
                    status,
                    sev,
                    err,
                    Some(side),
                    byte_len,
                    ts,
                    r.value.is_resp3(),
                )
            } else {
                ("…".to_string(), TxSeverity::Ok, None, None, 0, None, false)
            };

        let duration_ns = match (req_ts, resp_ts) {
            (Some(a), Some(b)) if b >= a => Some(b - a),
            _ => None,
        };
        let proto_ver = if cmd_is_resp3 || resp_is_resp3 {
            "RESP3"
        } else {
            "RESP2"
        };

        txs.push(ProtocolTransaction {
            kind: ProtocolKind::Redis,
            index: idx,
            tag: format!("#{}", idx + 1),
            operation,
            target,
            status_text,
            severity,
            error_detail,
            duration_ns,
            response_size: resp_size,
            badges: vec![proto_ver.to_string()],
            curl: None,
            request: req_side,
            response: resp_side,
        });
    }

    txs
}

fn redact_args(op: &str, args: &[String]) -> Vec<String> {
    if op == "AUTH" {
        if args.len() == 1 {
            return vec!["***".to_string()];
        } else if args.len() >= 2 {
            let mut out = args.to_vec();
            out[1] = "***".to_string();
            return out;
        }
    }
    args.to_vec()
}

fn classify_redis_reply(val: &RespValue) -> (String, TxSeverity, Option<String>) {
    match val {
        RespValue::SimpleString(s) => (s.clone(), TxSeverity::Ok, None),
        RespValue::SimpleError(s) => {
            let tag = s.split_whitespace().next().unwrap_or("ERR");
            let status = format!("-{tag}");
            let sev = if matches!(tag, "MOVED" | "ASK" | "LOADING") {
                TxSeverity::Warn
            } else {
                TxSeverity::Error
            };
            (status, sev, Some(s.clone()))
        }
        RespValue::BlobError(s) => {
            let tag = s.split_whitespace().next().unwrap_or("ERR");
            (format!("-{tag}"), TxSeverity::Error, Some(s.clone()))
        }
        RespValue::Integer(n) => (format!(":{n}"), TxSeverity::Ok, None),
        RespValue::BulkString(None) | RespValue::Null | RespValue::Array(None) => {
            ("(nil)".to_string(), TxSeverity::Ok, None)
        }
        RespValue::BulkString(Some(b)) => {
            let s = String::from_utf8_lossy(b);
            let status = if b.is_empty() {
                "\"\"".to_string()
            } else {
                truncate_preview(&s.replace(['\r', '\n'], " "), 32)
            };
            (status, TxSeverity::Ok, None)
        }
        RespValue::Array(Some(items)) => (format!("{} items", items.len()), TxSeverity::Ok, None),
        RespValue::Map(entries) => (format!("{} entries", entries.len()), TxSeverity::Ok, None),
        RespValue::Set(items) => (format!("{} members", items.len()), TxSeverity::Ok, None),
        RespValue::Boolean(b) => (
            if *b { "true" } else { "false" }.to_string(),
            TxSeverity::Ok,
            None,
        ),
        RespValue::Double(s) => (s.clone(), TxSeverity::Ok, None),
        RespValue::VerbatimString { data, .. } => {
            let s = String::from_utf8_lossy(data);
            (
                truncate_preview(&s.replace(['\r', '\n'], " "), 32),
                TxSeverity::Ok,
                None,
            )
        }
    }
}

fn resp_type_name(val: &RespValue) -> &'static str {
    match val {
        RespValue::SimpleString(_) => "SimpleString",
        RespValue::SimpleError(_) => "SimpleError",
        RespValue::Integer(_) => "Integer",
        RespValue::BulkString(_) => "BulkString",
        RespValue::Array(_) => "Array",
        RespValue::Null => "Null",
        RespValue::Boolean(_) => "Boolean",
        RespValue::Double(_) => "Double",
        RespValue::Map(_) => "Map",
        RespValue::Set(_) => "Set",
        RespValue::BlobError(_) => "BlobError",
        RespValue::VerbatimString { .. } => "VerbatimString",
    }
}

fn build_reply_payload(val: &RespValue) -> DecodedPayload {
    match val {
        RespValue::BulkString(Some(b)) | RespValue::VerbatimString { data: b, .. } => {
            let trimmed = String::from_utf8_lossy(b);
            let t = trimmed.trim();
            if (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'))
            {
                let decoded = decode_payload(b, Some("application/json"));
                if matches!(decoded, DecodedPayload::Json { .. }) {
                    return decoded;
                }
            }
            DecodedPayload::Text {
                subtype: "redis".to_string(),
                text: trimmed.into_owned(),
            }
        }
        RespValue::Array(Some(_)) | RespValue::Map(_) | RespValue::Set(_) => {
            let value = val.to_json_value();
            let key_count = match &value {
                Value::Object(m) => m.len(),
                Value::Array(a) => a.len(),
                _ => 1,
            };
            let pretty =
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| val.render_compact());
            DecodedPayload::Json {
                pretty,
                value,
                key_count,
            }
        }
        _ => DecodedPayload::Text {
            subtype: "redis".to_string(),
            text: val.render_compact(),
        },
    }
}

fn parse_resp_commands(data: &[u8]) -> Vec<ParsedResp> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data[pos] == b'*' {
            if let Some((val, next)) = parse_resp_value(data, pos, 0) {
                out.push(ParsedResp {
                    value: val,
                    start: pos,
                    end: next,
                    is_inline: false,
                });
                pos = next;
            } else {
                break;
            }
        } else if let Some(rel_nl) = find_crlf(&data[pos..]) {
            let line = &data[pos..pos + rel_nl];
            let next = pos + rel_nl + 2;
            if line.is_empty() {
                pos = next;
                continue;
            }
            if let Ok(s) = std::str::from_utf8(line) {
                let parts: Vec<RespValue> = s
                    .split_whitespace()
                    .map(|p| RespValue::BulkString(Some(p.as_bytes().to_vec())))
                    .collect();
                if !parts.is_empty() {
                    out.push(ParsedResp {
                        value: RespValue::Array(Some(parts)),
                        start: pos,
                        end: next,
                        is_inline: true,
                    });
                    pos = next;
                    continue;
                }
            }
            break;
        } else {
            break;
        }
    }
    out
}

fn parse_resp_replies(data: &[u8]) -> Vec<ParsedResp> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if let Some((val, next)) = parse_resp_value(data, pos, 0) {
            out.push(ParsedResp {
                value: val,
                start: pos,
                end: next,
                is_inline: false,
            });
            pos = next;
        } else {
            break;
        }
    }
    out
}

fn parse_resp_value(data: &[u8], start: usize, depth: usize) -> Option<(RespValue, usize)> {
    if start >= data.len() || depth > MAX_RESP_DEPTH {
        return None;
    }
    let rel_nl = find_crlf(&data[start..])?;
    let line = &data[start..start + rel_nl];
    let after_line = start + rel_nl + 2;
    if line.is_empty() {
        return None;
    }
    let prefix = line[0];
    let rest = &line[1..];
    match prefix {
        b'+' => Some((
            RespValue::SimpleString(String::from_utf8_lossy(rest).into_owned()),
            after_line,
        )),
        b'-' => Some((
            RespValue::SimpleError(String::from_utf8_lossy(rest).into_owned()),
            after_line,
        )),
        b':' => {
            let n = parse_ascii_i64(rest).ok()?;
            Some((RespValue::Integer(n), after_line))
        }
        b'$' => {
            let len = parse_ascii_i64(rest).ok()?;
            if len < 0 {
                return Some((RespValue::BulkString(None), after_line));
            }
            let len = len as usize;
            let end = after_line.checked_add(len)?;
            let with_crlf = end.checked_add(2)?;
            if with_crlf > data.len() || &data[end..with_crlf] != b"\r\n" {
                return None;
            }
            Some((
                RespValue::BulkString(Some(data[after_line..end].to_vec())),
                with_crlf,
            ))
        }
        b'*' => {
            let count = parse_ascii_i64(rest).ok()?;
            if count < 0 {
                return Some((RespValue::Array(None), after_line));
            }
            let count = count as usize;
            let mut items = Vec::with_capacity(count.min(256));
            let mut pos = after_line;
            for _ in 0..count {
                let (v, next) = parse_resp_value(data, pos, depth + 1)?;
                items.push(v);
                pos = next;
            }
            Some((RespValue::Array(Some(items)), pos))
        }
        b'_' => {
            if !rest.is_empty() {
                return None;
            }
            Some((RespValue::Null, after_line))
        }
        b'#' => match rest {
            b"t" => Some((RespValue::Boolean(true), after_line)),
            b"f" => Some((RespValue::Boolean(false), after_line)),
            _ => None,
        },
        b',' => Some((
            RespValue::Double(String::from_utf8_lossy(rest).into_owned()),
            after_line,
        )),
        b'%' => {
            let count = parse_ascii_i64(rest).ok()?;
            if count < 0 {
                return None;
            }
            let mut entries = Vec::with_capacity((count as usize).min(256));
            let mut pos = after_line;
            for _ in 0..count {
                let (k, next_k) = parse_resp_value(data, pos, depth + 1)?;
                let (v, next_v) = parse_resp_value(data, next_k, depth + 1)?;
                entries.push((k, v));
                pos = next_v;
            }
            Some((RespValue::Map(entries), pos))
        }
        b'~' => {
            let count = parse_ascii_i64(rest).ok()?;
            if count < 0 {
                return None;
            }
            let mut items = Vec::with_capacity((count as usize).min(256));
            let mut pos = after_line;
            for _ in 0..count {
                let (v, next) = parse_resp_value(data, pos, depth + 1)?;
                items.push(v);
                pos = next;
            }
            Some((RespValue::Set(items), pos))
        }
        b'!' => {
            let len = parse_ascii_i64(rest).ok()?;
            if len < 0 {
                return None;
            }
            let len = len as usize;
            let end = after_line.checked_add(len)?;
            let with_crlf = end.checked_add(2)?;
            if with_crlf > data.len() || &data[end..with_crlf] != b"\r\n" {
                return None;
            }
            Some((
                RespValue::BlobError(String::from_utf8_lossy(&data[after_line..end]).into_owned()),
                with_crlf,
            ))
        }
        b'=' => {
            let len = parse_ascii_i64(rest).ok()?;
            if len < 4 {
                return None;
            }
            let len = len as usize;
            let end = after_line.checked_add(len)?;
            let with_crlf = end.checked_add(2)?;
            if with_crlf > data.len() || &data[end..with_crlf] != b"\r\n" {
                return None;
            }
            let raw = &data[after_line..end];
            let (enc, body) = if raw.len() >= 4 && raw[3] == b':' {
                (
                    String::from_utf8_lossy(&raw[..3]).into_owned(),
                    raw[4..].to_vec(),
                )
            } else {
                ("txt".to_string(), raw.to_vec())
            };
            Some((
                RespValue::VerbatimString {
                    encoding: enc,
                    data: body,
                },
                with_crlf,
            ))
        }
        _ => None,
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn parse_ascii_i64(bytes: &[u8]) -> Result<i64, ()> {
    std::str::from_utf8(bytes)
        .map_err(|_| ())?
        .parse::<i64>()
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use wirefin_core::PacketId;

    use super::*;
    use crate::payload::StreamSegment;

    fn make_stream(bytes: &[u8], start_ts: u64) -> ReassembledStream {
        ReassembledStream {
            direction: None,
            bytes: bytes.to_vec(),
            segments: vec![StreamSegment {
                packet_id: PacketId(1),
                frame_no: 1,
                timestamp_ns: start_ts,
                stream_start: 0,
                stream_end: bytes.len(),
                frame_offset: 0,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn detects_redis_and_rejects_http() {
        assert!(looks_like_redis(b"*1\r\n$4\r\nPING\r\n", b""));
        assert!(looks_like_redis(b"PING\r\n", b""));
        assert!(looks_like_redis(b"", b"+OK\r\n"));
        assert!(looks_like_redis(
            b"",
            b"-WRONGTYPE Operation against key\r\n"
        ));
        assert!(looks_like_redis(b"", b"-MOVED 3999 127.0.0.1:6381\r\n"));
        assert!(looks_like_redis(b"", b":42\r\n"));
        assert!(looks_like_redis(b"", b"$-1\r\n"));
        assert!(!looks_like_redis(
            b"GET /api/users HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n"
        ));
        assert!(!looks_like_redis(b"GET /foo HTTP/1.1\r\n\r\n", b""));

        assert!(looks_like_redis_packet(b"PING\r\n", 51234, 6379));
        assert!(!looks_like_redis_packet(b"PING\r\n", 51234, 9999));
        assert!(looks_like_redis_packet(
            b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n",
            51234,
            9999
        ));
        assert!(looks_like_redis_packet(b"+PONG\r\n", 9999, 51234));
        assert!(looks_like_redis_packet(
            b"-ERR unknown command\r\n",
            9999,
            51234
        ));
        assert!(!looks_like_redis_packet(
            b"GET / HTTP/1.1\r\n\r\n",
            51234,
            6379
        ));
    }

    #[test]
    fn dissects_pipelined_resp2_commands_auth_redaction_and_json() {
        let out = concat!(
            "*2\r\n$4\r\nAUTH\r\n$8\r\ns3cr3t!!\r\n",
            "*2\r\n$3\r\nGET\r\n$6\r\nuser:1\r\n",
            "*2\r\n$3\r\nGET\r\n$7\r\nmissing\r\n",
            "*2\r\n$4\r\nINCR\r\n$3\r\ncnt\r\n",
            "PING\r\n"
        );
        let json_body = r#"{"id":1,"name":"Alice"}"#;
        let inb = format!(
            "+OK\r\n${}\r\n{json_body}\r\n$-1\r\n:42\r\n+PONG\r\n",
            json_body.len()
        );
        let txs = dissect_redis_streams(
            &make_stream(out.as_bytes(), 1_000),
            &make_stream(inb.as_bytes(), 2_500),
        );
        assert_eq!(txs.len(), 5);

        assert_eq!(txs[0].operation, "AUTH");
        assert_eq!(txs[0].target, "***");
        assert_eq!(txs[0].status_text, "OK");
        assert_eq!(txs[0].duration_ns, Some(1_500));

        assert_eq!(txs[1].operation, "GET");
        assert_eq!(txs[1].target, "user:1");
        assert!(matches!(
            txs[1].response.as_ref().unwrap().payload,
            DecodedPayload::Json { key_count: 2, .. }
        ));

        assert_eq!(txs[2].status_text, "(nil)");
        assert_eq!(txs[3].status_text, ":42");
        assert_eq!(txs[4].operation, "PING");
        assert_eq!(txs[4].status_text, "PONG");
    }

    #[test]
    fn dissects_resp3_types_and_error_warn_severities() {
        let out = concat!(
            "*1\r\n$3\r\nCMD\r\n",
            "*1\r\n$3\r\nCMD\r\n",
            "*1\r\n$3\r\nCMD\r\n",
            "*1\r\n$3\r\nCMD\r\n",
            "*1\r\n$3\r\nCMD\r\n",
            "*1\r\n$3\r\nCMD\r\n"
        );
        let inb = concat!(
            "-ERR bad syntax\r\n",
            "-MOVED 123 10.0.0.2:6379\r\n",
            "_\r\n",
            "#t\r\n",
            "%2\r\n+a\r\n:1\r\n+b\r\n,3.14\r\n",
            "!11\r\nERR boom!!!\r\n"
        );
        let txs = dissect_redis_streams(
            &make_stream(out.as_bytes(), 0),
            &make_stream(inb.as_bytes(), 100),
        );
        assert_eq!(txs.len(), 6);

        assert_eq!(txs[0].severity, TxSeverity::Error);
        assert_eq!(txs[0].status_text, "-ERR");

        assert_eq!(txs[1].severity, TxSeverity::Warn);
        assert_eq!(txs[1].status_text, "-MOVED");

        assert_eq!(txs[2].status_text, "(nil)");
        assert!(txs[2].badges.contains(&"RESP3".to_string()));

        assert_eq!(txs[3].status_text, "true");
        assert_eq!(txs[4].status_text, "2 entries");
        assert!(matches!(
            txs[4].response.as_ref().unwrap().payload,
            DecodedPayload::Json { key_count: 2, .. }
        ));

        assert_eq!(txs[5].severity, TxSeverity::Error);
        assert_eq!(txs[5].status_text, "-ERR");
    }
}
