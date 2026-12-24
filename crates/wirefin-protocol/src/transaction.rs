//! Unified protocol transaction model shared across HTTP/1.1, HTTP/2, gRPC, WebSocket,
//! Redis, MySQL, PostgreSQL, Kafka, and Oracle dissectors (consumed by Desktop UI, MCP, CLI & AI).

use serde_json::{Map, Value};
use wirefin_core::{AppProto, PacketId};

use crate::payload::{DecodedPayload, HttpTransaction, HttpVersion};

/// High-level L7 application protocol family for a decoded transaction or message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolKind {
    Http1,
    Http2,
    Grpc,
    WebSocket,
    Redis,
    MySql,
    Postgres,
    Kafka,
    Oracle,
    Sip,
}

impl ProtocolKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http1 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Grpc => "gRPC",
            Self::WebSocket => "WebSocket",
            Self::Redis => "Redis",
            Self::MySql => "MySQL",
            Self::Postgres => "PostgreSQL",
            Self::Kafka => "Kafka",
            Self::Oracle => "Oracle",
            Self::Sip => "SIP",
        }
    }

    pub fn app_proto(self) -> AppProto {
        match self {
            Self::Http1 | Self::Http2 => AppProto::Http1,
            Self::Grpc => AppProto::Grpc,
            Self::WebSocket => AppProto::WebSocket,
            Self::Redis => AppProto::Redis,
            Self::MySql => AppProto::MySql,
            Self::Postgres => AppProto::Postgres,
            Self::Kafka => AppProto::Kafka,
            Self::Oracle => AppProto::Oracle,
            Self::Sip => AppProto::Sip,
        }
    }
}

/// Diagnostic health level of a single decoded L7 transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TxSeverity {
    Ok,
    Warn,
    Error,
}

/// One directional side (request/client or response/server) of a [`ProtocolTransaction`].
#[derive(Debug, Clone)]
pub struct ProtocolMessageSide {
    /// Human-readable role label (e.g. `"Request"`, `"Response"`, `"Client → Server"`).
    pub label: String,
    /// Compact one-line summary (e.g. `"POST /api/orders"`, `"SELECT * FROM users"`, `"Produce orders"`).
    pub summary: String,
    /// Structured metadata key-value pairs (HTTP headers, Kafka headers, TNS descriptor, SQL meta, etc.).
    pub metadata: Vec<(String, String)>,
    /// Optional decoded URL query parameters (HTTP / gRPC).
    pub query_params: Vec<(String, String)>,
    /// Structured decoded payload (JSON / Form / Multipart / Text(sql/protobuf/text) / Binary / Empty).
    pub payload: DecodedPayload,
    /// Raw UTF-8 text preview when applicable.
    pub raw_text: Option<String>,
    /// Optional decoding / decompression warning.
    pub note: Option<String>,
    /// Total byte length of this message on the stream.
    pub byte_len: usize,
    /// Contributing packet IDs in stream order.
    pub packet_ids: Vec<PacketId>,
    /// Byte offset range `(start, end)` within the owning directional reassembled stream.
    pub stream_range: (usize, usize),
}

impl ProtocolMessageSide {
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("label".to_string(), Value::String(self.label.clone()));
        obj.insert("summary".to_string(), Value::String(self.summary.clone()));
        obj.insert("byte_len".to_string(), Value::from(self.byte_len));
        if !self.query_params.is_empty() {
            let mut qmap = Map::new();
            for (k, v) in &self.query_params {
                qmap.insert(k.clone(), Value::String(v.clone()));
            }
            obj.insert("query".to_string(), Value::Object(qmap));
        }
        if !self.metadata.is_empty() {
            let mut mmap = Map::new();
            for (k, v) in &self.metadata {
                mmap.insert(k.clone(), Value::String(v.clone()));
            }
            obj.insert("metadata".to_string(), Value::Object(mmap));
        }
        if self.payload != DecodedPayload::Empty {
            obj.insert("payload".to_string(), self.payload.to_json_value());
        }
        if let Some(ref note) = self.note {
            obj.insert("note".to_string(), Value::String(note.clone()));
        }
        Value::Object(obj)
    }
}

/// Unified decoded application-layer transaction or framed message across all supported protocols.
#[derive(Debug, Clone)]
pub struct ProtocolTransaction {
    pub kind: ProtocolKind,
    /// 0-based sequence index within the flow.
    pub index: usize,
    /// Short display tag for tables (e.g. `"#1"`, `"S3"`, `"corr=7"`, `"WS#2"`).
    pub tag: String,
    /// Protocol operation / verb badge (e.g. `"POST"`, `"gRPC"`, `"GET"`, `"SELECT"`, `"Produce"`, `"OALL8"`, `"TEXT"`).
    pub operation: String,
    /// Primary target / path / SQL / key / topic shown in the transaction waterfall.
    pub target: String,
    /// Compact outcome badge (e.g. `"200"`, `"0 OK"`, `"13 INTERNAL"`, `"OK"`, `"3 rows"`, `"ERR 1062"`, `"ORA-00942"`).
    pub status_text: String,
    pub severity: TxSeverity,
    /// Optional human-readable error description for Expert Info and AI diagnostics.
    pub error_detail: Option<String>,
    /// Request-to-response latency in nanoseconds when both sides are present.
    pub duration_ns: Option<u64>,
    /// Response (or message) byte size for waterfall display.
    pub response_size: usize,
    /// Extra short protocol badges (e.g. `["chunked", "gzip 1.2KB → 5.4KB"]` or `["gzip", "Protobuf"]`).
    pub badges: Vec<String>,
    /// Optional ready-to-run cURL command (HTTP/1.1 & HTTP/2).
    pub curl: Option<String>,
    pub request: Option<ProtocolMessageSide>,
    pub response: Option<ProtocolMessageSide>,
}

impl ProtocolTransaction {
    pub fn title(&self) -> String {
        if self.status_text.is_empty() {
            format!("{} {}", self.operation, self.target)
        } else {
            format!("{} {} -> {}", self.operation, self.target, self.status_text)
        }
    }

    pub fn contains_packet(&self, pid: PacketId) -> bool {
        self.request
            .as_ref()
            .is_some_and(|r| r.packet_ids.contains(&pid))
            || self
                .response
                .as_ref()
                .is_some_and(|r| r.packet_ids.contains(&pid))
    }

    pub fn first_packet(&self) -> Option<PacketId> {
        self.request
            .as_ref()
            .and_then(|r| r.packet_ids.first().copied())
            .or_else(|| {
                self.response
                    .as_ref()
                    .and_then(|r| r.packet_ids.first().copied())
            })
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert(
            "protocol".to_string(),
            Value::String(self.kind.label().to_string()),
        );
        obj.insert("tag".to_string(), Value::String(self.tag.clone()));
        obj.insert(
            "operation".to_string(),
            Value::String(self.operation.clone()),
        );
        obj.insert("target".to_string(), Value::String(self.target.clone()));
        if !self.status_text.is_empty() {
            obj.insert(
                "status".to_string(),
                Value::String(self.status_text.clone()),
            );
        }
        if let Some(ref err) = self.error_detail {
            obj.insert("error".to_string(), Value::String(err.clone()));
        }
        if let Some(dur) = self.duration_ns {
            obj.insert(
                "duration_ms".to_string(),
                Value::from((dur as f64 / 1_000_000.0 * 100.0).round() / 100.0),
            );
        }
        if let Some(ref req) = self.request {
            obj.insert("request".to_string(), req.to_json_value());
        }
        if let Some(ref resp) = self.response {
            obj.insert("response".to_string(), resp.to_json_value());
        }
        Value::Object(obj)
    }

    pub fn to_pretty_json(&self) -> String {
        serde_json::to_string_pretty(&self.to_json_value()).unwrap_or_else(|_| "{}".to_string())
    }

    /// Converts an [`HttpTransaction`] into the unified [`ProtocolTransaction`] model.
    pub fn from_http(tx: &HttpTransaction, default_scheme: &str) -> Self {
        let kind = match tx.version {
            HttpVersion::Http2 { .. } => ProtocolKind::Http2,
            _ => ProtocolKind::Http1,
        };
        let tag = match tx.version {
            HttpVersion::Http2 { stream_id } => format!("S{stream_id}"),
            _ => format!("#{}", tx.index + 1),
        };
        let operation = tx
            .request
            .as_ref()
            .and_then(|r| r.method.clone())
            .unwrap_or_else(|| "HTTP".to_string());
        let target = tx
            .request
            .as_ref()
            .and_then(|r| r.path.clone())
            .unwrap_or_else(|| "/".to_string());
        let status_code = tx.response.as_ref().and_then(|r| r.status);
        let status_text = status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "…".to_string());
        let severity = match status_code {
            Some(c) if c >= 500 => TxSeverity::Error,
            Some(c) if c >= 400 => TxSeverity::Warn,
            _ => TxSeverity::Ok,
        };
        let error_detail = match status_code {
            Some(c) if c >= 400 => Some(format!(
                "{} {} -> HTTP {}",
                operation,
                target,
                tx.response
                    .as_ref()
                    .map(|r| r.summary_line())
                    .unwrap_or_else(|| c.to_string())
            )),
            _ => None,
        };
        let response_size = tx
            .response
            .as_ref()
            .map(|r| r.decoded_body_bytes.len().max(r.raw_body_len))
            .unwrap_or(0);
        let curl = tx.request.as_ref().and_then(|r| r.to_curl(default_scheme));

        let mut badges = Vec::new();
        badges.push(tx.version.label());
        if let Some(ref resp) = tx.response {
            if resp.was_chunked {
                badges.push("chunked".to_string());
            }
            if let Some(ref enc) = resp.content_encoding {
                badges.push(format!(
                    "{enc} {}B→{}B",
                    resp.raw_body_len,
                    resp.decoded_body_bytes.len()
                ));
            }
        }

        let request = tx.request.as_ref().map(|m| ProtocolMessageSide {
            label: "Request".to_string(),
            summary: m.summary_line(),
            metadata: m.headers.clone(),
            query_params: m.query_params.clone(),
            payload: m.payload.clone(),
            raw_text: (!m.decoded_body_bytes.is_empty())
                .then(|| String::from_utf8_lossy(&m.decoded_body_bytes).into_owned()),
            note: m.decompression_error.clone(),
            byte_len: m.stream_range.1.saturating_sub(m.stream_range.0),
            packet_ids: m.packet_ids.clone(),
            stream_range: m.stream_range,
        });
        let response = tx.response.as_ref().map(|m| ProtocolMessageSide {
            label: "Response".to_string(),
            summary: m.summary_line(),
            metadata: m.headers.clone(),
            query_params: Vec::new(),
            payload: m.payload.clone(),
            raw_text: (!m.decoded_body_bytes.is_empty())
                .then(|| String::from_utf8_lossy(&m.decoded_body_bytes).into_owned()),
            note: m.decompression_error.clone(),
            byte_len: m.stream_range.1.saturating_sub(m.stream_range.0),
            packet_ids: m.packet_ids.clone(),
            stream_range: m.stream_range,
        });

        Self {
            kind,
            index: tx.index,
            tag,
            operation,
            target,
            status_text,
            severity,
            error_detail,
            duration_ns: tx.duration_ns,
            response_size,
            badges,
            curl,
            request,
            response,
        }
    }
}

/// Truncates a string safely at UTF-8 char boundaries to at most `max_chars` characters.
pub fn truncate_preview(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_protocol_transaction_to_pretty_json() {
        let tx = ProtocolTransaction {
            kind: ProtocolKind::Redis,
            index: 0,
            tag: "#1".to_string(),
            operation: "GET".to_string(),
            target: "user:42".to_string(),
            status_text: "OK".to_string(),
            severity: TxSeverity::Ok,
            error_detail: None,
            duration_ns: Some(1_250_000),
            response_size: 16,
            badges: vec!["RESP2".to_string()],
            curl: None,
            request: Some(ProtocolMessageSide {
                label: "Command".to_string(),
                summary: "GET user:42".to_string(),
                metadata: vec![("Command".to_string(), "GET".to_string())],
                query_params: Vec::new(),
                payload: DecodedPayload::Text {
                    subtype: "redis".to_string(),
                    text: "GET user:42".to_string(),
                },
                raw_text: Some("GET user:42".to_string()),
                note: None,
                byte_len: 21,
                packet_ids: vec![PacketId(1)],
                stream_range: (0, 21),
            }),
            response: None,
        };
        let json = tx.to_pretty_json();
        assert!(json.contains("\"protocol\": \"Redis\""));
        assert!(json.contains("\"duration_ms\": 1.25"));
        assert!(json.contains("user:42"));
    }
}
