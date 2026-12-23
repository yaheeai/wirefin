//! PostgreSQL wire protocol v3 dissector supporting Startup/SSLRequest, Simple Query,
//! Extended Query pipelines (Parse/Bind/Execute/Sync), DataRow JSON, and ErrorResponse.

use serde_json::{Map, Value, json};

use crate::payload::{DecodedPayload, ReassembledStream};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

const PG_PORT: u16 = 5432;
const SSL_REQUEST_CODE: [u8; 4] = [0x04, 0xd2, 0x16, 0x2f];
const PROTO_V3_CODE: [u8; 4] = [0x00, 0x03, 0x00, 0x00];
const MAX_DATAROWS: usize = 100;

const SQL_KEYWORDS: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "START", "COMMIT", "ROLLBACK", "SET", "SHOW",
    "CREATE", "DROP", "ALTER", "TRUNCATE", "EXPLAIN", "WITH", "GRANT", "REVOKE", "COPY", "VACUUM",
    "ANALYZE", "DO", "LISTEN", "NOTIFY", "DECLARE", "FETCH", "CLOSE", "PREPARE", "EXECUTE",
];

#[derive(Debug, Clone)]
enum PgClientMsg {
    SslRequest {
        start: usize,
        end: usize,
    },
    Startup {
        params: Vec<(String, String)>,
        start: usize,
        end: usize,
    },
    Typed {
        tag: u8,
        payload: Vec<u8>,
        start: usize,
        end: usize,
    },
}

#[derive(Debug, Clone)]
struct PgServerMsg {
    tag: u8,
    payload: Vec<u8>,
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Default)]
struct PgClientTx {
    operation: String,
    target: String,
    sql: Option<String>,
    metadata: Vec<(String, String)>,
    start: usize,
    end: usize,
    is_ssl_request: bool,
    is_terminate: bool,
}

#[derive(Debug, Clone, Default)]
struct PgServerGroup {
    columns: Vec<String>,
    rows: Vec<Value>,
    total_rows: usize,
    command_tag: Option<String>,
    error_code: Option<String>,
    error_severity: Option<String>,
    error_message: Option<String>,
    error_detail: Option<String>,
    error_hint: Option<String>,
    auth_desc: Option<String>,
    notice: Option<String>,
    params: Vec<(String, String)>,
    start: usize,
    end: usize,
}

/// Returns `true` if the directional streams look like PostgreSQL v3 wire traffic.
pub fn looks_like_postgres(outbound: &[u8], inbound: &[u8]) -> bool {
    if is_pg_startup_message(outbound) || is_pg_ssl_request(outbound) {
        return true;
    }
    if looks_like_pg_typed(outbound, b"QPBESX") {
        return true;
    }
    if looks_like_pg_typed(inbound, b"RZTCE") {
        return true;
    }
    false
}

/// Single-packet L7 heuristic for PostgreSQL v3 wire protocol detection.
pub fn looks_like_postgres_packet(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    if is_pg_startup_message(payload) || is_pg_ssl_request(payload) {
        return true;
    }
    if payload.len() < 5 {
        return false;
    }
    let tag = payload[0];
    let msg_len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
    if msg_len < 4 || 1 + msg_len > payload.len() {
        return false;
    }
    let body = &payload[5..1 + msg_len];
    let on_pg_port = src_port == PG_PORT || dst_port == PG_PORT;
    if on_pg_port {
        return matches!(
            tag,
            b'Q' | b'P'
                | b'B'
                | b'E'
                | b'S'
                | b'X'
                | b'D'
                | b'R'
                | b'Z'
                | b'T'
                | b'C'
                | b'K'
                | b'N'
                | b'1'
                | b'2'
                | b'3'
                | b'n'
                | b't'
        );
    }
    match tag {
        b'Q' => {
            !body.is_empty()
                && body.ends_with(&[0])
                && body.iter().take(body.len() - 1).all(|b| *b >= 0x09)
        }
        b'Z' => msg_len == 5 && matches!(body.first(), Some(b'I' | b'T' | b'E')),
        b'R' => msg_len >= 8 && u32::from_be_bytes([body[0], body[1], body[2], body[3]]) <= 12,
        b'C' => {
            !body.is_empty()
                && body.ends_with(&[0])
                && body[..body.len() - 1]
                    .iter()
                    .all(|b| (0x20..=0x7e).contains(b))
        }
        b'E' => body.iter().any(|&b| matches!(b, b'S' | b'C' | b'M')) && body.ends_with(&[0]),
        _ => false,
    }
}

fn is_pg_ssl_request(buf: &[u8]) -> bool {
    buf.len() >= 8 && buf[..4] == [0, 0, 0, 8] && buf[4..8] == SSL_REQUEST_CODE
}

fn is_pg_startup_message(buf: &[u8]) -> bool {
    if buf.len() < 12 {
        return false;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    len >= 12
        && len <= buf.len()
        && buf[4..8] == PROTO_V3_CODE
        && buf[8..len].windows(5).any(|w| w == b"user\0")
}

fn looks_like_pg_typed(buf: &[u8], allowed: &[u8]) -> bool {
    if buf.len() < 5 || !allowed.contains(&buf[0]) {
        return false;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    len >= 4 && len <= 16 * 1024 * 1024 && 1 + len <= buf.len()
}

/// Dissects reassembled PostgreSQL v3 client/server streams into [`ProtocolTransaction`]s.
pub fn dissect_postgres_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let client_msgs = parse_pg_client_msgs(&outbound.bytes);
    let client_txs = group_client_txs(&client_msgs);

    let has_ssl_req = client_txs.first().is_some_and(|t| t.is_ssl_request);
    let mut in_offset = 0;
    let mut ssl_reply: Option<u8> = None;
    if has_ssl_req && matches!(inbound.bytes.first(), Some(b'S' | b'N')) {
        ssl_reply = Some(inbound.bytes[0]);
        in_offset = 1;
    }
    let server_msgs = parse_pg_server_msgs(&inbound.bytes[in_offset..], in_offset);
    let server_groups = group_server_msgs(&server_msgs);

    let mut srv_idx = 0;
    let mut txs = Vec::with_capacity(client_txs.len());

    for (idx, ctx) in client_txs.iter().enumerate() {
        let req_ts = outbound.first_timestamp_for_range(ctx.start, ctx.end);
        let req_payload = match &ctx.sql {
            Some(sql) => DecodedPayload::Text {
                subtype: "sql".to_string(),
                text: sql.clone(),
            },
            None => DecodedPayload::Empty,
        };
        let req_side = ProtocolMessageSide {
            label: if ctx.is_ssl_request || ctx.operation == "Startup" {
                "Client".to_string()
            } else {
                "Query".to_string()
            },
            summary: if ctx.target.is_empty() {
                ctx.operation.clone()
            } else {
                format!("{} {}", ctx.operation, ctx.target)
            },
            metadata: ctx.metadata.clone(),
            query_params: Vec::new(),
            payload: req_payload,
            raw_text: ctx.sql.clone(),
            note: None,
            byte_len: ctx.end.saturating_sub(ctx.start),
            packet_ids: outbound.packet_ids_for_range(ctx.start, ctx.end),
            stream_range: (ctx.start, ctx.end),
        };

        let (status_text, severity, error_detail, resp_side, resp_size, resp_ts) =
            if ctx.is_ssl_request {
                let (st, sev) = match ssl_reply {
                    Some(b'S') => ("SSL Accepted".to_string(), TxSeverity::Ok),
                    Some(b'N') => ("SSL Declined".to_string(), TxSeverity::Ok),
                    _ => ("…".to_string(), TxSeverity::Ok),
                };
                let r_side = ssl_reply.map(|b| ProtocolMessageSide {
                    label: "Server".to_string(),
                    summary: st.clone(),
                    metadata: vec![("Response".to_string(), (b as char).to_string())],
                    query_params: Vec::new(),
                    payload: DecodedPayload::Empty,
                    raw_text: Some((b as char).to_string()),
                    note: None,
                    byte_len: 1,
                    packet_ids: inbound.packet_ids_for_range(0, 1),
                    stream_range: (0, 1),
                });
                (
                    st,
                    sev,
                    None,
                    r_side,
                    usize::from(ssl_reply.is_some()),
                    inbound.first_timestamp_for_range(0, 1),
                )
            } else if ctx.is_terminate {
                ("closed".to_string(), TxSeverity::Ok, None, None, 0, None)
            } else if let Some(grp) = server_groups.get(srv_idx) {
                srv_idx += 1;
                let (st, sev, err, payload, rmeta) =
                    build_server_outcome(grp, ctx.operation == "Startup");
                let byte_len = grp.end.saturating_sub(grp.start);
                let ts = inbound.first_timestamp_for_range(grp.start, grp.end);
                let raw_text = payload.formatted_text();
                let side = ProtocolMessageSide {
                    label: "Response".to_string(),
                    summary: truncate_preview(&st, 120),
                    metadata: rmeta,
                    query_params: Vec::new(),
                    payload,
                    raw_text,
                    note: grp.notice.clone(),
                    byte_len,
                    packet_ids: inbound.packet_ids_for_range(grp.start, grp.end),
                    stream_range: (grp.start, grp.end),
                };
                (st, sev, err, Some(side), byte_len, ts)
            } else {
                ("…".to_string(), TxSeverity::Ok, None, None, 0, None)
            };

        let duration_ns = match (req_ts, resp_ts) {
            (Some(a), Some(b)) if b >= a => Some(b - a),
            _ => None,
        };

        txs.push(ProtocolTransaction {
            kind: ProtocolKind::Postgres,
            index: idx,
            tag: format!("#{}", idx + 1),
            operation: ctx.operation.clone(),
            target: ctx.target.clone(),
            status_text,
            severity,
            error_detail,
            duration_ns,
            response_size: resp_size,
            badges: vec!["PG v3".to_string()],
            curl: None,
            request: Some(req_side),
            response: resp_side,
        });
    }

    txs
}

fn parse_pg_client_msgs(data: &[u8]) -> Vec<PgClientMsg> {
    let mut msgs = Vec::new();
    let mut pos = 0;

    // Optional SSLRequest followed by StartupMessage
    if pos == 0 && is_pg_ssl_request(data) {
        msgs.push(PgClientMsg::SslRequest { start: 0, end: 8 });
        pos = 8;
    }
    if is_pg_startup_message(&data[pos..]) {
        let len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let params = parse_startup_params(&data[pos + 8..pos + len]);
        msgs.push(PgClientMsg::Startup {
            params,
            start: pos,
            end: pos + len,
        });
        pos += len;
    }

    while pos + 5 <= data.len() {
        let tag = data[pos];
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        if len < 4 || pos + 1 + len > data.len() {
            break;
        }
        let payload = data[pos + 5..pos + 1 + len].to_vec();
        msgs.push(PgClientMsg::Typed {
            tag,
            payload,
            start: pos,
            end: pos + 1 + len,
        });
        pos += 1 + len;
    }

    msgs
}

fn group_client_txs(msgs: &[PgClientMsg]) -> Vec<PgClientTx> {
    let mut txs = Vec::new();
    let mut ext_sql: Option<String> = None;
    let mut ext_stmt: Option<String> = None;
    let mut ext_start: Option<usize> = None;
    let mut ext_ops: Vec<&'static str> = Vec::new();

    for msg in msgs {
        match msg {
            PgClientMsg::SslRequest { start, end } => {
                txs.push(PgClientTx {
                    operation: "SSLRequest".to_string(),
                    target: "TLS upgrade probe".to_string(),
                    start: *start,
                    end: *end,
                    is_ssl_request: true,
                    ..Default::default()
                });
            }
            PgClientMsg::Startup { params, start, end } => {
                let user = params
                    .iter()
                    .find(|(k, _)| k == "user")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let db = params
                    .iter()
                    .find(|(k, _)| k == "database")
                    .map(|(_, v)| v.as_str());
                let target = match db {
                    Some(d) if !d.is_empty() => format!("{user}@{d}"),
                    _ => user.to_string(),
                };
                txs.push(PgClientTx {
                    operation: "Startup".to_string(),
                    target,
                    metadata: params.clone(),
                    start: *start,
                    end: *end,
                    ..Default::default()
                });
            }
            PgClientMsg::Typed {
                tag,
                payload,
                start,
                end,
            } => match *tag {
                b'Q' => {
                    let sql = strip_nul_str(payload);
                    let verb = first_sql_verb(&sql);
                    let tgt = truncate_preview(&one_line(&sql), 96);
                    txs.push(PgClientTx {
                        operation: verb,
                        target: tgt,
                        sql: Some(sql),
                        metadata: vec![("Mode".to_string(), "Simple Query".to_string())],
                        start: *start,
                        end: *end,
                        ..Default::default()
                    });
                }
                b'P' => {
                    if ext_start.is_none() {
                        ext_start = Some(*start);
                    }
                    ext_ops.push("Parse");
                    let mut p = 0;
                    if let Some(stmt) = read_cstr(payload, &mut p)
                        && !stmt.is_empty()
                    {
                        ext_stmt = Some(stmt);
                    }
                    if let Some(sql) = read_cstr(payload, &mut p) {
                        ext_sql = Some(sql);
                    }
                }
                b'B' => {
                    if ext_start.is_none() {
                        ext_start = Some(*start);
                    }
                    ext_ops.push("Bind");
                }
                b'D' => {
                    if ext_start.is_none() {
                        ext_start = Some(*start);
                    }
                    ext_ops.push("Describe");
                }
                b'E' => {
                    if ext_start.is_none() {
                        ext_start = Some(*start);
                    }
                    ext_ops.push("Execute");
                }
                b'S' => {
                    let s_start = ext_start.take().unwrap_or(*start);
                    let sql = ext_sql.take();
                    let stmt = ext_stmt.take();
                    let op = sql
                        .as_deref()
                        .map(first_sql_verb)
                        .unwrap_or_else(|| "EXECUTE".to_string());
                    let tgt = sql
                        .as_deref()
                        .map(|s| truncate_preview(&one_line(s), 96))
                        .or_else(|| stmt.clone())
                        .unwrap_or_else(|| "extended".to_string());
                    let mut meta = vec![("Mode".to_string(), "Extended Query".to_string())];
                    if !ext_ops.is_empty() {
                        meta.push(("Pipeline".to_string(), ext_ops.join(" → ")));
                        ext_ops.clear();
                    }
                    if let Some(s) = stmt {
                        meta.push(("Statement".to_string(), s));
                    }
                    txs.push(PgClientTx {
                        operation: op,
                        target: tgt,
                        sql,
                        metadata: meta,
                        start: s_start,
                        end: *end,
                        ..Default::default()
                    });
                }
                b'X' => {
                    txs.push(PgClientTx {
                        operation: "Terminate".to_string(),
                        target: String::new(),
                        start: *start,
                        end: *end,
                        is_terminate: true,
                        ..Default::default()
                    });
                }
                _ => {}
            },
        }
    }

    // Flush any unterminated extended query sequence
    if let Some(s_start) = ext_start {
        let sql = ext_sql.take();
        let op = sql
            .as_deref()
            .map(first_sql_verb)
            .unwrap_or_else(|| "EXECUTE".to_string());
        let tgt = sql
            .as_deref()
            .map(|s| truncate_preview(&one_line(s), 96))
            .unwrap_or_else(|| "extended".to_string());
        txs.push(PgClientTx {
            operation: op,
            target: tgt,
            sql,
            metadata: vec![("Pipeline".to_string(), ext_ops.join(" → "))],
            start: s_start,
            end: msgs
                .last()
                .map(|m| match m {
                    PgClientMsg::Typed { end, .. }
                    | PgClientMsg::Startup { end, .. }
                    | PgClientMsg::SslRequest { end, .. } => *end,
                })
                .unwrap_or(s_start),
            ..Default::default()
        });
    }

    txs
}

fn parse_pg_server_msgs(data: &[u8], base_offset: usize) -> Vec<PgServerMsg> {
    let mut msgs = Vec::new();
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let tag = data[pos];
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        if len < 4 || pos + 1 + len > data.len() {
            break;
        }
        msgs.push(PgServerMsg {
            tag,
            payload: data[pos + 5..pos + 1 + len].to_vec(),
            start: base_offset + pos,
            end: base_offset + pos + 1 + len,
        });
        pos += 1 + len;
    }
    msgs
}

fn group_server_msgs(msgs: &[PgServerMsg]) -> Vec<PgServerGroup> {
    let mut groups = Vec::new();
    let mut cur: Option<PgServerGroup> = None;

    for m in msgs {
        let g = cur.get_or_insert_with(|| PgServerGroup {
            start: m.start,
            end: m.end,
            ..Default::default()
        });
        g.end = m.end;

        match m.tag {
            b'T' => {
                g.columns = parse_row_description(&m.payload);
            }
            b'D' => {
                g.total_rows += 1;
                if g.rows.len() < MAX_DATAROWS {
                    let vals = parse_data_row(&m.payload);
                    let mut obj = Map::new();
                    for (idx, val) in vals.into_iter().enumerate() {
                        let key = g
                            .columns
                            .get(idx)
                            .filter(|c| !c.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("col_{idx}"));
                        obj.insert(key, val.map(Value::String).unwrap_or(Value::Null));
                    }
                    g.rows.push(Value::Object(obj));
                }
            }
            b'C' => {
                g.command_tag = Some(strip_nul_str(&m.payload));
            }
            b'E' => {
                let fields = parse_pg_error_fields(&m.payload);
                for (k, v) in fields {
                    match k {
                        b'S' => g.error_severity = Some(v),
                        b'C' => g.error_code = Some(v),
                        b'M' => g.error_message = Some(v),
                        b'D' => g.error_detail = Some(v),
                        b'H' => g.error_hint = Some(v),
                        _ => {}
                    }
                }
            }
            b'N' => {
                let fields = parse_pg_error_fields(&m.payload);
                if let Some((_, msg)) = fields.into_iter().find(|(k, _)| *k == b'M') {
                    g.notice = Some(msg);
                }
            }
            b'R' => {
                if m.payload.len() >= 4 {
                    let code = u32::from_be_bytes([
                        m.payload[0],
                        m.payload[1],
                        m.payload[2],
                        m.payload[3],
                    ]);
                    g.auth_desc = Some(auth_code_label(code).to_string());
                }
            }
            b'S' => {
                let mut p = 0;
                if let (Some(k), Some(v)) =
                    (read_cstr(&m.payload, &mut p), read_cstr(&m.payload, &mut p))
                {
                    g.params.push((k, v));
                }
            }
            b'Z' => {
                groups.push(cur.take().unwrap());
            }
            _ => {}
        }
    }

    if let Some(remaining) = cur {
        groups.push(remaining);
    }
    groups
}

fn build_server_outcome(
    grp: &PgServerGroup,
    is_startup: bool,
) -> (
    String,
    TxSeverity,
    Option<String>,
    DecodedPayload,
    Vec<(String, String)>,
) {
    let mut meta = Vec::new();
    for (k, v) in &grp.params {
        if matches!(
            k.as_str(),
            "server_version" | "server_encoding" | "TimeZone"
        ) {
            meta.push((k.clone(), v.clone()));
        }
    }

    if grp.error_code.is_some() || grp.error_message.is_some() {
        let code = grp.error_code.as_deref().unwrap_or("ERR");
        let sev_lbl = grp.error_severity.as_deref().unwrap_or("ERROR");
        let msg = grp.error_message.as_deref().unwrap_or("");
        meta.push(("SQLSTATE".to_string(), code.to_string()));
        if let Some(ref d) = grp.error_detail {
            meta.push(("Detail".to_string(), d.clone()));
        }
        if let Some(ref h) = grp.error_hint {
            meta.push(("Hint".to_string(), h.clone()));
        }
        let mut detail = format!("{sev_lbl} ({code}): {msg}");
        if let Some(ref d) = grp.error_detail {
            detail.push_str(&format!(" — {d}"));
        }
        return (
            format!("ERR {code}"),
            TxSeverity::Error,
            Some(detail.clone()),
            DecodedPayload::Text {
                subtype: "postgres-error".to_string(),
                text: detail,
            },
            meta,
        );
    }

    if !grp.columns.is_empty() || grp.total_rows > 0 {
        let json_val = json!({
            "columns": grp.columns,
            "row_count": grp.total_rows,
            "rows": grp.rows,
        });
        let pretty = serde_json::to_string_pretty(&json_val).unwrap_or_else(|_| "{}".to_string());
        meta.push(("Columns".to_string(), grp.columns.len().to_string()));
        meta.push(("Rows".to_string(), grp.total_rows.to_string()));
        let status = grp
            .command_tag
            .clone()
            .unwrap_or_else(|| format!("{} rows", grp.total_rows));
        return (
            status,
            TxSeverity::Ok,
            None,
            DecodedPayload::Json {
                pretty,
                value: json_val,
                key_count: grp.total_rows,
            },
            meta,
        );
    }

    if let Some(ref tag) = grp.command_tag {
        return (
            tag.clone(),
            TxSeverity::Ok,
            None,
            DecodedPayload::Empty,
            meta,
        );
    }

    if is_startup {
        let st = grp.auth_desc.clone().unwrap_or_else(|| "Ready".to_string());
        return (st, TxSeverity::Ok, None, DecodedPayload::Empty, meta);
    }

    (
        "OK".to_string(),
        TxSeverity::Ok,
        None,
        DecodedPayload::Empty,
        meta,
    )
}

fn parse_startup_params(payload: &[u8]) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let mut pos = 0;
    while pos < payload.len() && payload[pos] != 0 {
        let Some(k) = read_cstr(payload, &mut pos) else {
            break;
        };
        let Some(v) = read_cstr(payload, &mut pos) else {
            break;
        };
        params.push((k, v));
    }
    params
}

fn parse_row_description(payload: &[u8]) -> Vec<String> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let count = i16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2;
    let mut cols = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let Some(name) = read_cstr(payload, &mut pos) else {
            break;
        };
        // Skip 18 bytes of fixed column metadata (tableOID, attrNum, typeOID, typeSize, typeMod, format)
        if pos + 18 > payload.len() {
            cols.push(name);
            break;
        }
        pos += 18;
        cols.push(name);
    }
    cols
}

fn parse_data_row(payload: &[u8]) -> Vec<Option<String>> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let count = i16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2;
    let mut vals = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let Some(b) = payload.get(pos..pos + 4) else {
            break;
        };
        let len = i32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        pos += 4;
        if len < 0 {
            vals.push(None);
        } else {
            let len = len as usize;
            if pos + len > payload.len() {
                break;
            }
            vals.push(Some(
                String::from_utf8_lossy(&payload[pos..pos + len]).into_owned(),
            ));
            pos += len;
        }
    }
    vals
}

fn parse_pg_error_fields(payload: &[u8]) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < payload.len() && payload[pos] != 0 {
        let code = payload[pos];
        pos += 1;
        if let Some(val) = read_cstr(payload, &mut pos) {
            out.push((code, val));
        } else {
            break;
        }
    }
    out
}

fn auth_code_label(code: u32) -> &'static str {
    match code {
        0 => "Auth OK",
        3 => "CleartextAuth",
        5 => "MD5Auth",
        10 => "SASLAuth",
        11 => "SASLContinue",
        12 => "SASLFinal",
        _ => "Auth",
    }
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let rel = data[*pos..].iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[*pos..*pos + rel]).into_owned();
    *pos += rel + 1;
    Some(s)
}

fn strip_nul_str(bytes: &[u8]) -> String {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    String::from_utf8_lossy(trimmed).into_owned()
}

fn first_sql_verb(sql: &str) -> String {
    let first = sql
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '(' || c == ';')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if SQL_KEYWORDS.iter().any(|k| *k == first) {
        first
    } else {
        "QUERY".to_string()
    }
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use wirefin_core::PacketId;

    use super::*;
    use crate::payload::StreamSegment;

    fn pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = (4 + body.len()) as u32;
        let mut v = Vec::with_capacity(5 + body.len());
        v.push(tag);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    fn pg_startup(params: &[(&str, &str)]) -> Vec<u8> {
        let mut body = PROTO_V3_CODE.to_vec();
        for (k, v) in params {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let len = (4 + body.len()) as u32;
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    fn pg_row_desc(cols: &[&str]) -> Vec<u8> {
        let mut body = (cols.len() as i16).to_be_bytes().to_vec();
        for c in cols {
            body.extend_from_slice(c.as_bytes());
            body.push(0);
            body.extend_from_slice(&[0u8; 18]);
        }
        pg_msg(b'T', &body)
    }

    fn pg_data_row(vals: &[Option<&str>]) -> Vec<u8> {
        let mut body = (vals.len() as i16).to_be_bytes().to_vec();
        for v in vals {
            match v {
                Some(s) => {
                    body.extend_from_slice(&(s.len() as i32).to_be_bytes());
                    body.extend_from_slice(s.as_bytes());
                }
                None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            }
        }
        pg_msg(b'D', &body)
    }

    fn make_stream(bytes: &[u8], ts: u64) -> ReassembledStream {
        ReassembledStream {
            direction: None,
            bytes: bytes.to_vec(),
            segments: vec![StreamSegment {
                packet_id: PacketId(1),
                frame_no: 1,
                timestamp_ns: ts,
                stream_start: 0,
                stream_end: bytes.len(),
                frame_offset: 0,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn detects_postgres_startup_ssl_and_typed_messages() {
        let ssl = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        assert!(looks_like_postgres(&ssl, &[]));
        assert!(looks_like_postgres_packet(&ssl, 54321, 15432));

        let startup = pg_startup(&[("user", "postgres"), ("database", "app")]);
        assert!(looks_like_postgres(&startup, &[]));
        assert!(looks_like_postgres_packet(&startup, 54321, 15432));

        let ready = pg_msg(b'Z', b"I");
        assert!(looks_like_postgres(&[], &ready));
        assert!(looks_like_postgres_packet(&ready, 15432, 54321));
        assert!(!looks_like_postgres(b"GET / HTTP/1.1\r\n\r\n", &[]));
    }

    #[test]
    fn dissects_ssl_startup_simple_extended_and_error() {
        let mut out = vec![0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        out.extend_from_slice(&pg_startup(&[
            ("user", "alice"),
            ("database", "orders"),
            ("application_name", "wirefin-test"),
        ]));
        out.extend_from_slice(&pg_msg(b'Q', b"SELECT id, email FROM users\0"));
        // Extended query pipeline
        let mut parse = b"s1\0SELECT count(*) FROM orders\0".to_vec();
        parse.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&pg_msg(b'P', &parse));
        out.extend_from_slice(&pg_msg(b'B', b"\0s1\0\0\0\0\0\0\0"));
        out.extend_from_slice(&pg_msg(b'E', b"\0\0\0\0\0"));
        out.extend_from_slice(&pg_msg(b'S', &[]));
        // Failing query
        out.extend_from_slice(&pg_msg(b'Q', b"SELECT * FROM nonexistent\0"));
        out.extend_from_slice(&pg_msg(b'X', &[]));

        let mut inb = vec![b'N']; // SSL declined
        inb.extend_from_slice(&pg_msg(b'R', &0u32.to_be_bytes())); // Auth OK
        inb.extend_from_slice(&pg_msg(b'S', b"server_version\016.2\0"));
        inb.extend_from_slice(&pg_msg(b'Z', b"I"));
        // Simple query result
        inb.extend_from_slice(&pg_row_desc(&["id", "email"]));
        inb.extend_from_slice(&pg_data_row(&[Some("1"), Some("a@example.com")]));
        inb.extend_from_slice(&pg_data_row(&[Some("2"), None]));
        inb.extend_from_slice(&pg_msg(b'C', b"SELECT 2\0"));
        inb.extend_from_slice(&pg_msg(b'Z', b"I"));
        // Extended query result
        inb.extend_from_slice(&pg_msg(b'1', &[])); // ParseComplete
        inb.extend_from_slice(&pg_msg(b'2', &[])); // BindComplete
        inb.extend_from_slice(&pg_row_desc(&["count"]));
        inb.extend_from_slice(&pg_data_row(&[Some("42")]));
        inb.extend_from_slice(&pg_msg(b'C', b"SELECT 1\0"));
        inb.extend_from_slice(&pg_msg(b'Z', b"I"));
        // ErrorResponse
        inb.extend_from_slice(&pg_msg(
            b'E',
            b"SERROR\0C42P01\0Mrelation \"nonexistent\" does not exist\0Hcheck schema\0\0",
        ));
        inb.extend_from_slice(&pg_msg(b'Z', b"I"));

        let txs = dissect_postgres_streams(&make_stream(&out, 100), &make_stream(&inb, 250));
        assert_eq!(txs.len(), 6);

        assert_eq!(txs[0].operation, "SSLRequest");
        assert_eq!(txs[0].status_text, "SSL Declined");

        assert_eq!(txs[1].operation, "Startup");
        assert_eq!(txs[1].target, "alice@orders");
        assert_eq!(txs[1].status_text, "Auth OK");

        assert_eq!(txs[2].operation, "SELECT");
        assert_eq!(txs[2].status_text, "SELECT 2");
        if let DecodedPayload::Json { value, .. } = &txs[2].response.as_ref().unwrap().payload {
            assert_eq!(value["row_count"], 2);
            assert_eq!(value["rows"][0]["email"], "a@example.com");
            assert!(value["rows"][1]["email"].is_null());
        } else {
            panic!("expected Json datarows");
        }

        assert_eq!(txs[3].operation, "SELECT");
        assert_eq!(txs[3].status_text, "SELECT 1");

        assert_eq!(txs[4].status_text, "ERR 42P01");
        assert_eq!(txs[4].severity, TxSeverity::Error);
        assert!(
            txs[4]
                .error_detail
                .as_deref()
                .unwrap()
                .contains("nonexistent")
        );

        assert_eq!(txs[5].operation, "Terminate");
        assert_eq!(txs[5].status_text, "closed");
    }
}
