//! MySQL Client/Server wire protocol dissector supporting Handshake v10, commands, OK/ERR,
//! and text-protocol ResultSet decoding.

use serde_json::{Map, Value, json};

use crate::payload::{DecodedPayload, ReassembledStream};
use crate::transaction::{
    ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TxSeverity, truncate_preview,
};

const MYSQL_PORT: u16 = 3306;
const MAX_MYSQL_PAYLOAD: usize = 0x00FF_FFFF;
const MAX_STITCHED_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESULTSET_ROWS: usize = 100;

const SQL_KEYWORDS: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "START", "COMMIT", "ROLLBACK", "SET", "SHOW",
    "USE", "CREATE", "DROP", "ALTER", "TRUNCATE", "DESC", "DESCRIBE", "EXPLAIN", "REPLACE", "CALL",
    "WITH", "GRANT", "REVOKE", "LOCK", "UNLOCK", "FLUSH", "KILL", "DO",
];

#[derive(Debug, Clone)]
struct MysqlFrame {
    seq: u8,
    payload: Vec<u8>,
    start: usize,
    end: usize,
}

#[derive(Debug, Clone)]
struct MysqlHandshake {
    version: String,
    connection_id: u32,
    auth_plugin: Option<String>,
}

/// Returns `true` if the directional streams look like MySQL client/server wire traffic.
pub fn looks_like_mysql(outbound: &[u8], inbound: &[u8]) -> bool {
    if is_mysql_handshake_v10(inbound) {
        return true;
    }
    if let Some((len, seq, payload)) = peek_mysql_frame(outbound) {
        if seq == 0 && len > 0 && len == payload.len() {
            match payload[0] {
                0x03 | 0x16 => {
                    if looks_like_sql_bytes(&payload[1..]) {
                        return true;
                    }
                }
                0x0e => {
                    if len == 1 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    if let Some((len, seq, payload)) = peek_mysql_frame(inbound) {
        if seq == 1 && len >= 3 && (payload[0] == 0x00 || payload[0] == 0xff) {
            if let Some((_, out_seq, out_payload)) = peek_mysql_frame(outbound) {
                if out_seq == 0 && !out_payload.is_empty() {
                    return matches!(out_payload[0], 0x01 | 0x02 | 0x03 | 0x0e | 0x16 | 0x17);
                }
            }
        }
    }
    false
}

/// Single-packet L7 heuristic for MySQL wire protocol detection.
pub fn looks_like_mysql_packet(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    if payload.len() < 5 {
        return false;
    }
    if is_mysql_handshake_v10(payload) {
        return true;
    }
    let Some((len, seq, body)) = peek_mysql_frame(payload) else {
        return false;
    };
    if len == 0 || body.len() < len {
        return false;
    }
    let on_mysql_port = src_port == MYSQL_PORT || dst_port == MYSQL_PORT;
    if on_mysql_port {
        return match body[0] {
            0x01 | 0x02 | 0x03 | 0x0e | 0x16 | 0x17 if seq == 0 => true,
            0x00 | 0xff if seq >= 1 => true,
            0x0a if seq == 0 => true,
            _ => len <= payload.len().saturating_sub(4),
        };
    }
    if seq == 0 && matches!(body[0], 0x03 | 0x16) && looks_like_sql_bytes(&body[1..]) {
        return true;
    }
    if body[0] == 0xff && len >= 9 && body.get(3) == Some(&b'#') {
        return body[4..9].iter().all(|b| b.is_ascii_alphanumeric());
    }
    false
}

fn peek_mysql_frame(buf: &[u8]) -> Option<(usize, u8, &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], 0]) as usize;
    let seq = buf[3];
    let avail = buf.len() - 4;
    if avail < len {
        return None;
    }
    Some((len, seq, &buf[4..4 + len]))
}

fn is_mysql_handshake_v10(buf: &[u8]) -> bool {
    let Some((len, seq, payload)) = peek_mysql_frame(buf) else {
        return false;
    };
    if seq != 0 || len < 30 || payload.first() != Some(&0x0a) {
        return false;
    }
    let rest = &payload[1..];
    let Some(nul) = rest.iter().position(|&b| b == 0) else {
        return false;
    };
    if nul == 0 || nul > 64 {
        return false;
    }
    let ver = &rest[..nul];
    ver.iter().all(|&b| (0x20..=0x7e).contains(&b)) && ver.iter().any(|b| b.is_ascii_digit())
}

fn looks_like_sql_bytes(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = s.trim_start();
    let first = trimmed
        .split(|c: char| c.is_whitespace() || c == '(' || c == ';')
        .next()
        .unwrap_or("");
    SQL_KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(first))
}

/// Dissects reassembled MySQL client/server streams into [`ProtocolTransaction`]s.
pub fn dissect_mysql_streams(
    outbound: &ReassembledStream,
    inbound: &ReassembledStream,
) -> Vec<ProtocolTransaction> {
    let out_frames = parse_mysql_frames(&outbound.bytes);
    let in_frames = parse_mysql_frames(&inbound.bytes);

    let mut txs = Vec::new();
    let mut out_idx = 0;
    let mut in_idx = 0;

    // 1. Optional Handshake v10 (+ client login response)
    if let Some(greeting_frame) = in_frames.get(in_idx)
        && greeting_frame.seq == 0
        && let Some(hs) = parse_handshake_v10(&greeting_frame.payload)
    {
        in_idx += 1;
        let mut metadata = vec![
            ("Server Version".to_string(), hs.version.clone()),
            ("Connection ID".to_string(), hs.connection_id.to_string()),
        ];
        if let Some(ref plugin) = hs.auth_plugin {
            metadata.push(("Auth Plugin".to_string(), plugin.clone()));
        }
        let mut target = hs.version.clone();
        let mut req_side = None;
        let mut req_ts = None;

        if let Some(login_frame) = out_frames.get(out_idx)
            && login_frame.seq == 1
        {
            out_idx += 1;
            let (user, db) = parse_handshake_response_41(&login_frame.payload);
            let mut lmeta = Vec::new();
            if let Some(ref u) = user {
                lmeta.push(("User".to_string(), u.clone()));
            }
            if let Some(ref d) = db {
                lmeta.push(("Database".to_string(), d.clone()));
            }
            if let Some(u) = &user {
                target = match &db {
                    Some(d) => format!("{u}@{d}"),
                    None => u.clone(),
                };
            }
            req_side = Some(ProtocolMessageSide {
                label: "Login".to_string(),
                summary: target.clone(),
                metadata: lmeta,
                query_params: Vec::new(),
                payload: DecodedPayload::Empty,
                raw_text: None,
                note: None,
                byte_len: login_frame.end.saturating_sub(login_frame.start),
                packet_ids: outbound.packet_ids_for_range(login_frame.start, login_frame.end),
                stream_range: (login_frame.start, login_frame.end),
            });
            req_ts = outbound.first_timestamp_for_range(login_frame.start, login_frame.end);
        }

        // Pair with the server's OK/ERR login result if present (seq == 2)
        let mut status_text = "Greeting".to_string();
        let mut severity = TxSeverity::Ok;
        let mut error_detail = None;
        let mut resp_end = greeting_frame.end;
        if let Some(auth_res) = in_frames.get(in_idx)
            && auth_res.seq >= 2
            && matches!(auth_res.payload.first(), Some(0x00 | 0xff))
        {
            in_idx += 1;
            resp_end = auth_res.end;
            if auth_res.payload[0] == 0x00 {
                status_text = "OK".to_string();
            } else {
                let (code, state, msg) = parse_err_packet(&auth_res.payload);
                status_text = format!("ERR {code}");
                severity = TxSeverity::Error;
                error_detail = Some(format_err_detail(code, state.as_deref(), &msg));
                metadata.push(("Error".to_string(), msg));
            }
        }

        let resp_ts = inbound.first_timestamp_for_range(greeting_frame.start, resp_end);
        let resp_side = ProtocolMessageSide {
            label: "Server".to_string(),
            summary: format!("MySQL {}", hs.version),
            metadata,
            query_params: Vec::new(),
            payload: DecodedPayload::Empty,
            raw_text: None,
            note: None,
            byte_len: resp_end.saturating_sub(greeting_frame.start),
            packet_ids: inbound.packet_ids_for_range(greeting_frame.start, resp_end),
            stream_range: (greeting_frame.start, resp_end),
        };
        let duration_ns = match (req_ts, resp_ts) {
            (Some(a), Some(b)) if b >= a => Some(b - a),
            _ => None,
        };
        txs.push(ProtocolTransaction {
            kind: ProtocolKind::MySql,
            index: txs.len(),
            tag: format!("#{}", txs.len() + 1),
            operation: "Handshake".to_string(),
            target,
            status_text,
            severity,
            error_detail,
            duration_ns,
            response_size: resp_end.saturating_sub(greeting_frame.start),
            badges: vec!["MySQL v10".to_string()],
            curl: None,
            request: req_side,
            response: Some(resp_side),
        });
    }

    // 2. Sequential command / response pairs
    while out_idx < out_frames.len() {
        let cmd = &out_frames[out_idx];
        out_idx += 1;
        let cmd_byte = match cmd.payload.first().copied() {
            Some(b) => b,
            None => continue,
        };

        let (op, target, req_payload, req_meta, raw_sql) = match cmd_byte {
            0x03 => {
                let sql = String::from_utf8_lossy(&cmd.payload[1..]).into_owned();
                let verb = first_sql_verb(&sql);
                let tgt = truncate_preview(&one_line(&sql), 96);
                let payload = DecodedPayload::Text {
                    subtype: "sql".to_string(),
                    text: sql.clone(),
                };
                (
                    verb,
                    tgt,
                    payload,
                    vec![("Command".to_string(), "COM_QUERY".to_string())],
                    Some(sql),
                )
            }
            0x16 => {
                let sql = String::from_utf8_lossy(&cmd.payload[1..]).into_owned();
                let tgt = truncate_preview(&one_line(&sql), 96);
                let payload = DecodedPayload::Text {
                    subtype: "sql".to_string(),
                    text: sql.clone(),
                };
                (
                    "PREPARE".to_string(),
                    tgt,
                    payload,
                    vec![("Command".to_string(), "COM_STMT_PREPARE".to_string())],
                    Some(sql),
                )
            }
            0x17 => {
                let stmt_id = cmd
                    .payload
                    .get(1..5)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                (
                    "EXECUTE".to_string(),
                    format!("stmt_id={stmt_id}"),
                    DecodedPayload::Empty,
                    vec![
                        ("Command".to_string(), "COM_STMT_EXECUTE".to_string()),
                        ("Statement ID".to_string(), stmt_id.to_string()),
                    ],
                    None,
                )
            }
            0x02 => {
                let db = String::from_utf8_lossy(&cmd.payload[1..]).into_owned();
                (
                    "USE".to_string(),
                    db.clone(),
                    DecodedPayload::Text {
                        subtype: "sql".to_string(),
                        text: format!("USE {db}"),
                    },
                    vec![("Command".to_string(), "COM_INIT_DB".to_string())],
                    Some(db),
                )
            }
            0x0e => (
                "PING".to_string(),
                String::new(),
                DecodedPayload::Empty,
                vec![("Command".to_string(), "COM_PING".to_string())],
                None,
            ),
            0x01 => (
                "QUIT".to_string(),
                String::new(),
                DecodedPayload::Empty,
                vec![("Command".to_string(), "COM_QUIT".to_string())],
                None,
            ),
            other => (
                format!("COM_0x{other:02x}"),
                format!("{}B", cmd.payload.len().saturating_sub(1)),
                DecodedPayload::Empty,
                vec![("Command".to_string(), format!("0x{other:02x}"))],
                None,
            ),
        };

        let req_ts = outbound.first_timestamp_for_range(cmd.start, cmd.end);
        let req_side = ProtocolMessageSide {
            label: "Command".to_string(),
            summary: if target.is_empty() {
                op.clone()
            } else {
                format!("{op} {target}")
            },
            metadata: req_meta,
            query_params: Vec::new(),
            payload: req_payload,
            raw_text: raw_sql,
            note: None,
            byte_len: cmd.end.saturating_sub(cmd.start),
            packet_ids: outbound.packet_ids_for_range(cmd.start, cmd.end),
            stream_range: (cmd.start, cmd.end),
        };

        // Parse paired inbound response (if any)
        let (status_text, severity, error_detail, resp_side, resp_size, resp_ts) =
            if cmd_byte == 0x01 {
                ("closed".to_string(), TxSeverity::Ok, None, None, 0, None)
            } else if in_idx < in_frames.len() {
                let start_idx = in_idx;
                let (status, sev, err, payload, rmeta, next_idx) =
                    parse_command_response(&in_frames, start_idx, cmd_byte);
                in_idx = next_idx;
                let r_start = in_frames[start_idx].start;
                let r_end = in_frames[in_idx.saturating_sub(1)].end;
                let byte_len = r_end.saturating_sub(r_start);
                let ts = inbound.first_timestamp_for_range(r_start, r_end);
                let raw_text = payload.formatted_text();
                let side = ProtocolMessageSide {
                    label: "Response".to_string(),
                    summary: truncate_preview(&status, 120),
                    metadata: rmeta,
                    query_params: Vec::new(),
                    payload,
                    raw_text,
                    note: None,
                    byte_len,
                    packet_ids: inbound.packet_ids_for_range(r_start, r_end),
                    stream_range: (r_start, r_end),
                };
                (status, sev, err, Some(side), byte_len, ts)
            } else {
                ("…".to_string(), TxSeverity::Ok, None, None, 0, None)
            };

        let duration_ns = match (req_ts, resp_ts) {
            (Some(a), Some(b)) if b >= a => Some(b - a),
            _ => None,
        };

        txs.push(ProtocolTransaction {
            kind: ProtocolKind::MySql,
            index: txs.len(),
            tag: format!("#{}", txs.len() + 1),
            operation: op,
            target,
            status_text,
            severity,
            error_detail,
            duration_ns,
            response_size: resp_size,
            badges: vec!["MySQL".to_string()],
            curl: None,
            request: Some(req_side),
            response: resp_side,
        });
    }

    txs
}

fn parse_command_response(
    frames: &[MysqlFrame],
    start_idx: usize,
    cmd_byte: u8,
) -> (
    String,
    TxSeverity,
    Option<String>,
    DecodedPayload,
    Vec<(String, String)>,
    usize,
) {
    let first = &frames[start_idx];
    let head = first.payload.first().copied().unwrap_or(0);

    // ERR_Packet
    if head == 0xff {
        let (code, state, msg) = parse_err_packet(&first.payload);
        let mut meta = vec![("Error Code".to_string(), code.to_string())];
        if let Some(ref s) = state {
            meta.push(("SQLState".to_string(), s.clone()));
        }
        let detail = format_err_detail(code, state.as_deref(), &msg);
        return (
            format!("ERR {code}"),
            TxSeverity::Error,
            Some(detail.clone()),
            DecodedPayload::Text {
                subtype: "mysql-error".to_string(),
                text: detail,
            },
            meta,
            start_idx + 1,
        );
    }

    // COM_STMT_PREPARE_OK
    if cmd_byte == 0x16 && head == 0x00 && first.payload.len() >= 12 {
        let stmt_id = u32::from_le_bytes([
            first.payload[1],
            first.payload[2],
            first.payload[3],
            first.payload[4],
        ]);
        let num_cols = u16::from_le_bytes([first.payload[5], first.payload[6]]) as usize;
        let num_params = u16::from_le_bytes([first.payload[7], first.payload[8]]) as usize;
        let mut idx = start_idx + 1;
        if num_params > 0 {
            idx = (idx + num_params).min(frames.len());
            if idx < frames.len() && is_eof_packet(&frames[idx].payload) {
                idx += 1;
            }
        }
        if num_cols > 0 {
            idx = (idx + num_cols).min(frames.len());
            if idx < frames.len() && is_eof_packet(&frames[idx].payload) {
                idx += 1;
            }
        }
        let meta = vec![
            ("Statement ID".to_string(), stmt_id.to_string()),
            ("Params".to_string(), num_params.to_string()),
            ("Columns".to_string(), num_cols.to_string()),
        ];
        return (
            format!("stmt={stmt_id}"),
            TxSeverity::Ok,
            None,
            DecodedPayload::Empty,
            meta,
            idx,
        );
    }

    // OK_Packet
    if head == 0x00 {
        let (affected, last_id) = parse_ok_packet(&first.payload);
        let meta = vec![
            ("Affected Rows".to_string(), affected.to_string()),
            ("Last Insert ID".to_string(), last_id.to_string()),
        ];
        return (
            format!("OK ({affected} rows)"),
            TxSeverity::Ok,
            None,
            DecodedPayload::Empty,
            meta,
            start_idx + 1,
        );
    }

    // ResultSet: length-encoded column count
    if let Some((col_count, _)) = read_lenenc_int(&first.payload, 0)
        && col_count > 0
        && col_count < 4096
    {
        let col_count = col_count as usize;
        let mut idx = start_idx + 1;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let Some(col_frame) = frames.get(idx) else {
                break;
            };
            columns.push(parse_column_name(&col_frame.payload));
            idx += 1;
        }
        // Optional EOF between column definitions and rows (omitted with CLIENT_DEPRECATE_EOF)
        if let Some(f) = frames.get(idx)
            && is_eof_packet(&f.payload)
        {
            idx += 1;
        }
        let mut rows: Vec<Value> = Vec::new();
        let mut total_rows = 0usize;
        while let Some(row_frame) = frames.get(idx) {
            if is_eof_packet(&row_frame.payload) {
                idx += 1;
                break;
            }
            if row_frame.payload.first() == Some(&0xff) {
                let (code, state, msg) = parse_err_packet(&row_frame.payload);
                idx += 1;
                let detail = format_err_detail(code, state.as_deref(), &msg);
                return (
                    format!("ERR {code}"),
                    TxSeverity::Error,
                    Some(detail),
                    DecodedPayload::Empty,
                    vec![("Error Code".to_string(), code.to_string())],
                    idx,
                );
            }
            total_rows += 1;
            if rows.len() < MAX_RESULTSET_ROWS {
                let vals = parse_text_result_row(&row_frame.payload, columns.len());
                let mut obj = Map::new();
                for (c_idx, col_name) in columns.iter().enumerate() {
                    let key = if col_name.is_empty() {
                        format!("col_{c_idx}")
                    } else {
                        col_name.clone()
                    };
                    let val = vals
                        .get(c_idx)
                        .and_then(|v| v.as_ref())
                        .map(|s| Value::String(s.clone()))
                        .unwrap_or(Value::Null);
                    obj.insert(key, val);
                }
                rows.push(Value::Object(obj));
            }
            idx += 1;
        }

        let json_val = json!({
            "columns": columns,
            "row_count": total_rows,
            "rows": rows,
        });
        let pretty = serde_json::to_string_pretty(&json_val).unwrap_or_else(|_| "{}".to_string());
        let meta = vec![
            ("Columns".to_string(), columns.len().to_string()),
            ("Rows".to_string(), total_rows.to_string()),
        ];
        return (
            format!("{total_rows} rows"),
            TxSeverity::Ok,
            None,
            DecodedPayload::Json {
                pretty,
                value: json_val,
                key_count: total_rows,
            },
            meta,
            idx,
        );
    }

    (
        format!("{}B", first.payload.len()),
        TxSeverity::Ok,
        None,
        DecodedPayload::Empty,
        Vec::new(),
        start_idx + 1,
    )
}

fn is_eof_packet(payload: &[u8]) -> bool {
    if payload.first() != Some(&0xfe) {
        return false;
    }
    // Classic EOF packet is 5 bytes (or < 9 bytes).
    // With CLIENT_DEPRECATE_EOF + CLIENT_SESSION_TRACK, an OK-with-0xFE packet can be >= 9 bytes:
    // [0xFE][affected_rows lenenc][last_insert_id lenenc][status_flags u16][warnings u16][info/session_track].
    payload.len() < 9 || (payload.len() >= 7 && matches!(payload.get(3), Some(0x00..=0x3f)))
}

fn parse_mysql_frames(data: &[u8]) -> Vec<MysqlFrame> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos + 4 <= data.len() {
        let len = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], 0]) as usize;
        let seq = data[pos + 3];
        let start = pos;
        let payload_start = pos + 4;
        if payload_start + len > data.len() {
            break;
        }
        let mut payload = data[payload_start..payload_start + len].to_vec();
        pos = payload_start + len;

        // Multi-packet stitching guard for payloads >= 16 MiB
        if len == MAX_MYSQL_PAYLOAD {
            while pos + 4 <= data.len() && payload.len() < MAX_STITCHED_BYTES {
                let c_len =
                    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], 0]) as usize;
                let c_start = pos + 4;
                if c_start + c_len > data.len() {
                    break;
                }
                payload.extend_from_slice(&data[c_start..c_start + c_len]);
                pos = c_start + c_len;
                if c_len < MAX_MYSQL_PAYLOAD {
                    break;
                }
            }
        }
        frames.push(MysqlFrame {
            seq,
            payload,
            start,
            end: pos,
        });
    }
    frames
}

fn parse_handshake_v10(payload: &[u8]) -> Option<MysqlHandshake> {
    if payload.len() < 10 || payload[0] != 0x0a {
        return None;
    }
    let rest = &payload[1..];
    let nul = rest.iter().position(|&b| b == 0)?;
    let version = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = 1 + nul + 1;
    let connection_id = payload
        .get(pos..pos + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0);
    pos += 4;
    // Skip auth-plugin-data-part-1 (8) + filler (1) + cap_lower (2) + charset (1) + status (2) + cap_upper (2) + auth_len (1) + reserved (10)
    let auth_plugin_len = payload.get(pos + 16).copied().unwrap_or(0) as usize;
    pos += 27;
    let part2_len = auth_plugin_len.saturating_sub(8).max(13);
    pos = pos.saturating_add(part2_len);
    let auth_plugin = payload.get(pos..).and_then(|s| {
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        let name = String::from_utf8_lossy(&s[..end]).trim().to_string();
        (!name.is_empty()).then_some(name)
    });
    Some(MysqlHandshake {
        version,
        connection_id,
        auth_plugin,
    })
}

fn parse_handshake_response_41(payload: &[u8]) -> (Option<String>, Option<String>) {
    // capability_flags (4) + max_packet_size (4) + charset (1) + reserved (23) = 32
    if payload.len() <= 32 {
        return (None, None);
    }
    let cap_flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let has_connect_with_db = (cap_flags & 0x0008) != 0;
    let has_plugin_auth_lenenc = (cap_flags & 0x0020_0000) != 0;
    let has_secure_conn = (cap_flags & 0x8000) != 0;

    let mut pos = 32;
    let user = read_cstr(payload, &mut pos);
    if has_plugin_auth_lenenc {
        if let Some((auth_len, next)) = read_lenenc_int(payload, pos) {
            pos = next.saturating_add(auth_len as usize);
        }
    } else if has_secure_conn {
        if let Some(&auth_len) = payload.get(pos) {
            pos = pos + 1 + auth_len as usize;
        }
    } else {
        let _ = read_cstr(payload, &mut pos);
    }
    let db = if has_connect_with_db {
        read_cstr(payload, &mut pos).filter(|s| !s.is_empty())
    } else {
        None
    };
    (user.filter(|s| !s.is_empty()), db)
}

fn parse_ok_packet(payload: &[u8]) -> (u64, u64) {
    let Some((affected, next)) = read_lenenc_int(payload, 1) else {
        return (0, 0);
    };
    let last_id = read_lenenc_int(payload, next).map(|(v, _)| v).unwrap_or(0);
    (affected, last_id)
}

fn parse_err_packet(payload: &[u8]) -> (u16, Option<String>, String) {
    let code = payload
        .get(1..3)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .unwrap_or(0);
    let mut pos = 3;
    let state = if payload.get(pos) == Some(&b'#') && payload.len() >= pos + 6 {
        let s = String::from_utf8_lossy(&payload[pos + 1..pos + 6]).into_owned();
        pos += 6;
        Some(s)
    } else {
        None
    };
    let msg = payload
        .get(pos..)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    (code, state, msg)
}

fn format_err_detail(code: u16, state: Option<&str>, msg: &str) -> String {
    match state {
        Some(s) => format!("ERROR {code} ({s}): {msg}"),
        None => format!("ERROR {code}: {msg}"),
    }
}

fn parse_column_name(payload: &[u8]) -> String {
    // ColumnDefinition41: catalog, schema, table, org_table, name, org_name
    let mut pos = 0;
    let mut last = String::new();
    for field_idx in 0..5 {
        let Some((bytes, next)) = read_lenenc_bytes(payload, pos) else {
            return last;
        };
        if field_idx == 4 {
            last = String::from_utf8_lossy(bytes).into_owned();
        }
        pos = next;
    }
    last
}

fn parse_text_result_row(payload: &[u8], expected_cols: usize) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(expected_cols);
    let mut pos = 0;
    for _ in 0..expected_cols {
        if pos >= payload.len() {
            break;
        }
        if payload[pos] == 0xfb {
            out.push(None);
            pos += 1;
        } else if let Some((bytes, next)) = read_lenenc_bytes(payload, pos) {
            out.push(Some(String::from_utf8_lossy(bytes).into_owned()));
            pos = next;
        } else {
            break;
        }
    }
    out
}

fn read_lenenc_int(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    let first = *data.get(pos)?;
    match first {
        0x00..=0xfa => Some((first as u64, pos + 1)),
        0xfc => {
            let b = data.get(pos + 1..pos + 3)?;
            Some((u16::from_le_bytes([b[0], b[1]]) as u64, pos + 3))
        }
        0xfd => {
            let b = data.get(pos + 1..pos + 4)?;
            Some((u32::from_le_bytes([b[0], b[1], b[2], 0]) as u64, pos + 4))
        }
        0xfe => {
            let b = data.get(pos + 1..pos + 9)?;
            Some((
                u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                pos + 9,
            ))
        }
        _ => None,
    }
}

fn read_lenenc_bytes(data: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let (len, next) = read_lenenc_int(data, pos)?;
    let end = next.checked_add(len as usize)?;
    if end > data.len() {
        return None;
    }
    Some((&data[next..end], end))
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

    fn frame(seq: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut v = Vec::with_capacity(4 + payload.len());
        v.push((len & 0xff) as u8);
        v.push(((len >> 8) & 0xff) as u8);
        v.push(((len >> 16) & 0xff) as u8);
        v.push(seq);
        v.extend_from_slice(payload);
        v
    }

    fn lenenc_str(s: &str) -> Vec<u8> {
        let mut v = vec![s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        v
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

    fn build_handshake_v10(ver: &str) -> Vec<u8> {
        let mut p = vec![0x0a];
        p.extend_from_slice(ver.as_bytes());
        p.push(0);
        p.extend_from_slice(&42u32.to_le_bytes()); // connection_id
        p.extend_from_slice(b"12345678"); // auth part 1
        p.push(0); // filler
        p.extend_from_slice(&0xffffu16.to_le_bytes()); // cap lower
        p.push(0x21); // charset
        p.extend_from_slice(&0x0002u16.to_le_bytes()); // status
        p.extend_from_slice(&0x00ffu16.to_le_bytes()); // cap upper
        p.push(21); // auth plugin data len
        p.extend_from_slice(&[0u8; 10]); // reserved
        p.extend_from_slice(b"123456789012\0"); // auth part 2 (13 bytes)
        p.extend_from_slice(b"caching_sha2_password\0");
        frame(0, &p)
    }

    fn build_col_def(seq: u8, name: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&lenenc_str("def"));
        p.extend_from_slice(&lenenc_str("app"));
        p.extend_from_slice(&lenenc_str("users"));
        p.extend_from_slice(&lenenc_str("users"));
        p.extend_from_slice(&lenenc_str(name));
        p.extend_from_slice(&lenenc_str(name));
        p.extend_from_slice(&[
            0x0c, 0x21, 0x00, 0x40, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00,
        ]);
        frame(seq, &p)
    }

    #[test]
    fn detects_mysql_handshake_and_query() {
        let hs = build_handshake_v10("8.0.36");
        assert!(looks_like_mysql(&[], &hs));
        assert!(looks_like_mysql_packet(&hs, 3306, 51234));
        assert!(looks_like_mysql_packet(&hs, 13306, 51234));

        let q = frame(0, b"\x03SELECT * FROM users");
        assert!(looks_like_mysql(&q, &[]));
        assert!(looks_like_mysql_packet(&q, 51234, 13306));
        assert!(!looks_like_mysql(b"GET / HTTP/1.1\r\n\r\n", &[]));
    }

    #[test]
    fn dissects_handshake_login_query_resultset_ok_and_err() {
        let mut inb = build_handshake_v10("8.0.36");
        inb.extend_from_slice(&frame(2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])); // Login OK

        // ResultSet for SELECT id, name FROM users
        inb.extend_from_slice(&frame(1, &[0x02])); // 2 columns
        inb.extend_from_slice(&build_col_def(2, "id"));
        inb.extend_from_slice(&build_col_def(3, "name"));
        inb.extend_from_slice(&frame(4, &[0xfe, 0x00, 0x00, 0x02, 0x00])); // EOF
        let mut row1 = lenenc_str("1");
        row1.extend_from_slice(&lenenc_str("Alice"));
        inb.extend_from_slice(&frame(5, &row1));
        let mut row2 = lenenc_str("2");
        row2.push(0xfb); // NULL
        inb.extend_from_slice(&frame(6, &row2));
        inb.extend_from_slice(&frame(7, &[0xfe, 0x00, 0x00, 0x02, 0x00])); // EOF

        // OK for UPDATE
        inb.extend_from_slice(&frame(1, &[0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00]));

        // ERR for bad query
        let mut err = vec![0xff];
        err.extend_from_slice(&1062u16.to_le_bytes());
        err.extend_from_slice(b"#23000Duplicate entry");
        inb.extend_from_slice(&frame(1, &err));

        // Outbound: login + 3 queries
        let mut login = Vec::new();
        login.extend_from_slice(&0x0000_8008u32.to_le_bytes()); // CLIENT_SECURE_CONN | CLIENT_CONNECT_WITH_DB
        login.extend_from_slice(&0x0100_0000u32.to_le_bytes());
        login.push(0x21);
        login.extend_from_slice(&[0u8; 23]);
        login.extend_from_slice(b"root\0");
        login.push(0); // auth len 0
        login.extend_from_slice(b"app_db\0");
        let mut out = frame(1, &login);
        out.extend_from_slice(&frame(0, b"\x03SELECT id, name FROM users"));
        out.extend_from_slice(&frame(0, b"\x03UPDATE users SET active = 1"));
        out.extend_from_slice(&frame(0, b"\x03INSERT INTO users VALUES (1, 'Dup')"));

        let txs = dissect_mysql_streams(&make_stream(&out, 100), &make_stream(&inb, 500));
        assert_eq!(txs.len(), 4);

        assert_eq!(txs[0].operation, "Handshake");
        assert_eq!(txs[0].target, "root@app_db");
        assert_eq!(txs[0].status_text, "OK");

        assert_eq!(txs[1].operation, "SELECT");
        assert_eq!(txs[1].status_text, "2 rows");
        if let DecodedPayload::Json { value, .. } = &txs[1].response.as_ref().unwrap().payload {
            assert_eq!(value["row_count"], 2);
            assert_eq!(value["rows"][0]["name"], "Alice");
            assert!(value["rows"][1]["name"].is_null());
        } else {
            panic!("expected Json resultset");
        }

        assert_eq!(txs[2].operation, "UPDATE");
        assert_eq!(txs[2].status_text, "OK (3 rows)");

        assert_eq!(txs[3].operation, "INSERT");
        assert_eq!(txs[3].status_text, "ERR 1062");
        assert_eq!(txs[3].severity, TxSeverity::Error);
        assert!(txs[3].error_detail.as_deref().unwrap().contains("23000"));
    }

    #[test]
    fn resultset_does_not_truncate_on_leading_empty_string_row() {
        let mut out = Vec::new();
        out.extend_from_slice(&frame(0, b"\x03SELECT a, b FROM t"));

        let mut inc = Vec::new();
        inc.extend_from_slice(&frame(1, &[2])); // 2 columns
        inc.extend_from_slice(&build_col_def(2, "a"));
        inc.extend_from_slice(&build_col_def(3, "b"));
        inc.extend_from_slice(&frame(4, &[0xfe, 0, 0, 2, 0])); // EOF
        // Row starting with empty string "" (0x00) and total length >= 7 bytes
        let mut row1 = vec![0x00];
        row1.push(7);
        row1.extend_from_slice(b"payload");
        inc.extend_from_slice(&frame(5, &row1));
        inc.extend_from_slice(&frame(6, &[0xfe, 0, 0, 2, 0])); // EOF

        let txs = dissect_mysql_streams(&make_stream(&out, 100), &make_stream(&inc, 200));
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].status_text, "1 rows");
    }
}
